// StarRail 4.7.0 touch-indent runtime.
//
// A process-local, opt-in plugin loaded via the unlocker's -loadlib path.
// It changes no bytes on disk. After the real game window is present, all
// enabled native entry points are verified before any code is modified.
// Installation uses aligned eight-byte atomic writes while the process owns
// the target pages and the other threads are temporarily suspended. A failure
// restores any bytes or page protections changed by this attempt.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>
#include <TlHelp32.h>
#include <cerrno>
#include <cmath>
#include <climits>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <limits>
#include <string>
#include <utility>

namespace {

constexpr wchar_t kLogFile[] = L"starrail_indent_runtime.log";
constexpr wchar_t kConfigFile[] = L"starrail_indent_runtime.ini";
constexpr wchar_t kWindowClass[] = L"UnityWndClass";

// RVAs from the locally extracted 4.7.0 metadata.
constexpr uintptr_t kRvaIsMobilePlatform = 0x1CA93D20;
constexpr uintptr_t kRvaGetUIAdaptiveDeviceType = 0x1CA993C0;
constexpr uintptr_t kRvaGetMaxCustomHorizontalIndent = 0x1A0E8130;

constexpr size_t kEntryCheckBytes = 12;
constexpr size_t kAtomicPatchBytes = 8;
constexpr size_t kMaxPatches = 3;
constexpr size_t kMaxOtherThreads = 1024;
constexpr int kMaxPatchAttempts = 32;
constexpr size_t kMaxConfigValueChars = 64;
constexpr size_t kConfigValueBufferChars = 1024;

#if !defined(_M_X64)
#error "StarRailIndentRuntime requires the tested x64 ABI"
#endif

constexpr uint8_t kExpectedIsMobilePlatform[kEntryCheckBytes] = {
    0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D, 0xDA, 0xDE, 0x5B, 0xED, 0x00, 0x75};
constexpr uint8_t kExpectedUIAdaptiveDeviceType[kEntryCheckBytes] = {
    0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D, 0x7E, 0x88, 0x5B, 0xED, 0x00, 0x75};
constexpr uint8_t kExpectedGetMaxIndent[kEntryCheckBytes] = {
    0x56, 0x48, 0x83, 0xEC, 0x30, 0x0F, 0x29, 0x74, 0x24, 0x20, 0x80, 0x3D};

static_assert(sizeof(LONG64) == kAtomicPatchBytes, "atomic exchange must cover one full patch");

HMODULE g_self = nullptr;
std::wstring g_folder;
CRITICAL_SECTION g_log_lock;
bool g_log_lock_ready = false;

void AppendLog(const wchar_t* fmt, ...) {
  if (!g_log_lock_ready) return;
  EnterCriticalSection(&g_log_lock);
  SYSTEMTIME t{};
  GetLocalTime(&t);
  wchar_t body[1400]{};
  va_list args;
  va_start(args, fmt);
  _vsnwprintf_s(body, _countof(body), _TRUNCATE, fmt, args);
  va_end(args);
  wchar_t line[1800]{};
  _snwprintf_s(line, _countof(line), _TRUNCATE,
               L"%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu [starrail-indent] %s\r\n",
               t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds,
               GetCurrentProcessId(), body);
  std::wstring path = g_folder + L"\\" + kLogFile;
  HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file != INVALID_HANDLE_VALUE) {
    DWORD written = 0;
    WriteFile(file, line, static_cast<DWORD>(wcslen(line) * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(file);
  }
  LeaveCriticalSection(&g_log_lock);
}

std::wstring IniString(const wchar_t* key, const wchar_t* fallback, bool& valid) {
  wchar_t buf[kConfigValueBufferChars]{};
  std::wstring path = g_folder + L"\\" + kConfigFile;
  const DWORD length =
      GetPrivateProfileStringW(L"experiment", key, fallback, buf, _countof(buf), path.c_str());
  if (length >= _countof(buf) - 1 || length > kMaxConfigValueChars) {
    valid = false;
    return fallback;
  }
  return buf;
}

std::wstring TrimAndLowerAscii(std::wstring value) {
  size_t first = 0;
  size_t last = value.size();
  while (first < last && iswspace(value[first])) ++first;
  while (last > first && iswspace(value[last - 1])) --last;
  value = value.substr(first, last - first);
  for (wchar_t& ch : value) {
    if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
  }
  return value;
}

// Empty/missing values keep the compiled default. Unknown values mark the
// configuration invalid so the worker installs nothing.
bool IniBool(const wchar_t* key, bool fallback, bool& valid) {
  std::wstring value = IniString(key, L"", valid);
  if (value.empty()) return fallback;
  value = TrimAndLowerAscii(std::move(value));
  if (value == L"1" || value == L"true" || value == L"yes" || value == L"on") return true;
  if (value == L"0" || value == L"false" || value == L"no" || value == L"off") return false;
  valid = false;
  return fallback;
}

int IniInt(const wchar_t* key, int fallback, bool& valid) {
  std::wstring value = TrimAndLowerAscii(IniString(key, L"", valid));
  if (value.empty()) return fallback;
  errno = 0;
  wchar_t* end = nullptr;
  long parsed = wcstol(value.c_str(), &end, 10);
  if (errno == ERANGE || end == value.c_str() || *end != 0 || parsed < INT_MIN ||
      parsed > INT_MAX) {
    valid = false;
    return fallback;
  }
  return static_cast<int>(parsed);
}

int IniAdaptiveType(const wchar_t* key, int fallback, bool& valid) {
  const int value = IniInt(key, fallback, valid);
  if (valid && value != -1 && value != 2) {
    valid = false;
    return fallback;
  }
  return value;
}

// The game reads this value as a float. Parse a finite positive double first,
// then validate the narrowed float again so 1e-50 cannot become a zero cap and
// values beyond float range cannot silently become infinity.
float IniFloat(const wchar_t* key, float fallback, bool& valid) {
  std::wstring value = TrimAndLowerAscii(IniString(key, L"", valid));
  if (value.empty()) return fallback;
  errno = 0;
  wchar_t* end = nullptr;
  double parsed = wcstod(value.c_str(), &end);
  if (errno == ERANGE || end == value.c_str() || *end != 0 || !std::isfinite(parsed) ||
      !(parsed > 0.0) || !(parsed <= 1000.0)) {
    valid = false;
    return fallback;
  }
  const float narrowed = static_cast<float>(parsed);
  if (!std::isfinite(narrowed) || !(narrowed > 0.0f) || !(narrowed <= 1000.0f)) {
    valid = false;
    return fallback;
  }
  return narrowed;
}

void HexBytes(const uint8_t* p, size_t n, wchar_t* out, size_t out_count) {
  out[0] = 0;
  size_t used = 0;
  for (size_t i = 0; i < n && used + 4 < out_count; ++i) {
    used += _snwprintf_s(out + used, out_count - used, _TRUNCATE, L"%02X ", p[i]);
  }
}

bool IsAlignedTo8(const void* ptr) {
  return (reinterpret_cast<uintptr_t>(ptr) & (kAtomicPatchBytes - 1)) == 0;
}

bool IsOwnVisibleWindow(HWND hwnd) {
  DWORD pid = 0;
  GetWindowThreadProcessId(hwnd, &pid);
  if (pid != GetCurrentProcessId() || !IsWindowVisible(hwnd)) return false;
  wchar_t cls[128]{};
  const int length = GetClassNameW(hwnd, cls, _countof(cls));
  if (length <= 0 || length >= static_cast<int>(_countof(cls))) return false;
  if (_wcsicmp(cls, kWindowClass) != 0) return false;
  RECT rc{};
  if (!GetClientRect(hwnd, &rc)) return false;
  return (rc.right - rc.left) > 320 && (rc.bottom - rc.top) > 200;
}

bool g_found_window = false;

BOOL CALLBACK FindOwnWindow(HWND hwnd, LPARAM) {
  if (IsOwnVisibleWindow(hwnd)) {
    g_found_window = true;
    return FALSE;
  }
  return TRUE;
}

struct PatchSpec {
  const wchar_t* name;
  uintptr_t rva;
  const uint8_t* expected;
  uint8_t replacement[kAtomicPatchBytes];
  bool float_trampoline;
  uint32_t float_bits;
};

void SetDirectReplacement(PatchSpec& spec, const uint8_t* code, size_t code_size) {
  memset(spec.replacement, 0x90, sizeof(spec.replacement));
  memcpy(spec.replacement, code, code_size);
}

// Allocate an executable page within signed rel32 reach of the float method.
// The search uses VirtualQuery and allocates only in free regions, so it does
// not depend on the module having a pre-existing code cave.
void* AllocateTrampolineNear(uint8_t* target) {
  SYSTEM_INFO system_info{};
  GetSystemInfo(&system_info);
  const uintptr_t granularity = system_info.dwAllocationGranularity;
  const uintptr_t target_address = reinterpret_cast<uintptr_t>(target);
  constexpr uintptr_t kSearchReach = 0x70000000ULL;
  const uintptr_t lower = target_address > kSearchReach ? target_address - kSearchReach : granularity;
  const uintptr_t upper = target_address < std::numeric_limits<uintptr_t>::max() - kSearchReach
                              ? target_address + kSearchReach
                              : std::numeric_limits<uintptr_t>::max();
  uintptr_t cursor = lower & ~(static_cast<uintptr_t>(granularity) - 1);
  while (cursor < upper) {
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(cursor), &info, sizeof(info)) != sizeof(info)) {
      cursor += granularity;
      continue;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(info.BaseAddress);
    const uintptr_t end = base + info.RegionSize;
    if (info.State == MEM_FREE) {
      uintptr_t candidate = base < cursor
                                ? ((cursor + granularity - 1) &
                                   ~(static_cast<uintptr_t>(granularity) - 1))
                                : base;
      while (candidate + 0x1000 <= end && candidate < upper) {
        void* memory = VirtualAlloc(reinterpret_cast<LPVOID>(candidate), 0x1000,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (memory) {
          const int64_t delta = static_cast<int64_t>(reinterpret_cast<uintptr_t>(memory)) -
                                (static_cast<int64_t>(target_address) + 5);
          if (delta >= INT32_MIN && delta <= INT32_MAX) return memory;
          VirtualFree(memory, 0, MEM_RELEASE);
        }
        candidate += granularity;
      }
    }
    if (end <= cursor) break;
    cursor = end;
  }
  return nullptr;
}

class OtherThreads {
 public:
  ~OtherThreads() {
    ResumeAll();
    CloseAll();
  }

  // Repeat snapshot/suspend until a full pass finds no new process thread.
  // When this succeeds every other known thread is suspended and new threads
  // cannot be created by any of them until ResumeAll.
  bool SuspendStable(DWORD& error) {
    error = ERROR_SUCCESS;
    for (int round = 0; round < 128; ++round) {
      if (!AddNewThreads()) {
        error = last_error_;
        return false;
      }
      for (size_t i = 0; i < count_; ++i) {
        if (suspended_[i]) continue;
        if (SuspendThread(handles_[i]) == static_cast<DWORD>(-1)) {
          error = GetLastError();
          return false;
        }
        suspended_[i] = true;
      }
      const size_t before = count_;
      if (!AddNewThreads()) {
        error = last_error_;
        return false;
      }
      if (count_ == before) return true;
    }
    error = ERROR_TIMEOUT;
    return false;
  }

  // Return false with error==ERROR_SUCCESS when some suspended thread's RIP is
  // inside [target, target+8), the bytes that installation will overwrite.
  // The caller must resume and retry rather than modify that thread's stream.
  bool CheckInstructionPointers(uint8_t* const targets[], size_t target_count, DWORD& error,
                                DWORD& hit_tid, uintptr_t& hit_rip, size_t& hit_target) const {
    error = ERROR_SUCCESS;
    for (size_t i = 0; i < count_; ++i) {
      if (!suspended_[i]) {
        error = ERROR_INVALID_DATA;
        return false;
      }
      CONTEXT context{};
      context.ContextFlags = CONTEXT_CONTROL;
      if (!GetThreadContext(handles_[i], &context)) {
        error = GetLastError();
        return false;
      }
      const uintptr_t rip = static_cast<uintptr_t>(context.Rip);
      for (size_t j = 0; j < target_count; ++j) {
        const uintptr_t begin = reinterpret_cast<uintptr_t>(targets[j]);
        if (rip >= begin && rip < begin + kAtomicPatchBytes) {
          hit_tid = ids_[i];
          hit_rip = rip;
          hit_target = j;
          return false;
        }
      }
    }
    return true;
  }

  void ResumeAll() {
    for (size_t i = 0; i < count_; ++i) {
      if (suspended_[i]) {
        ResumeThread(handles_[i]);
        suspended_[i] = false;
      }
    }
  }

  size_t size() const { return count_; }

  void CloseAll() {
    for (size_t i = 0; i < count_; ++i) {
      if (handles_[i]) CloseHandle(handles_[i]);
      handles_[i] = nullptr;
      ids_[i] = 0;
      suspended_[i] = false;
    }
    count_ = 0;
  }

 private:
  bool Contains(DWORD id) const {
    for (size_t i = 0; i < count_; ++i) {
      if (ids_[i] == id) return true;
    }
    return false;
  }

  bool AddNewThreads() {
    last_error_ = ERROR_SUCCESS;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
      last_error_ = GetLastError();
      return false;
    }
    const DWORD own_pid = GetCurrentProcessId();
    const DWORD own_tid = GetCurrentThreadId();
    THREADENTRY32 entry{};
    entry.dwSize = sizeof(entry);
    bool ok = true;
    if (Thread32First(snapshot, &entry)) {
      do {
        if (entry.th32OwnerProcessID == own_pid && entry.th32ThreadID != own_tid &&
            !Contains(entry.th32ThreadID)) {
          if (count_ >= kMaxOtherThreads) {
            last_error_ = ERROR_BUFFER_OVERFLOW;
            ok = false;
            break;
          }
          HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                         THREAD_QUERY_INFORMATION,
                                     FALSE, entry.th32ThreadID);
          if (!thread) {
            const DWORD open_error = GetLastError();
            if (open_error == ERROR_INVALID_PARAMETER) continue;  // exited after snapshot
            last_error_ = open_error;
            ok = false;
            break;
          }
          handles_[count_] = thread;
          ids_[count_] = entry.th32ThreadID;
          suspended_[count_] = false;
          ++count_;
        }
        entry.dwSize = sizeof(entry);
      } while (Thread32Next(snapshot, &entry));
    }
    if (ok) {
      const DWORD end_error = GetLastError();
      if (end_error != ERROR_NO_MORE_FILES && end_error != ERROR_SUCCESS) {
        last_error_ = end_error;
        ok = false;
      }
    }
    CloseHandle(snapshot);
    return ok;
  }

  HANDLE handles_[kMaxOtherThreads]{};
  DWORD ids_[kMaxOtherThreads]{};
  bool suspended_[kMaxOtherThreads]{};
  size_t count_ = 0;
  DWORD last_error_ = ERROR_SUCCESS;
};

struct Installation {
  bool ok = false;
  bool rollback_ok = true;
  DWORD error = 0;
  size_t failed_index = 0;
  bool written[kMaxPatches]{};
  bool protection_touched[kMaxPatches]{};
  DWORD original_protect[kMaxPatches]{};
  uint64_t original_bytes[kMaxPatches]{};
};

bool PreflightTargets(HMODULE ga, PatchSpec specs[], uint8_t* targets[], size_t count) {
  __try {
    for (size_t i = 0; i < count; ++i) {
      targets[i] = reinterpret_cast<uint8_t*>(
          reinterpret_cast<uintptr_t>(ga) + specs[i].rva);
      if (!IsAlignedTo8(targets[i])) {
        AppendLog(L"%ls: REFUSED: target %p is not aligned for an atomic patch", specs[i].name,
                  targets[i]);
        return false;
      }
      if (memcmp(targets[i], specs[i].expected, kEntryCheckBytes) != 0) {
        wchar_t got[96]{};
        HexBytes(targets[i], kEntryCheckBytes, got, _countof(got));
        AppendLog(L"%ls: REFUSED: unexpected entry bytes at %p (got %ls); no patches installed",
                  specs[i].name, targets[i], got);
        return false;
      }
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    AppendLog(L"preflight exception 0x%08lX; no patches installed", GetExceptionCode());
    return false;
  }
  return true;
}

// Called only while every other process thread is suspended. No CRT
// allocation, logging, or loader operation is performed here.
Installation ApplyWhileSuspended(PatchSpec specs[], uint8_t* targets[], size_t count) {
  Installation result;
  result.ok = true;

  for (size_t i = 0; i < count; ++i) {
    if (memcmp(targets[i], specs[i].expected, kEntryCheckBytes) != 0) {
      result.ok = false;
      result.failed_index = i;
      result.error = ERROR_RETRY;
      break;
    }
  }

  if (result.ok) {
    for (size_t i = 0; i < count; ++i) {
      if (!VirtualProtect(targets[i], kAtomicPatchBytes, PAGE_EXECUTE_READWRITE,
                          &result.original_protect[i])) {
        result.ok = false;
        result.failed_index = i;
        result.error = GetLastError();
        break;
      }
      result.protection_touched[i] = true;
    }
  }

  if (result.ok) {
    for (size_t i = 0; i < count; ++i) {
      uint64_t replacement = 0;
      uint64_t expected = 0;
      memcpy(&replacement, specs[i].replacement, kAtomicPatchBytes);
      memcpy(&expected, targets[i], kAtomicPatchBytes);
      result.original_bytes[i] = expected;
      volatile LONG64* slot = reinterpret_cast<volatile LONG64*>(targets[i]);
      const uint64_t previous = static_cast<uint64_t>(
          InterlockedExchange64(slot, static_cast<LONG64>(replacement)));
      result.written[i] = true;
      if (previous != expected) {
        result.ok = false;
        result.failed_index = i;
        result.error = ERROR_RETRY;
        break;
      }
      if (!FlushInstructionCache(GetCurrentProcess(), targets[i], kAtomicPatchBytes)) {
        result.ok = false;
        result.failed_index = i;
        result.error = GetLastError();
        break;
      }
    }
  }

  if (result.ok) {
    for (size_t i = 0; i < count; ++i) {
      DWORD ignored = 0;
      if (!VirtualProtect(targets[i], kAtomicPatchBytes, result.original_protect[i], &ignored)) {
        result.ok = false;
        result.failed_index = i;
        result.error = GetLastError();
        break;
      }
    }
  }

  if (!result.ok) {
    // Restore every byte this attempt exchanged, newest first, then return
    // each page to the protection that was present when we arrived.
    for (size_t reverse = count; reverse > 0; --reverse) {
      const size_t i = reverse - 1;
      if (!result.written[i]) continue;
      DWORD ignored = 0;
      if (VirtualProtect(targets[i], kAtomicPatchBytes, PAGE_EXECUTE_READWRITE, &ignored)) {
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(targets[i]),
                              static_cast<LONG64>(result.original_bytes[i]));
        if (!FlushInstructionCache(GetCurrentProcess(), targets[i], kAtomicPatchBytes)) {
          result.rollback_ok = false;
        }
        result.written[i] = false;
      } else {
        result.rollback_ok = false;
      }
    }
    for (size_t i = 0; i < count; ++i) {
      if (!result.protection_touched[i]) continue;
      DWORD ignored = 0;
      if (!VirtualProtect(targets[i], kAtomicPatchBytes, result.original_protect[i], &ignored)) {
        result.rollback_ok = false;
      }
      result.protection_touched[i] = false;
    }
  } else {
    for (size_t i = 0; i < count; ++i) result.protection_touched[i] = false;
  }
  return result;
}

DWORD WINAPI WorkerThread(LPVOID) {
  // Configuration belongs to the worker's startup, before any wait. The DLL
  // does file I/O neither in DllMain nor after the game starts running.
  bool config_valid = true;
  const bool patch_mobile = IniBool(L"patch_is_mobile_platform", true, config_valid);
  const int adaptive_type = IniAdaptiveType(L"adaptive_device_type", -1, config_valid);
  const float max_indent = IniFloat(L"max_horizontal_indent", 200.0f, config_valid);
  const bool patch_max = IniBool(L"patch_max_horizontal_indent", true, config_valid);
  if (!config_valid) {
    AppendLog(L"invalid configuration value; no patches installed");
    return 0;
  }
  AppendLog(L"configuration read once by worker before waiting: patchMobile=%d adaptiveType=%d patchMax=%d max=%.0f",
            patch_mobile ? 1 : 0, adaptive_type, patch_max ? 1 : 0, max_indent);

  PatchSpec specs[kMaxPatches]{};
  size_t spec_count = 0;
  if (patch_mobile) {
    PatchSpec& spec = specs[spec_count++];
    spec.name = L"AppUtils.get_IsMobilePlatform() -> true";
    spec.rva = kRvaIsMobilePlatform;
    spec.expected = kExpectedIsMobilePlatform;
    const uint8_t code[] = {0xB0, 0x01, 0xC3};  // mov al,1 ; ret
    SetDirectReplacement(spec, code, sizeof(code));
  }
  if (adaptive_type >= 0) {
    PatchSpec& spec = specs[spec_count++];
    spec.name = L"AppUtils.get_UIAdaptiveDeviceType() -> override";
    spec.rva = kRvaGetUIAdaptiveDeviceType;
    spec.expected = kExpectedUIAdaptiveDeviceType;
    const uint32_t value = static_cast<uint32_t>(adaptive_type);
    const uint8_t code[] = {0xB8, static_cast<uint8_t>(value), static_cast<uint8_t>(value >> 8),
                            static_cast<uint8_t>(value >> 16), static_cast<uint8_t>(value >> 24), 0xC3};
    SetDirectReplacement(spec, code, sizeof(code));
  }
  if (patch_max) {
    PatchSpec& spec = specs[spec_count++];
    spec.name = L"UIAdaptUtils.GetMaxCustomHorizontalIndentValue() -> float override";
    spec.rva = kRvaGetMaxCustomHorizontalIndent;
    spec.expected = kExpectedGetMaxIndent;
    spec.float_trampoline = true;
    memcpy(&spec.float_bits, &max_indent, sizeof(spec.float_bits));
  }
  if (spec_count == 0) {
    AppendLog(L"no overrides enabled; exiting without changes");
    return 0;
  }

  HMODULE ga = nullptr;
  for (int i = 0; i < 600; ++i) {
    ga = GetModuleHandleW(L"GameAssembly.dll");
    if (ga) break;
    Sleep(100);
  }
  if (!ga) {
    AppendLog(L"GameAssembly.dll did not appear within 60s; no patches installed");
    return 0;
  }
  AppendLog(L"worker waiting for game window: module=%p, screen=%dx%d", ga,
            GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));

  bool saw_window = false;
  for (int i = 0; i < 900; ++i) {
    g_found_window = false;
    EnumWindows(FindOwnWindow, 0);
    if (g_found_window) {
      saw_window = true;
      break;
    }
    Sleep(100);
  }
  if (!saw_window) {
    AppendLog(L"window wait timed out; no patches installed");
    return 0;
  }
  Sleep(1500);

  uint8_t* targets[kMaxPatches]{};
  if (!PreflightTargets(ga, specs, targets, spec_count)) return 0;
  AppendLog(L"preflight passed for %llu enabled entry points", static_cast<unsigned long long>(spec_count));

  void* trampoline = nullptr;
  size_t float_index = spec_count;
  for (size_t i = 0; i < spec_count; ++i) {
    if (specs[i].float_trampoline) {
      float_index = i;
      break;
    }
  }
  if (float_index < spec_count) {
    PatchSpec& spec = specs[float_index];
    trampoline = AllocateTrampolineNear(targets[float_index]);
    if (!trampoline) {
      AppendLog(L"%ls: no near executable page available; no patches installed", spec.name);
      return 0;
    }
    uint8_t stub[16] = {
        0xB8, static_cast<uint8_t>(spec.float_bits), static_cast<uint8_t>(spec.float_bits >> 8),
        static_cast<uint8_t>(spec.float_bits >> 16), static_cast<uint8_t>(spec.float_bits >> 24),
        0x66, 0x0F, 0x6E, 0xC0, 0xC3};  // mov eax,bits ; movd xmm0,eax ; ret
    memcpy(trampoline, stub, sizeof(stub));
    if (!FlushInstructionCache(GetCurrentProcess(), trampoline, sizeof(stub))) {
      const DWORD flush_error = GetLastError();
      const BOOL freed = VirtualFree(trampoline, 0, MEM_RELEASE);
      AppendLog(L"trampoline cache flush failed (%lu); no patches installed; unused page freed=%d",
                flush_error, freed ? 1 : 0);
      return 0;
    }
    DWORD stub_old = 0;
    if (!VirtualProtect(trampoline, 0x1000, PAGE_EXECUTE_READ, &stub_old)) {
      const DWORD protect_error = GetLastError();
      const BOOL freed = VirtualFree(trampoline, 0, MEM_RELEASE);
      AppendLog(L"trampoline protection failed (%lu); no patches installed; unused page freed=%d",
                protect_error, freed ? 1 : 0);
      return 0;
    }
    const int64_t displacement = static_cast<int64_t>(reinterpret_cast<uintptr_t>(trampoline)) -
                                 (static_cast<int64_t>(reinterpret_cast<uintptr_t>(targets[float_index])) + 5);
    const int32_t relative = static_cast<int32_t>(displacement);
    spec.replacement[0] = 0xE9;
    memcpy(spec.replacement + 1, &relative, sizeof(relative));
    spec.replacement[5] = 0x90;
    spec.replacement[6] = 0x90;
    spec.replacement[7] = 0x90;
  }

  Installation outcome{};
  bool installed_during_attempt = false;
  for (int attempt = 1; attempt <= kMaxPatchAttempts; ++attempt) {
    OtherThreads other_threads;
    DWORD thread_error = ERROR_SUCCESS;
    if (!other_threads.SuspendStable(thread_error)) {
      other_threads.ResumeAll();
      other_threads.CloseAll();
      AppendLog(L"could not suspend a stable thread set (attempt %d, error %lu); no patches installed",
                attempt, thread_error);
      return 0;
    }
    DWORD context_error = ERROR_SUCCESS;
    DWORD hit_tid = 0;
    uintptr_t hit_rip = 0;
    size_t hit_index = 0;
    if (!other_threads.CheckInstructionPointers(targets, spec_count, context_error, hit_tid, hit_rip,
                                                hit_index)) {
      const size_t other_count = other_threads.size();
      other_threads.ResumeAll();
      other_threads.CloseAll();
      if (context_error != ERROR_SUCCESS) {
        AppendLog(L"GetThreadContext failed (%lu); no patches installed", context_error);
        return 0;
      }
      AppendLog(L"patch attempt %d deferred: thread %lu RIP %p is inside the overwrite range of %ls (%llu other threads)",
                attempt, hit_tid, reinterpret_cast<void*>(hit_rip), specs[hit_index].name,
                static_cast<unsigned long long>(other_count));
      if (attempt == kMaxPatchAttempts) {
        AppendLog(L"no quiescent moment after %d attempts; no patches installed", kMaxPatchAttempts);
        return 0;
      }
      Sleep(5);
      continue;
    }
    outcome = ApplyWhileSuspended(specs, targets, spec_count);
    const size_t total_threads = other_threads.size();
    other_threads.ResumeAll();
    other_threads.CloseAll();
    installed_during_attempt = true;
    AppendLog(L"installation synchronized: suspended %llu other threads with verified safe RIPs",
              static_cast<unsigned long long>(total_threads));
    break;
  }
  if (!installed_during_attempt) {
    AppendLog(L"no installation attempt completed; no patches installed");
    return 0;
  }

  if (!outcome.ok) {
    AppendLog(L"%ls: FAILED at %p (error %lu); rollback=%ls",
              specs[outcome.failed_index].name, targets[outcome.failed_index], outcome.error,
              outcome.rollback_ok ? L"complete; no patches remain" : L"INCOMPLETE");
    return 0;
  }

  for (size_t i = 0; i < spec_count; ++i) {
    AppendLog(L"%ls: patched atomically at %p (base=%p, rva=0x%llX, %llu bytes)", specs[i].name,
              targets[i], ga, static_cast<unsigned long long>(specs[i].rva),
              static_cast<unsigned long long>(kAtomicPatchBytes));
  }
  if (trampoline) {
    AppendLog(L"float trampoline: %p", trampoline);
  }
  AppendLog(L"worker finished: all enabled overrides installed");
  return 0;
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
  if (reason == DLL_PROCESS_ATTACH) {
    g_self = instance;
    DisableThreadLibraryCalls(instance);
    wchar_t path[MAX_PATH * 4]{};
    DWORD n = GetModuleFileNameW(instance, path, _countof(path));
    if (n == 0 || n >= _countof(path)) return FALSE;
    std::wstring full(path, n);
    size_t slash = full.find_last_of(L"\\/");
    g_folder = slash == std::wstring::npos ? L"." : full.substr(0, slash);
    InitializeCriticalSection(&g_log_lock);
    g_log_lock_ready = true;
    AppendLog(L"DLL_PROCESS_ATTACH module=%ls", full.c_str());
    HANDLE thread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
    if (thread) CloseHandle(thread);
  }
  return TRUE;
}

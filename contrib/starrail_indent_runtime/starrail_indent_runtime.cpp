// StarRail 4.7.0 touch-indent experiment.
//
// This is a process-local experiment loaded into StarRail by an existing
// injector. It changes no bytes on disk. The targeted native methods are
// patched only when their first instruction bytes match the 4.7.0 build
// recorded below. Kill the game to discard the patches.

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <cstdlib>
#include <cwchar>
#include <string>

namespace {

constexpr wchar_t kLogFile[] = L"starrail_indent_runtime.log";
constexpr wchar_t kConfigFile[] = L"starrail_indent_runtime.ini";
constexpr wchar_t kWindowClass[] = L"UnityWndClass";

// RVAs from the locally extracted 4.7.0 metadata (GameAssembly.dll image base
// is normally 0x180000000, but always read the base returned by the loader).
constexpr uintptr_t kRvaIsMobilePlatform = 0x1CA93D20;
constexpr uintptr_t kRvaGetUIAdaptiveDeviceType = 0x1CA993C0;
constexpr uintptr_t kRvaGetMaxCustomHorizontalIndent = 0x1A0E8130;

constexpr uint8_t kExpectedIsMobilePlatform[12] = {
    0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D, 0xDA, 0xDE, 0x5B, 0xED, 0x00, 0x75};
constexpr uint8_t kExpectedUIAdaptiveDeviceType[12] = {
    0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D, 0x7E, 0x88, 0x5B, 0xED, 0x00, 0x75};
constexpr uint8_t kExpectedGetMaxIndent[12] = {
    0x56, 0x48, 0x83, 0xEC, 0x30, 0x0F, 0x29, 0x74, 0x24, 0x20, 0x80, 0x3D};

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
  _snwprintf_s(line, _countof(line), _TRUNCATE, L"%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu [starrail-indent] %s\r\n",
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

std::wstring IniString(const wchar_t* key, const wchar_t* fallback) {
  wchar_t buf[256]{};
  std::wstring path = g_folder + L"\\" + kConfigFile;
  GetPrivateProfileStringW(L"experiment", key, fallback, buf, _countof(buf), path.c_str());
  return buf;
}

int IniInt(const wchar_t* key, int fallback) {
  std::wstring s = IniString(key, L"");
  if (s.empty()) return fallback;
  wchar_t* end = nullptr;
  long v = wcstol(s.c_str(), &end, 0);
  return end == s.c_str() ? fallback : static_cast<int>(v);
}

bool IniBool(const wchar_t* key, bool fallback) {
  wchar_t buf[32]{};
  std::wstring s = IniString(key, fallback ? L"1" : L"0");
  if (s.empty()) return fallback;
  wcscpy_s(buf, s.c_str());
  _wcslwr_s(buf, _countof(buf));
  return wcscmp(buf, L"1") == 0 || wcscmp(buf, L"true") == 0 || wcscmp(buf, L"yes") == 0 ||
         wcscmp(buf, L"on") == 0;
}

float IniFloat(const wchar_t* key, float fallback) {
  std::wstring s = IniString(key, L"");
  if (s.empty()) return fallback;
  wchar_t* end = nullptr;
  double v = wcstod(s.c_str(), &end);
  if (end == s.c_str() || !(v > 0.0) || !(v < 100000.0)) return fallback;
  return static_cast<float>(v);
}

void HexBytes(const uint8_t* p, size_t n, wchar_t* out, size_t out_count) {
  out[0] = 0;
  size_t used = 0;
  for (size_t i = 0; i < n && used + 4 < out_count; ++i) {
    used += _snwprintf_s(out + used, out_count - used, _TRUNCATE, L"%02X ", p[i]);
  }
}

bool InstallPatch(const wchar_t* name, uintptr_t rva, const uint8_t* expected, size_t check_len,
                  const uint8_t* replacement, size_t patch_len) {
  HMODULE ga = GetModuleHandleW(L"GameAssembly.dll");
  if (!ga) {
    AppendLog(L"%ls: GameAssembly.dll not loaded", name);
    return false;
  }
  uint8_t* target = reinterpret_cast<uint8_t*>(reinterpret_cast<uintptr_t>(ga) + rva);
  __try {
    if (memcmp(target, expected, check_len) != 0) {
      wchar_t got[96]{};
      HexBytes(target, check_len, got, _countof(got));
      AppendLog(L"%ls: REFUSED: unexpected entry bytes at %p (got %ls); not 4.7.0 layout", name,
                target, got);
      return false;
    }
    DWORD old = 0;
    if (!VirtualProtect(target, patch_len, PAGE_EXECUTE_READWRITE, &old)) {
      AppendLog(L"%ls: VirtualProtect failed (%lu)", name, GetLastError());
      return false;
    }
    bool ok = true;
    SIZE_T done = 0;
    if (!WriteProcessMemory(GetCurrentProcess(), target, replacement, patch_len, &done) ||
        done != patch_len) {
      AppendLog(L"%ls: WriteProcessMemory failed (%lu), wrote %llu of %llu", name, GetLastError(),
                static_cast<unsigned long long>(done), static_cast<unsigned long long>(patch_len));
      ok = false;
    }
    DWORD ignored = 0;
    VirtualProtect(target, patch_len, old, &ignored);
    if (ok) FlushInstructionCache(GetCurrentProcess(), target, patch_len);
    AppendLog(L"%ls: %ls at %p (base=%p, rva=0x%llX, %llu bytes)", name, ok ? L"patched" : L"FAILED",
              target, ga, static_cast<unsigned long long>(rva), static_cast<unsigned long long>(patch_len));
    return ok;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    AppendLog(L"%ls: exception reading/writing target (0x%08lX)", name, GetExceptionCode());
    return false;
  }
}

bool IsOwnVisibleWindow(HWND hwnd) {
  DWORD pid = 0;
  GetWindowThreadProcessId(hwnd, &pid);
  if (pid != GetCurrentProcessId() || !IsWindowVisible(hwnd)) return false;
  wchar_t cls[128]{};
  GetClassNameW(hwnd, cls, _countof(cls));
  // Avoid matching temporary launcher helpers; the Unity game window is the
  // one with an actual client area.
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

DWORD WINAPI WorkerThread(LPVOID) {
  HMODULE ga = nullptr;
  for (int i = 0; i < 600; ++i) {
    ga = GetModuleHandleW(L"GameAssembly.dll");
    if (ga) break;
    Sleep(100);
  }
  if (!ga) {
    AppendLog(L"GameAssembly.dll did not appear within 60s; no patches");
    return 0;
  }
  AppendLog(L"worker start: module=%p, screen=%dx%d", ga, GetSystemMetrics(SM_CXSCREEN),
            GetSystemMetrics(SM_CYSCREEN));

  // Let the engine finish its first frame and input-window creation before
  // changing code. Settings are opened much later, so these early getters are
  // already redirected if anything calls them during startup.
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
  Sleep(1500);
  AppendLog(L"window wait finished: saw_unity_class=%d; installing requested overrides", saw_window ? 1 : 0);

  const bool patchMobile = IniBool(L"patch_is_mobile_platform", true);
  const int adaptiveType = IniInt(L"adaptive_device_type", -1);
  const float maxIndent = IniFloat(L"max_horizontal_indent", 200.0f);
  const bool patchMax = IniBool(L"patch_max_horizontal_indent", true);

  if (patchMobile) {
    const uint8_t code[] = {0xB0, 0x01, 0xC3};  // mov al,1 ; ret
    InstallPatch(L"AppUtils.get_IsMobilePlatform() -> true", kRvaIsMobilePlatform,
                 kExpectedIsMobilePlatform, sizeof(kExpectedIsMobilePlatform), code, sizeof(code));
  }
  if (adaptiveType >= 0) {
    uint32_t v = static_cast<uint32_t>(adaptiveType);
    const uint8_t code[] = {0xB8, static_cast<uint8_t>(v), static_cast<uint8_t>(v >> 8),
                            static_cast<uint8_t>(v >> 16), static_cast<uint8_t>(v >> 24), 0xC3};
    InstallPatch(L"AppUtils.get_UIAdaptiveDeviceType() -> override", kRvaGetUIAdaptiveDeviceType,
                 kExpectedUIAdaptiveDeviceType, sizeof(kExpectedUIAdaptiveDeviceType), code, sizeof(code));
  }
  if (patchMax) {
    uint32_t bits = 0;
    memcpy(&bits, &maxIndent, sizeof(bits));
    const uint8_t code[] = {0xB8, static_cast<uint8_t>(bits), static_cast<uint8_t>(bits >> 8),
                            static_cast<uint8_t>(bits >> 16), static_cast<uint8_t>(bits >> 24),
                            0x66, 0x0F, 0x6E, 0xC0, 0xC3};  // mov eax,bits ; movd xmm0,eax ; ret
    InstallPatch(L"UIAdaptUtils.GetMaxCustomHorizontalIndentValue() -> float override",
                 kRvaGetMaxCustomHorizontalIndent, kExpectedGetMaxIndent, sizeof(kExpectedGetMaxIndent),
                 code, sizeof(code));
  }
  AppendLog(L"worker finished: patchMobile=%d adaptiveType=%d patchMax=%d max=%.0f (configuration is read once at launch)",
            patchMobile ? 1 : 0, adaptiveType, patchMax ? 1 : 0, maxIndent);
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

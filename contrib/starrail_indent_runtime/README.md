# StarRail Indent Runtime (experimental, opt-in)

This optional plugin exposes the native **自定义边距 / Custom indent** setting in
the Windows StarRail touch UI and selects the game's Phone UI adaptation so
that the setting actually applies to the HUD.

It is independent of the FPS unlocker. Nothing is loaded unless you explicitly
pass its DLL to the existing `-loadlib` option.

## Scope and status

- Tested with StarRail **4.7.0 CN** on Windows, using the bundled **2.9.4**
  unlocker with Sunshine/Moonlight at **2800x1260**.
- With only the PC/Default adaptation the native slider is visible but moving
  it does not move the HUD. With Phone adaptation, slider value `94` moved the
  exploration HUD notification anchors inward by about 94 screen pixels on
  both sides. This was a direct screenshot measurement on one game build and
  one resolution; other HUD states and resolutions were not independently
  measured.
- The offsets are build-specific and currently verified only for 4.7.0. Before
  changing any code, the DLL checks every enabled entry point. It refuses the
  whole installation on a mismatch or failure and does not guess addresses.
- This is not an official game feature or a supported way to bypass
  anti-cheat. Injecting code and changing UI adaptation can carry account and
  stability risk. Do not use it unless you accept that risk.

## Build (x64)

Use an x64 MSVC environment:

```powershell
cmake -S contrib/starrail_indent_runtime -B build-starrail-indent -A x64
cmake --build build-starrail-indent --config Release
```

Keep the produced `starrail_indent_runtime.dll` and
`starrail_indent_runtime.ini` together in any folder outside the game folder.

## Use

Close StarRail first. Run the unlocker as administrator and pass the plugin
through its existing loader option:

```powershell
unlocker.exe -HKSR -EnableMobileUI -loadlib "C:\path\to\starrail_indent_runtime.dll"
```

Select **Cancel** on the unlocker's `Load Info` question to use normal
`LoadLibraryW` loading; that is the path tested here. Then open
**设置 → 其他 → 自定义边距**. Changes are written by the game to its normal
graphics settings.

Do not put the unlocker, plugin, or its config inside the game folder.

## Configuration

`starrail_indent_runtime.ini` sits beside the DLL. The background worker reads
it once, immediately after it starts and **before** waiting for the game
module or window. It is not a snapshot taken at the moment of
`DLL_PROCESS_ATTACH`; edit the INI only while the game is closed. An unknown,
malformed, or overlong value is logged and aborts the installation instead of
falling back to a partial set of overrides.

| key | tested value | meaning |
|---|---:|---|
| `patch_is_mobile_platform` | `1` | Enables the mobile-platform checks needed for the native settings row. This changes a broad game-wide platform query; do not disable it and expect Phone adaptation to behave normally. |
| `patch_max_horizontal_indent` | `1` | Allows exposing the native slider. |
| `max_horizontal_indent` | `200` | Positive value returned by the patched `UIAdaptUtils.GetMaxCustomHorizontalIndentValue`. This is an experiment cap, not the stock maximum. |
| `adaptive_device_type` | `2` | `2` = Phone (needed for actual HUD movement); `-1` leaves the stock PC/Default type (slider-only, does not move the HUD in the test). |

With the shipped INI, all three entry patches are enabled. With no INI, the
code defaults to `adaptive_device_type=-1`; copy the INI next to the DLL and
set it to `2`.

## How it works

The worker waits up to 90 seconds for a visible top-level window owned by this
process whose class is exactly `UnityWndClass` and whose client area is larger
than 320x200. If the wait times out it exits without changing memory.

After that window exists, the DLL validates all enabled entry points in
`GameAssembly.dll` before writing anything. An entry must be 8-byte aligned
and match its recorded 12-byte fingerprint. Only if every enabled check passes
does it install the following in-memory overrides:

1. `RPG.Client.AppUtils.get_IsMobilePlatform` returns true.
2. `RPG.Client.AppUtils.get_UIAdaptiveDeviceType` returns `Phone`.
3. `RPG.Client.UIAdaptUtils.GetMaxCustomHorizontalIndentValue` returns the
   configured positive float.

The first two overrides fit in one aligned 8-byte block (their short return
sequences plus NOP padding). The float override uses a 5-byte relative jump
to a small executable trampoline allocated in a free page within rel32 reach.
The other threads are temporarily suspended while the final check, page
protection changes, 8-byte `InterlockedExchange64` writes, instruction-cache
flushes, and protection restoration take place. A failure restores every byte
and page protection touched by the attempt before threads resume. New threads
created after the thread snapshot are not suspended; their first read of an
entry sees either the complete old 8-byte block or the complete new one.

The native `Phone.json` UI-adaptation rules handle the HUD inset. The DLL does
not write the resolution, draw custom margins, modify any file on disk, or
implement a replacement HUD. The runtime log `starrail_indent_runtime.log` is
written beside the DLL and records the configuration, window wait, preflight,
suspension count, and atomic patch result.

## Rollback

Close the game to discard the in-memory patches. Restore the slider to your
preferred value (or its previous value) before exiting if needed. The saved
graphics preference is ordinary game configuration and remains after the
process exits.

## Known limitations

- Forced `IsMobilePlatform` and Phone adaptation are process-wide, not limited
  to the settings screen. Other mobile-only UI code may take different paths.
- Installation briefly suspends the game's other threads while patching, which
  can cause a short pause. The plugin allocates one executable trampoline page
  for the float override and leaves it mapped for the life of the process.
- If any required entry point, alignment check, thread suspension, memory
  protection change, atomic write, or cache flush fails, no override from the
  attempt is left active. Rollback can itself fail only if the OS refuses to
  restore the page protection it granted moments earlier; that case is logged
  as `rollback=INCOMPLETE`.
- The three numeric RVAs are specific to the tested 4.7.0 build. A newer game
  update will make the byte guard refuse instead of applying them; a new
  version needs a new audit and updated constants.
- `max_horizontal_indent=200` is an experiment convenience. Allowing values
  above the game's stock range may produce layouts the game did not intend.
- A target value of `168` for 168 px per side is a suggested follow-up from
  the measured 1:1 behavior at 94, not a measured result in this package.

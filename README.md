<div align="center">

<img src="assets/veripane-banner.svg" alt="VeriPane for Windows" width="840">

# VeriPane for Windows

**Verified Windows-native Computer-Use MCP Plugin & Desktop Agent** *(formerly Skydive)*.  
**9.2 ms DXGI capture · 3.9 ms SendInput clicks · 0.92 s warm 3-app E2E (0.69 s best) · 128 ms Calculator UIA · Offline Dual-Polarity Windows OCR (33.6 ms) · Smart App Control Ready.**

<p>
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="#quick-start-one-click-mcp">Quick Start &amp; MCP</a> ·
  <a href="#measured-benchmarks">Benchmarks</a> ·
  <a href="#unseen-app-grounding--paint-flood-guard">Arbitrary Apps</a> ·
  <a href="#bring-your-own-model-byom">Models</a> ·
  <a href="#four-tier-safety-architecture">Safety</a> ·
  <a href="#portable-packaging--smart-app-control">Packaging</a> ·
  <a href="#faq">FAQ</a>
</p>

<p>
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-111827?style=flat-square">
  <img alt="Capture: 9.2ms DXGI" src="https://img.shields.io/badge/DXGI%20capture-9.2%20ms-0284C7?style=flat-square">
  <img alt="Stability: 20/20" src="https://img.shields.io/badge/3--app%20stability-20%2F20%20(2.52s)-059669?style=flat-square">
  <img alt="MCP: 11 Tools" src="https://img.shields.io/badge/MCP-stdio%20%2B%20HTTP%20(11%20tools)-6D28D9?style=flat-square">
</p>

<img src="assets/veripane-demo.gif" alt="VeriPane live workflow: UIA rectangle drawing, pre-action flood-leak guard, enclosed fill, and 4.1ms hardware E-Stop" width="680">

<sub>Workflow preview: UIA-grounded shape drawing -> pre-action flood-leak guard -> verified enclosed fill -> 4.1 ms hardware kill-switch with local HUD reset (excluded from capture via <code>WDA_EXCLUDEFROMCAPTURE</code>).</sub>

</div>

---

## Why VeriPane for Windows?

Most computer-use agents either lock you to macOS and a \$100+/mo subscription, rely on slow full-screen polling without verifying what actually happened, or break immediately on Windows 11 machines with **Smart App Control (SAC)** enforced.

**VeriPane for Windows** is built from the ground up as a **Windows-first Computer-Use MCP Plugin** for coding agents (**Claude Code**, **Codex**, **Cursor**, **Antigravity**) and standalone workflows:

- **Sub-10ms Windows Core**: Pure-`ctypes` DirectX 11 **DXGI Desktop Duplication** (`d3d11.dll` + `dxgi.dll`) with single-pass 2D `uint32` gather (**9.23–9.70 ms p50** strictly dirty-frame `3440×1440 → 1280×536` JPEG, **1.70× faster downscale**), **3.98 ms** `SendInput` clicks, **0.54 ms** window lookup (**1.94× faster**), and **13.65 ms/step** (~73 steps/s) full local control loops — plus a companion ~1.2 MB native Rust engine in `core/` (CI-verified on `windows-latest`) and reproducible **`veripane bench --json`** v2 suite covering Capture, Window List, COM UIA, SoM, Verifier, Windows OCR, SendInput, and E-Stop.
- **Offline SAC-Safe Voice & Natural-Language Planning (`4.63×` Faster Resampler · `5.13×` Faster Stop-Phrase Prefilter)**: Pure `numpy` + `onnxruntime` **SenseVoiceSmall int8 ONNX** offline STT (`41–197 ms`/utterance, zero `ctranslate2` unsigned binaries, O(N) uniform-grid `resample_linear` **4.63× faster**, bit-exact zero-index `_fbank80`+`_lfr` **1.17× faster**, and exact C-prefilter `is_stop_phrase` **5.13× faster**) paired with a general NL intent/spoken-math planner (**25/25 = 100.0%** across colloquial, omitted, inverted, filler-heavy & spoken Chinese math phrasings), **2.94–4.21 s** voice-to-3-app E2E, and **42.5–45.2 ms** mid-execution voice-stop trigger.
- **74-Primitive Zero-Coordinate Suite — Sub-2ms Taskbar Geometry, Alignment & Explorer Shell Sentinel (`read_taskbar_and_shell_settings`, `1.12–2.19 ms`, `0.38 ms` raw, `shell32.dll` `SHAppBarMessage` + `winreg`, zero pinned-app/recent-file PII), Sub-1ms Font Smoothing, ClearType & UI Font-Size Sentinel (`read_font_and_cleartype_settings`, `0.71–1.77 ms`, `0.029 ms` raw, `user32.dll` + `gdi32.dll`, zero font-name/path PII), Sub-1ms Airplane Mode, Wi-Fi & Bluetooth Radio Sentinel (`read_wireless_and_bluetooth_radios`, `1.01–4.70 ms`, `0.12 ms` raw, `wlanapi.dll` + `bthprops.cpl` + `winreg`, zero SSID/BSSID/MAC/device-name PII), Windows Session, Console/RDP & Lock-State Sentinel (`read_windows_session_info`, `2.88–6.16 ms`, `1.54 ms` raw, `wtsapi32.dll` + `kernel32.dll`, zero username/domain/IP/station PII), Sub-1ms Windows Security, UAC, UIPI, Firewall, Defender & Smart App Control Posture Sentinel (`read_security_and_defender_posture`, `0.88–1.75 ms`, `0.15 ms` raw, `winreg` + `advapi32.dll`, zero SID/rule/exclusion PII), DXGI GPU, VRAM, WARP-Fallback & Capture-Readiness Sentinel (`read_gpu_and_graphics_adapters`, `1.21–2.41 ms`, `0.41 ms` raw warm, `dxgi.dll` `IDXGIFactory1`, zero LUID/PCI-ID/driver-path PII), Sleep, Display-Off, Hibernate & Screensaver Timeout Sentinel (`read_sleep_and_display_timeouts`, `2.34–3.34 ms`, `1.35 ms` raw, `powrprof.dll` + `kernel32.dll` + `user32.dll`, zero GUID/serial PII), Sub-1ms Camera, Microphone & Location Privacy Sentinel (`read_media_and_camera_privacy`, `1.24–2.07 ms`, `0.40 ms` raw, pure stdlib `winreg`, zero camera LED activation & zero app-name/path PII), Curated Default Apps & Protocol Handler Sentinel (`read_default_apps`, `3.70–30.27 ms`, `shlwapi.dll` `AssocQueryStringW`, zero path/user-profile PII), Sub-1ms Windows OS Kernel, Smart App Control, Pending-Reboot & Hardware Sentinel (`read_os_and_hardware_profile`, `0.72–1.58 ms`, `ntdll.dll` `RtlGetVersion` + `kernel32.dll` + `winreg`, zero PII), Curated 14-Service Windows Core Services Sentinel (`read_windows_services`, `1.05–2.93 ms`, `advapi32.dll` SCM, zero third-party/path/account PII), Sub-1ms Display HDR, WCG, SDR White Level & Night Light Sentinel (`read_display_hdr_and_nightlight`, `0.79–1.43 ms`, `user32.dll` DisplayConfig + `winreg`, zero PII), Sub-1ms Accessibility, Keyboard-Assist & Text-Scale Sentinel (`read_accessibility_settings`, `0.83–1.53 ms`, `user32.dll` + `winreg`, zero PII), Zero-UNC/IP Printer & Spooler Queue Sentinel (`read_printer_status`, `10.63–16.99 ms`, `winspool.drv`, zero UNC/IP/job-title PII), Sub-1ms Focus Assist, Do-Not-Disturb & Presentation-Mode Sentinel (`read_notification_dnd`, `0.86–1.68 ms`, `shell32.dll` + `ntdll.dll` WNF, zero notification content PII), Zero-PII Virtual Desktop Topology & Window-Placement Sentinel (`read_virtual_desktop`, `10.31–14.50 ms`, COM `IVirtualDesktopManager` + `winreg`, zero raw GUIDs / custom names), Sub-1ms Power Plan, AC/Battery, Platform Role & Uptime Sentinel (`read_power_profile`, `0.91–1.59 ms`, zero GUID/serial PII), ~1ms True Z-Order Stack, Occlusion & Point-Ownership Sentinel (`read_window_zorder`, `1.32–2.60 ms`, exact 2D union occlusion + Tier-3 title redaction), Sub-1ms Display Refresh Rate, Orientation & RDP Sentinel (`read_screen_orientation`, `0.75–1.43 ms`, zero EDID/serial exposure), Sub-1ms Input Hardware & Button-Swap Sentinel (`read_input_devices`, `0.75–1.60 ms`, zero VID/PID/serial exposure), Sub-1ms UI Language, Locale, Format & Timezone Sentinel (`read_system_locale`, `0.75–1.51 ms`, zero PII exposure), Sub-1ms Display Theme, Dark Mode, High-Contrast & Taskbar Sentinel (`read_display_theme`, `0.86–1.52 ms`, zero wallpaper/account exposure), Sub-1ms Disk Space & Free-Quota Sentinel (`read_disk_space`, `0.76–1.37 ms`, zero label/serial/UNC exposure), Zero-Cmdline Process & Memory Sentinel (`read_process_list`, `7.40–7.50 ms`, zero command-line/path exposure), Zero-Packet Network & Interface Telemetry (`read_network_state`, `2.33–13.17 ms`, zero IP/proxy-URL leak), Taskbar & System-Tray Icon Inspector (`read_tray_icons`, `27.30–41.81 ms`), Core Audio Output/Mic Volume, Mute & Peak-Meter Inspector (`read_audio_state`, `3.57–7.50 ms`), ~1ms Privacy-Safe Clipboard Metadata Inspector (`read_clipboard_meta`, `1.88–1.89 ms`, zero raw text exposure), ~1ms Window Health, Hung, UIPI Elevation & DWM Bounds Inspector (`read_window_state`, `1.20–2.44 ms`), Non-Dismissing Active Menu Inspector (`read_active_menu`, `15.40–22.43 ms`), Sub-1ms System Health, Idle, Lock-Screen, Power & RAM Inspector (`read_system_metrics`, `0.96–1.25 ms`), ~1ms Keyboard Locale, Locks, Modifiers & IME Inspector (`read_keyboard_state`, `1.08–1.21 ms`), ~1ms Cursor Shape & Busy-Spinner Inspector (`read_cursor_state`, `1.07–1.43 ms`), Scroll Position & Viewport Reader (`read_scroll_position`, `24.85–25.87 ms`), Live ToolTip Reader (`read_tooltip`, `12.24–12.98 ms`), ProgressBar & Marquee Reader (`read_progress_bar`, `19.53–20.89 ms`), Pixel/Region Color Sampler (`read_pixel_color`, `10.18–45.85 ms`), StatusBar & Telemetry Strip Reader (`read_status_bar`, `15.38–17.17 ms`), Sub-3ms Caret & GUI Thread Inspector (`read_caret_position`, `2.63–2.99 ms`), Modal Dialog & WindowPattern Detector (`read_active_dialog`, `12.34–13.02 ms`), Nested Hierarchical UIA DOM Tree (`read_control_tree`, `30.87–32.73 ms`), Sub-4ms Zero-Clipboard Document/Selection Reader (`read_text_selection`, `3.10–3.65 ms`), Zero-Cursor COM UIA Quintet (`select_list_item` + `scroll_control` + `set_value` + `focus_control` + `invoke_control`), Sub-5ms Focus Inspector (`read_focused_control`), Multi-Monitor & DPI Inventory (`read_monitors` + `veripane inspect`), Desktop Window Inventory (`read_window_list` + `veripane windows`, `0.33 ms/call` live), Atomic Form Filler (`fill_form`), Live Control-State Inspector (`read_control_state`), 12.8×–13.3× Faster MenuBar Matcher (`invoke_menu_bar`), Tree Navigation (`expand_tree`), Multi-Tab Switching (`select_tab`), Lossless Sliders (`set_slider`), Right-Click Context Menus (`context_menu`), Structured Tables (`read_table`, 1.82×–1.86× faster `_finalize_table`), Open/Save Dialogs (`file_dialog`, 3.63× faster), Offline Playbook Linter (`veripane validate`), 9.09× Faster Semantic Recorder (`veripane record`) & `veripane run --var` + `veripane audit-replay` (`launch_app`, `focus_window`, `window_arrange`, `close_window`, `clipboard_ops`, `file_dialog`, `read_table`, `context_menu`, `set_slider`, `select_tab`, `expand_tree`, `invoke_menu_bar`, `read_control_state`, `read_focused_control`, `read_text_selection`, `read_control_tree`, `read_active_dialog`, `read_caret_position`, `read_status_bar`, `read_pixel_color`, `read_progress_bar`, `read_tooltip`, `read_scroll_position`, `read_cursor_state`, `read_keyboard_state`, `read_system_metrics`, `read_active_menu`, `read_window_state`, `read_clipboard_meta`, `read_audio_state`, `read_tray_icons`, `read_network_state`, `read_process_list`, `read_disk_space`, `read_display_theme`, `read_system_locale`, `read_input_devices`, `read_screen_orientation`, `read_window_zorder`, `read_power_profile`, `read_virtual_desktop`, `read_notification_dnd`, `read_printer_status`, `read_accessibility_settings`, `read_display_hdr_and_nightlight`, `read_windows_services`, `read_os_and_hardware_profile`, `read_default_apps`, `read_media_and_camera_privacy`, `read_sleep_and_display_timeouts`, `read_gpu_and_graphics_adapters`, `read_security_and_defender_posture`, `read_windows_session_info`, `read_wireless_and_bluetooth_radios`, `read_font_and_cleartype_settings`, `read_taskbar_and_shell_settings`, `fill_form`, `read_window_list`, `read_monitors`, `invoke_control`, `focus_control`, `set_value`, `scroll_control`, `select_list_item`, `scroll_until`, `click_text`, `hover_text`, `drag_text`, `set_toggle`, `select_option`, `type_into`, `wait_until`, `assert_screen`, `read_text`)**: Query live Windows Taskbar dock edge (`bottom`/`top`/`left`/`right`), exact pixel & `[0, 1000]` normalized bounding box, auto-hide state, Windows 11 center/left alignment, search-box mode & Explorer file-extension/hidden-file settings via pure `shell32.dll` (`SHAppBarMessage`) + `winreg` **with zero pinned-app, recent-file, Jump List, or username PII** in **`1.12–2.19 ms`** (`0.38 ms` raw, `read_taskbar_and_shell_settings`), query Windows font smoothing, ClearType subpixel rendering, contrast gamma, RGB/BGR subpixel orientation, system DPI scale, non-client UI font sizes (pt) & `ocr_text_rendering_quality` via pure `user32.dll` + `gdi32.dll` **with zero installed-font enumeration, font-family names, or file-path PII** in **`0.71–1.77 ms`** (`0.029 ms` raw, `read_font_and_cleartype_settings`), query Windows Airplane Mode (`SystemRadioState`), Wi-Fi service / adapter / PHY hardware & software radio switches (`wlanapi.dll`), and local Bluetooth radio presence / connectable / discoverable state (`bthprops.cpl`) **with zero Wi-Fi SSIDs, BSSIDs, MAC addresses, adapter GUIDs, or Bluetooth device-name PII** in **`1.01–4.70 ms`** (`0.12 ms` raw, `read_wireless_and_bluetooth_radios`), query Windows Terminal Services session ID, active physical Console vs RDP protocol, connect state, architecture-safe `WTSSessionInfoEx` lock-screen flag (`session_locked`), aggregate active/disconnected session counts & `interactive_desktop_ready` via pure `wtsapi32.dll` + `kernel32.dll` **with zero usernames, domain names, client hostnames, IP addresses, or WinStation paths PII** in **`2.88–6.16 ms`** (`1.54 ms` raw, `read_windows_session_info`), query Windows UAC & Secure-Desktop prompt policy, live process UIPI elevation (`OpenProcessToken` + `TokenElevation`), Domain/Private/Public Windows Firewall profiles, Defender Real-Time & Tamper Protection, Smart App Control state (`enforced`/`evaluation`/`off`), RDP server exposure & Developer Mode via pure `winreg` + `advapi32.dll` **with zero usernames, SIDs, firewall rules, exclusion paths, or threat-name PII** in **`0.88–1.75 ms`** (`0.15 ms` raw, `read_security_and_defender_posture`), query live DirectX DXGI graphics adapters, hardware GPU vs Microsoft Basic Render Driver (WARP) fallback detection, primary/total dedicated VRAM GiB, vendor category, attached display output counts, and `dxgi_capture_ready` via pure `dxgi.dll` (self-refreshing TLS `IDXGIFactory1` with `IsCurrent()`) **with zero LUID, PCI DeviceId/SubSysId, serial, or driver-path PII** in **`1.21–2.41 ms`** (`0.41 ms` raw warm, `read_gpu_and_graphics_adapters`), query live Windows AC/DC display-off (`VIDEOIDLE`), system sleep (`STANDBYIDLE`), hibernate (`HIBERNATEIDLE`), wake-timer, lid-close, and screensaver-lock timeouts plus `safe_for_unattended_run` via pure `powrprof.dll` + `kernel32.dll` + `user32.dll` **with zero raw power-scheme GUID, custom plan name, or serial PII** in **`2.34–3.34 ms`** (`1.35 ms` raw, `read_sleep_and_display_timeouts`), query Windows camera (`webcam`), `microphone`, and `location` OS privacy consent policies (`allow`/`deny`) plus real-time `*_in_use` & `in_active_call_or_recording` activity flags from `CapabilityAccessManager\ConsentStore` via pure stdlib `winreg` **without touching camera/mic hardware (camera LED stays off) and with zero app names, paths, or timestamps PII** in **`1.24–2.07 ms`** (`0.40 ms` raw, `read_media_and_camera_privacy`), query registered default handler friendly names, sanitized ProgIDs & Open-With picker flags across a curated 13-target standard desktop whitelist (`http`, `https`, `mailto`, `.txt`, `.pdf`, `.html`, `.png`, `.jpg`, `.csv`, `.json`, `.xlsx`, `.docx`, `.zip`) via pure `shlwapi.dll` (`AssocQueryStringW`) **with zero full paths or user-profile PII** in **`3.70–30.27 ms`** (`read_default_apps`), query true unshimmed Windows OS kernel version & build (`ntdll.RtlGetVersion`), `os_family` (`windows_11`/`windows_10`), `os_display_version` (`26H2`), CPU architecture & logical core count, physical RAM GiB, UEFI/BIOS firmware, Safe Mode boot flag, **Windows Smart App Control policy state (`enforced`/`evaluation`/`off`)**, and **Windows Update / CBS `reboot_pending`** **with zero hostname/username/serial/product-key/MAC PII** in **`0.72–1.58 ms`** (`read_os_and_hardware_profile`), query a strict curated whitelist of 14 desktop-critical Windows core services (`Spooler`, `Audiosrv`, `AudioEndpointBuilder`, `Themes`, `WSearch`, `WinDefend`, `mpssvc`, `NlaSvc`, `Dnscache`, `Dhcp`, `LanmanWorkstation`, `BITS`, `wuauserv`, `TermService`) via pure `advapi32.dll` (`OpenSCManagerW` + `QueryServiceStatusEx`) **with zero third-party service probing and zero binary-path/account/CLI PII** in **`1.05–2.93 ms`** (`read_windows_services`), query active display HDR (`advanced_color_supported`/`advanced_color_enabled`), Wide Color Gamut, SDR white level (nits), bits-per-color-channel, refresh rate, output connector technology, Windows Night Light blue-light filter & combined `color_shift_active` via pure `user32.dll` (`QueryDisplayConfig` / `DisplayConfigGetDeviceInfo`) + `winreg` **with zero monitor serial/EDID/GUID PII** in **`0.79–1.43 ms`** (`read_display_hdr_and_nightlight`), query Windows accessibility & ergonomics state — screen reader (`SPI_GETSCREENREADER`), High Contrast, StickyKeys, FilterKeys, ToggleKeys, MouseKeys, independent text scale (`TextScaleFactor` 100–225%), cursor size, caret width, reduced motion & Magnifier via pure `user32.dll` + `winreg` **with zero PII** in **`0.83–1.53 ms`** (`read_accessibility_settings`), inspect default printer configuration, installed printer ready/offline/paused/paper-jam/error flags, virtual PDF/XPS detectors, and spooler queued job counts via pure Microsoft-signed `winspool.drv` (`EnumPrintersW` + `GetDefaultPrinterW`) **with automatic UNC/IPv4 redaction and zero port/location/job-title exposure** in **`10.63–16.99 ms`** (`read_printer_status`), detect Windows Focus Assist (`off`/`priority_only`/`alarms_only`), Do-Not-Disturb, PowerPoint Presentation Mode, Fullscreen D3D gaming, screensaver & global toast settings via `shell32.dll` (`SHQueryUserNotificationState`) + `ntdll.dll` (`NtQueryWnfStateData`) + `user32.dll` **with zero notification text or sender PII** in **`0.86–1.68 ms`** (`read_notification_dnd`), query Windows Virtual Desktop count, active desktop index, `multi_desktop_active`, foreground/target window virtual-desktop placement (`target_process`/`target_title`, Tier-3 windows excluded), and visible window counts on current vs. other desktops via official COM `IVirtualDesktopManager` (`ole32.dll`) + `winreg` **with zero raw GUID or custom desktop name exposure** in **`10.31–14.50 ms`** (`read_virtual_desktop`), query the active Windows power plan category (`balanced`/`high_performance`/`power_saver`/`ultimate_performance`/`custom`), AC mains status, Battery Saver flag, battery level, `PowerDeterminePlatformRoleEx` form factor & exact system uptime via pure `powrprof.dll` + `kernel32.dll` **with zero raw GUID, custom scheme name, or battery serial exposure** in **`0.91–1.59 ms`** (`read_power_profile`), walk the true top-to-bottom Windows Z-order stack (`GetTopWindow` + `GetWindow(GW_HWNDNEXT)` + `DwmGetWindowAttribute`), compute exact 2D rectangle-union occlusion ratios against floating/topmost windows, and identify which visible window owns any `(at_x, at_y)` pixel without moving the cursor **with automatic Tier-3 title redaction** in **`1.32–2.60 ms`** (`read_window_zorder`), query per-monitor refresh rates (Hz), rotation degrees (`0`/`90`/`180`/`270` landscape/portrait), color depth (`bpp`), virtual desktop bounds & RDP remote-session flags via pure `user32.dll` **with zero EDID/serial/device-path exposure** in **`0.75–1.43 ms`** (`read_screen_orientation`), query Windows mouse/keyboard/HID counts, left-handed `SM_SWAPBUTTON` state, wheel/button counts, touch/pen digitizers & tablet slate mode via pure `user32.dll` **with zero VID/PID/serial/path exposure** in **`0.75–1.60 ms`** (`read_input_devices`), query Windows UI display language (`zh-CN`/`en-US`), regional date/time formats, 24h clock, decimal/list separators, timezone UTC offset & local wall-clock via pure `kernel32.dll` **with zero username/computer/GPS exposure** in **`0.75–1.51 ms`** (`read_system_locale`), detect Windows Light/Dark apps & system themes, High Contrast mode, Acrylic/Mica transparency, animations, DWM accent `#RRGGBB` & taskbar auto-hide via `winreg` + `user32`/`shell32` **with zero wallpaper/user exposure** in **`0.86–1.52 ms`** (`read_display_theme`), query logical drive types (`fixed`/`removable`/`network`), total/free/used GiB, free percentages & quota assertions via pure `kernel32.dll` **with zero volume labels, serial numbers, or UNC paths** in **`0.76–1.37 ms`** (`read_disk_space`), query running Windows processes (`CreateToolhelp32Snapshot` + `K32GetProcessMemoryInfo`), PIDs, parent PIDs, thread counts, working-set RAM MB & `require_running`/`expect_not_running` assertions **with zero command-line or file-path exposure** in **`7.40–7.50 ms`** (`read_process_list`), check Windows connectivity, active interface types (`ethernet`/`wifi`/`vpn`), link speed Mbps & proxy toggle **with zero outbound packets and zero IP/URL exposure** in **`2.33–13.17 ms`** (`read_network_state`), inspect Windows 11/10 taskbar notification-area tray icons, overflow flyouts & taskbar buttons with normalized centers in **`27.30–41.81 ms`** (`read_tray_icons`), inspect Windows Core Audio default speaker/microphone device names, master volume `0–100%`, mute flags, and live playback peak meter (`is_audio_playing`) in **`3.57–7.50 ms`** (`read_audio_state`), inspect clipboard sequence numbers, formats (`text`/`image`/`files`/`html`/`rtf`), C-level text length, DIB image dimensions, redacted `CF_HDROP` basenames & owner process **without ever reading raw clipboard text** in **`1.88–1.89 ms`** (`read_clipboard_meta`), detect frozen (`IsHungAppWindow`), UIPI-elevated (`TokenElevation`), DWM-cloaked, or maximized/minimized/fullscreen windows plus shadow-free `DWMWA_EXTENDED_FRAME_BOUNDS` and process working-set MB in **`1.20–2.44 ms`** (`read_window_state`), inspect open Win32 `#32768` & COM UIA popup/context menus **without dismissing them** in **`15.40–22.43 ms`** (`read_active_menu`), guard automated flows against locked screens, active human input, low battery, or RAM exhaustion in **`0.96–1.25 ms`** (`read_system_metrics`), inspect BCP-47 keyboard locale, locks, modifiers & cross-process CJK IME status in **`1.08–1.21 ms`** (`read_keyboard_state`), detect live Windows cursor shapes across all 14 `IDC_*` cursors (`wait`/`appstarting` busy spinner guard, `ibeam`, `hand`, `cross`, `size*`, `no`) in **`1.07–1.43 ms`** (`read_cursor_state`), inspect scroll percentages & viewport coverage (`read_scroll_position`, **`24.85–25.87 ms`**), read live hover tooltips (`read_tooltip`, **`12.24–12.98 ms`**), track determinate & marquee progress bars (`read_progress_bar`, **`19.53–20.89 ms`**), sample screen RGB/Hex/HSL/color-name (`read_pixel_color`, **`10.18–45.85 ms`**), extract status-bar segments (`read_status_bar`, **`15.38–17.17 ms`**), track live text-caret coordinates (`read_caret_position`, **`2.63–2.99 ms`**), detect blocking modals (`read_active_dialog`, **`12.34–13.02 ms`**), capture nested UIA DOM trees (`read_control_tree`, **`30.87–32.73 ms`**), read documents/selections (`read_text_selection`, **`3.10–3.65 ms`**), and confirm focus (`read_focused_control`, **`4.37–5.15 ms`**) — all safe even in `read_only_mode` — paired with **`0 px` physical mouse movement** across `select_list_item`/`scroll_control`/`set_value`/`focus_control`/`invoke_control`. Backed by **1.64×–2.02× faster 10 core `control_state.py` UI-inspection parsers (`parse_read_pixel_color_spec` `2.02×`, `parse_read_control_state_spec` `1.81×`, `parse_read_progress_bar_spec` `1.80×`, `parse_read_focused_control_spec` `1.76×`, `parse_read_text_selection_spec` `1.73×`, `parse_read_control_tree_spec` `1.71×`, `parse_read_active_dialog_spec` `1.69×` / `0.92 µs`, `parse_read_tooltip_spec` `1.69×` / `0.78 µs`, `parse_read_status_bar_spec` `1.68×` / `0.92 µs`, `parse_read_caret_position_spec` `1.64×` / `0.65 µs`)**, **1.67×–1.95× faster 9 standalone semantic action parsers (`parse_context_menu_spec` `1.95×`, `parse_menu_bar_spec` `1.83×`, `parse_clipboard_ops_spec` `1.81×`, `parse_fill_form_spec` `1.80×`, `parse_expand_tree_spec` `1.79×`, `parse_set_slider_spec` `1.74×`, `parse_read_table_spec` `1.73×`, `parse_file_dialog_spec` `1.71×`, `parse_select_tab_spec` `1.67×` / `0.90 µs`)**, **1.46×–1.94× faster 11 window-lifecycle & COM-UIA parsers (`parse_focus_control_spec` `1.94×`, `parse_select_list_item_spec` `1.93×`, `parse_invoke_control_spec` `1.90×`, `parse_set_value_spec` `1.85×`, `parse_scroll_control_spec` `1.84×`, `parse_launch_app_spec` `1.73×`, `parse_read_window_list_spec` `1.69×`, `parse_read_monitors_spec` `1.54×` / `0.70 µs`, `parse_close_window_spec` `1.49×`, `parse_focus_window_spec` `1.46×`, `parse_window_arrange_spec` `1.46×`)**, **1.26×–2.28× faster 7 semantic spec parsers (`parse_hover_text_spec` `2.28×`, `parse_read_text_spec` `2.27×` / `0.92 µs`, `parse_scroll_until_spec` `2.17×`, `parse_wait_until_spec` `1.92×`, `parse_select_option_spec` `1.86×`, `parse_set_toggle_spec` `1.85×`, `parse_assert_screen_spec` `1.26×`)**, **2.11×–2.17× faster `parse_click_text_spec` (`1.42 µs`/call), 1.89×–2.01× faster `parse_type_into_spec` (`1.57 µs`/call), 1.64×–1.70× faster 30-step `validate_playbook_payload` (`81 µs`/playbook), 1.14×–1.23× faster `read_com_uia_tooltips` & 100% zero per-call `WinDLL` across all 14,350+ lines of `uia.py`**, **42.49×–47.15× faster `window_manager._default_win32_get_fg_hwnd` (`0.31 µs`/call), 2.97×–3.39× faster `_enum_win32_progress_bars` (`11 µs`/call), 1.66×–1.69× faster `_read_win32_scroll_info` (`37 µs`/call), 1.10×–1.13× faster `query_popup_menu_elements` & 1.08×–1.11× faster single-syscall `CallNtPowerInformation` `read_win32_sleep_and_display_timeouts`**, **19.14×–20.30× faster `read_win32_printer_status` (`0.41 ms`/call via live `winreg` `Device` + single-call TLS `EnumPrintersW`), 1.27×–1.30× faster TLS COM `IQueryAssociations` `read_win32_default_apps` (`7.50 ms`/call) & 1.20×–1.21× faster TLS COM `IMMDeviceEnumerator` `read_win32_audio_state` (`2.29 ms`/call)**, **1.25×–1.32× faster pre-bound TLS `read_win32_active_menu` (`252 µs`/call) & 1.12× faster zero-alloc TLS `find_visible_windows`**, **2.03×–4.39× faster pre-bound TLS `read_win32_clipboard_meta` (`18 µs`/call), `read_win32_system_locale` (`20 µs`/call), `read_win32_screen_orientation` (`16 µs`/call), `read_win32_cursor_state` (`15 µs`/call) & single-call `read_win32_input_devices` (`25 µs`/call)**, **3.97×–4.20× faster pre-bound TLS `read_win32_system_metrics` (`24 µs`/call), 1.64×–1.81× faster `read_win32_power_profile` (`72 µs`/call), 1.48×–1.61× faster `read_win32_display_theme` (`88 µs`/call) & 1.59×–1.65× faster `read_win32_accessibility_settings` (`50 µs`/call)**, **2.44×–2.55× faster pre-bound TLS `read_win32_window_state` (`88 µs`/call), 1.87×–1.97× faster `read_win32_keyboard_state` (`94 µs`/call) & 1.63×–1.71× faster `read_win32_notification_dnd` (`115 µs`/call)**, **1.86×–1.91× faster Windows 11 XAML-bridge `read_win32_tray_icons` (`13.9 ms`/call, skipping 8 legacy child bridges) & 2.13×–2.18× faster TLS/RPC-pruned `read_win32_virtual_desktop` (`1.16 ms`/call)**, **1.82×–1.86× faster single-call TLS `GetIfTable` + `memoryview` `struct.unpack_from` `read_win32_network_state` (`0.62 ms`/call) & 1.48×–1.53× faster pre-bound lowest-set-bit `read_win32_disk_space` (`85 µs`/call)**, **2.42×–4.39× faster O(N log N) sweep-line & O(1) 2-rect `_zorder_rect_union_area` (`49 µs`/25-window union) + 1.28×–1.29× faster pre-bound-DLL `read_win32_window_zorder` (`0.40 ms`/walk)**, **2.36×–2.87× faster single-syscall x64 `NtQuerySystemInformation(5)` `read_win32_process_list` (`2.1–2.5 ms`/call, 0 `OpenProcess` calls) & 1.12× faster single-syscall TLS `get_foreground_window_info` (`32 µs`/call)**, **1.26×–1.46× faster 24bpp GDI+ single-allocation decode (57% less peak RAM / 14.7 MB saved per 1440p frame), 1.32× faster & 13.1% smaller 24bpp `brain` PNG encode, 6.48×–134.39× faster bit-exact scanline-span `draw_thick_line`**, **2.85×–2.96× faster dual-probe `control_state._match_snapshot_elements` (`10.3–23.7 µs`/100-el scan), 1.40× faster single-pass iterative `_sanitize_tree_node` (`48.3 µs`/85-node tree) & O(1) `_MCP_SEMANTIC_PARSERS` action dispatch**, **5.55×–9.15× faster lossless Unicode-probe `wait_conditions` UIA matcher (`6.3–9.6 µs`/80-el scan) & 1.78× faster TLS-scratch BGRA dense frame diff (`0.223 ms`/1280×720 frame)**, **1.86× faster single-decode `vision_brain` `plan_step` (`5.57 ms`/1280×720 JPEG), 1.39× faster L1-tiled AVX2 BGRA `measure_roi_ink_ratio_from_array` & 4.88× faster CJK/ASCII `is_readonly_intent` (`1.14 µs`/goal)**, **1.82×–1.86× faster `table_reader._finalize_table` (`64.5 µs`/table) & streaming `cluster_elements_into_table`**, **2.05× faster `trace_report.py` (`0.425 ms`/60-step HTML waterfall) & 1.74× faster `audit_replay.py` (`0.513 ms`/120-entry timeline) via encode-first sanitization & O(1) duration lookup**, **3.30×–6.72× faster `contains_sensitive_secret` (`0.25 µs`/scan), 5.15×–5.40× faster `is_sensitive_file_path` (`1.03 µs`/path) & 1.25× faster `playbook_linter.py`**, **1.73×–3.14× faster uncached `nl_planner.py` (`28.8 µs`/goal pure-C classifier + `3.14×` zero-AST recursive-descent `Decimal` evaluator)**, **1.59×–1.90× faster 3-bucket `som.py` `build_som_elements` (`80 µs`/frame UIA, `4.62×` faster `SomElement` construction)**, **4.39×–4.44× faster BGRA dense `capture.py` `compute_sampled_diff_ratio` (`87 µs`/frame, `2.26×` RGB dense)**, **1.87×–3.99× faster L2-cache-resident SIMD `verifier.py` (`0.80 ms`/frame localized diff)**, **3.58×–4.58× faster COM vtable dispatch (`uia.py` `_bind_vfn`/`_vcall`/`_com_release`)**, **1.39×–1.82× faster `image_codec.py` (`SHCreateMemStream` + positive-stride 3-plane BGRA↔RGB swizzle)**, **1.67×–4.13× faster IPC (`4.13×` frame envelope, `3.11×` Rust `pydantic_core` UIA serialization, `1.67×` single-pass command parse)**, **5.79× faster OS E-Stop hook struct deref (`safety.py`, `0.10 µs/event`)**, **1.39×–3.30× faster `auth.py`**, **2.11× faster copy-on-write `audit.py` (`1.61×` faster NTFS JSONL appends)**, **2.52×–4.88× faster `input_exec.py` + atomic 1-syscall E-Stop modifier release (record `0.72 s` warm p50 / `0.68 s` best 3-app E2E!)**, **1.83×–16.40× faster `fast_path.py`**, **4.64× faster `window_manager.py`**, **1.43×–27.34× faster `win_ocr.py`**, **2.78×–4.18× faster lossless Unicode-probe `text_grounding.py`**, **3.02×–3.25× faster `dpi.py`**, **3.42× faster `grounding.py`**, **4.63×/5.13× faster `voice.py`**, **12.80×–13.33× faster `menu_bar`**, **3.63× faster `file_dialog`**, **2.01×–2.51× faster `vision_brain`**, **2.06× faster spoken math**, **9.09× faster `veripane record`**, **7.12× faster uint32 sparse `wait_until` diff**, and **3-way parallel `Windows.Media.Ocr`**.
- **Default One-Time Authorization Mode, 5-Danger Local Guard & 4 Hardware/Voice E-Stops (`6.05×` Faster Gatekeeper)**: Approve **ONCE** on the local host dialog (choose scope: `all` / `allowlist` / `read_only`, duration: `session` / `24h`) and run all normal ops (click, type, scroll, drag, launch/close/focus windows, copy/paste, save) with **0 popups**; the non-focus-stealing desktop HUD (`WS_EX_NOACTIVATE` + `WDA_EXCLUDEFROMCAPTURE` + Tier-3 blacklisted) displays live auth status + remaining TTL with one-click **Revoke** (auto-reverts to read-only on expiry/revoke). Only the **5 real danger classes** (delete/format, pay/transfer/order, send message/email/publish, system/security settings, install/uninstall) pop a local-only modal that AI cannot click; passwords & CAPTCHAs stay permanently hard-blocked; all **4 E-Stops** (voice `"停"`/`"stop"`, double-`Esc`/`F8`, HUD button, physical mouse + keyboard takeover) + remote `safety_reset` / remote-extend rejection remain intact, with `--strict-auth` preserving legacy 4-tier mode. Pre-action `PreActionGatekeeper` runs **6.05× faster** (`21.75 µs`/eval) via mathematically exact C-level literal prefilters.
- **100% Windows Smart App Control Resilient**: Runs using **only Microsoft-signed Windows system DLLs** (`d3d11.dll`, `dxgi.dll`, `dwmapi.dll`, `gdiplus.dll`, `gdi32.dll`, `shlwapi.dll`, `shell32.dll`, `iphlpapi.dll`, `wininet.dll`, `user32.dll`, `kernel32.dll`, `advapi32.dll`, `imm32.dll`, `ole32.dll`, `UIAutomationCore.dll`, `winmm.dll`) — zero unsigned `.exe` or `.pyd` dependencies required.

---

## Quick Start (One-Click MCP)

### Option 1 — Let Your Coding Agent Wire It Automatically

Point **Claude Code**, **Codex**, **Cursor**, or **Antigravity** at our agent skill [`skills/veripane-computer-use/SKILL.md`](skills/veripane-computer-use/SKILL.md):

```text
Read skills/veripane-computer-use/SKILL.md, run `veripane.cmd doctor --json`, and register the `veripane` MCP entry from `veripane.cmd setup --target all` without modifying my existing providers or API keys.
```

### Option 2 — 30-Second Manual Setup (Zero API Keys Required)

```powershell
# 1. Verify capture, UIA, Smart App Control codec & host readiness
.\veripane.cmd doctor --json

# 2. Generate exact MCP config snippets for Claude Code, Codex, Cursor & Antigravity
.\veripane.cmd setup --target all --transport stdio

# 3. Run real local latency benchmarks on your machine
.\veripane.cmd bench --json

# 4. Run a declarative JSON action playbook (safe Dry-Run by default; pass --live for real input)
.\veripane.cmd run .\playbook.json --json
```

<details>
<summary><b>MCP Config Snippets (Claude Code · Codex · Cursor · Antigravity)</b></summary>

**Claude Code (`.mcp.json` or CLI):**
```powershell
claude mcp add veripane -- python C:\path\to\VeriPane\dist\veripane-portable.pyz mcp --transport stdio --live
```

**Codex (`~/.codex/config.toml`):**
```toml
[mcp_servers.veripane]
command = "python"
args = ["C:\\path\\to\\VeriPane\\dist\\veripane-portable.pyz", "mcp", "--transport", "stdio", "--live"]
```

**Cursor (`.cursor/mcp.json`) / Antigravity (`~/.gemini/config/mcp_config.json`):**
```json
{
  "mcpServers": {
    "veripane": {
      "command": "python",
      "args": ["C:\\path\\to\\VeriPane\\dist\\veripane-portable.pyz", "mcp", "--transport", "stdio", "--live"]
    }
  }
}
```

For remote orchestrators connecting over an SSH loopback tunnel (`127.0.0.1:18766` only — never `0.0.0.0`), see [docs/mcp-setup.md](docs/mcp-setup.md).

</details>

---

## Measured Benchmarks

Measured live on **Windows 11 Pro (`3440×1440` Ultrawide @ 96 DPI, Smart App Control Enforced)** using `veripane bench --json`, `scripts/v3_stability_20x.py`, and `scripts/v3_voice_e2e_verify.py` — every number is directly measured (zero estimates):

| Benchmark (`3440×1440 → 1280×536`) | v0.1 GDI Baseline | v0.2 DXGI | **v0.3 Optimized** | Total Speedup |
|---|---:|---:|---:|---:|
| **Live Changing-Screen Capture + JPEG** (`n=20`, 100% dirty frames) | `199.17 ms` p50 | `19.33 ms` p50 | **`10.37 ms` p50** (`14.79 ms` p95) | **19.2×** |
| **Static-Screen Hardware Change Check** (`n=20`) | `199.17 ms` p50 | `8.23 ms` forced | **`0.01 ms` p50** (`0.09 ms` p95) | **Zero-wait** |
| **Win32 `SendInput` Click** (`n=15`) | `29.36 ms` p50 | `7.72 ms` p50 | **`4.37 ms` p50** (`4.83 ms` p95) | **6.7×** |
| **Full Control Loop Step** (100% dirty capture + fg + gate + click, `n=15`) | `222.00 ms` p50 | `26.62 ms` p50 | **`17.72 ms` p50** (`22.60 ms` p95) | **12.5×** |
| **Hardware E-Stop** (local / IPC WS ack / `F8` trip) | `4.08 ms` / `0.46 ms` | `4.61 ms` / `0.45 ms` | **`4.18 ms` / `0.59 ms` / `0.15 ms`** | Millisecond |
| **COM `IUIAutomation` Snapshot** (`Calculator` 37 / `msinfo32` 60 controls, `n=15`) | — | `42.92` / `131.12 ms` | **`9.80` / `67.99 ms` p50** | **4.38× / 1.93×** |
| **Visual Set-of-Mark (`annotate_som=True`) + `element_id` Click** (`charmap.exe`) | — | — | **`12.97 ms` render** · 0-coord click | UIA `18 → 29` verified |
| **20-Run 3-App Stability Gauntlet** (Notepad + Edge + Calc, exact readback) | — | — | **`20/20` (100%) · `2.52 s` p50** (`2.12–4.61 s`) | Edge `20/20` 1st-try |
| **25-Phrasing Natural-Language Planning** (colloquial/omitted/inverted/spoken math) | — | `23/25` (92.0%) | **`25/25` (100.0%)** | 0 misses |
| **Offline Voice → 3-App E2E\*** (`SenseVoiceSmall int8 ONNX`, 3 live runs) | — | — | **`4.21 s` cold / `2.94–3.02 s` warm** (`3/3` pass) | STT `66–197 ms` |
| **Mid-Execution Voice Stop\*** (`"停"` / `"别动"`, 2 live runs) | — | — | **`42.5–45.2 ms` to E-Stop** (`235–443 ms` full halt, `2/2`) | Zero runaway clicks |

<sub>\* Voice evidence level: verified using reproducible 16 kHz Chinese neural-speech WAV clips (`zh-CN-XiaoxiaoNeural` / `zh-CN-YunxiNeural`) streamed into the **100% offline local SenseVoiceSmall int8 ONNX engine** (zero cloud STT, zero text bypass; host workstation had 0 physical microphones attached via `winmm.waveInGetNumDevs()`). Live microphone capture is built in via signed `winmm.dll`.</sub>

---

## Unseen App Grounding & Paint Flood Guard

Verified live on **8 non-preset Windows 11 apps** (`scripts/v2_unseen_apps_verify.py` + `scripts/v3_unseen_apps_verify.py`, zero fake successes):

| Unseen App | Live Task | Verification & Metrics | Result |
|---|---|---|---:|
| **Microsoft Paint (`mspaint.exe`)** | 1) Blank-canvas fill click (`prevent_flood_leak=True`)<br>2) Native UIA `矩形` draw + pre-checked interior Red fill | 1) Pre-action simulator predicted `98.53%` leak -> **aborted before clicking (`0` pixels ruined)**<br>2) Simulator predicted `12.94%` enclosed -> actual fill **`13.34%`** (`0%` leak!) | **PASS** |
| **Character Map (`charmap.exe`)** | Locate & toggle `高级查看(V)` checkbox via generic UIA | `707 ms`, UIA tree verified expansion **`18 → 29`** controls | **PASS** |
| **Windows Settings (`SystemSettings.exe`)** | Non-destructive subpage click (`蓝牙和其他设备`) + honest RDP check | Page transition verified (`61 → 54` UIA items); RDP-disabled display dropdown honestly reported `NEEDS_MODEL` (zero fake success) | **PASS** |
| **File Explorer (`explorer.exe`)** | Read-only item count inspection on repo folder | **`232 ms`**, **0 mutating actions**, exact readback **`12 个项目`** | **PASS** |
| **Windows Clock (`ms-clock:`)** | Generic COM UIA click on `秒表` (Stopwatch) navigation item | **`1,666 ms`**, same-window verified (`ApplicationFrameHost.exe`), UIA **`42 → 45`** controls | **PASS** |
| **System Information (`msinfo32.exe`)** | Pure read-only COM UIA system & hardware summary inspection | **`1,100 ms`**, **0 mutating actions**, **`90`** UIA items read back | **PASS** |
| **Microsoft Store (`WinStore.App.exe`)** | Pure read-only UIA inspection + open-ended task without VLM key | **`4,707 ms`**, **0 mutating actions**, honestly reported `NEEDS_MODEL` (zero fake success) | **PASS** |
| **Logged-In Desktop IDE (`Antigravity.exe`)** | Pure read-only COM UIA workspace inspection (logged-in session) | **`336 ms`**, **0 mutating actions**, **`60`** UIA controls read back | **PASS** |

---

## Bring Your Own Model (BYOM)

Built-in Fast-Path + UIA/Vision Grounding requires **zero API keys**. For arbitrary open-ended goals, connect any model via gitignored `.secrets/env` (copy [`config/secrets.env.example`](config/secrets.env.example)):

| Provider | Config `provider` | Endpoint | API Key Needed? |
|---|---|---|---|
| **OpenAI** (GPT-4o / GPT-5) | `"openai"` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| **DeepSeek** | `"deepseek"` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` |
| **Google Gemini** | `"gemini"` | Native `generateContent` REST | `GEMINI_API_KEY` |
| **Qwen-VL / DashScope** | `"qwen-vl"` | DashScope OpenAI-compatible | `DASHSCOPE_API_KEY` |
| **OpenRouter** | `"openrouter"` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| **Local Ollama** (`qwen2.5vl`, `llava`, `minicpm-v`) | `"ollama"` | Native `http://127.0.0.1:11434/api/chat` | **No (100% offline)** |
| **UI-TARS / vLLM / LM Studio** | `"ui-tars"` / `"vllm"` / `"lmstudio"` | Local OpenAI-compatible `/v1` | **No (100% offline)** |

---

## Four-Tier Safety Architecture

| Tier | Scope | Policy |
|---|---|---|
| **Tier 0 (`default_open`)** | Screen observation, UIA readback, benign clicks/typing | Allowed by default |
| **Tier 1 (`session_grant`)** | Guarded apps (Edge/Chrome/WeChat/Outlook/Slack) & logins | Requires local user approval via topmost countdown modal (`VeriPane 本地安全授权确认`) |
| **Tier 2 (`confirm_each`)** | Commit verbs (`Send/发送`, `Delete/删除`, `Pay/付款`, `Publish/发布`), shell/run | Halts with structured `confirmation_id` & countdown; read-only labels (`查看已发送邮件`) do not false-trigger |
| **Tier 3 (`never_touch`)** | CAPTCHAs, payment passwords/PINs, password managers, UAC, VeriPane consent & HUD windows | **Absolute HARD DENY** — cannot be overridden by any session grant |

**What leaves your computer?**
- **Zero telemetry.** When running built-in Fast-Path, UIA Grounding, or local Ollama, **nothing leaves `127.0.0.1`**.
- When you explicitly configure a cloud VLM key in `.secrets/env`, only the active request's scaled JPEG frame and prompt are sent directly to your configured provider.
- Audit logs (`logs/mcp_audit.jsonl`) automatically redact secrets and record only metadata for readback tools.

---

## Portable Packaging & Smart App Control

| Artifact | Size | Cold Start (`--help`) | Windows Smart App Control (Enforced) |
|---|---:|---:|---|
| **`dist/veripane-portable.pyz`** (single-file zipapp) | **155.1 KB** | **~92 ms p50** | **PASS (zero unsigned binaries; uses Microsoft-signed OS DLLs)** |
| **`dist/veripane-portable-win64.zip`** | **155.6 KB** | **~92 ms p50** | **PASS (drop-in portable bundle + `veripane.cmd` + `SKILL.md`)** |
| **`core/` Rust native `.exe`** (GitHub Actions CI artifact) | **~1.2 MB** | `< 20 ms` | Blocked if unsigned under Enforced SAC; requires **Azure Trusted Signing** or EV Authenticode cert for public binary releases |

Build your own portable bundle locally:
```powershell
python scripts/build_portable.py
```

---

## FAQ

**Q: Does VeriPane require disabling Windows Smart App Control or Defender?**  
No. Unlike unsigned `.exe` wrappers or unsigned C-extension wheels (`pywin32`, `Pillow` `_imaging.pyd`), VeriPane's Windows runtime uses only Microsoft-signed system DLLs (`d3d11.dll`, `dxgi.dll`, `gdiplus.dll`, `gdi32.dll`, `user32.dll`, `ole32.dll`, `UIAutomationCore.dll`, `winmm.dll`).

**Q: Can a remote AI bypass `EMERGENCY_STOP` or click its own approval dialog?**  
No. Remote MCP `safety_reset` is permanently rejected and audited. Both the local approval modal (`VeriPane 本地安全授权确认`) and the floating reset HUD (`VeriPane 本地急停控制条`) are hard-blacklisted in Tier 3, and the HUD is excluded from capture frames via `WDA_EXCLUDEFROMCAPTURE`.

**Q: How do I record my own demo GIF?**  
```powershell
python scripts/record_demo_gif.py --live --seconds 5 --fps 6 --output logs/my_demo.gif
```

**Q: Did the rename break existing MCP tool names or protocol schemas?**  
No. All **11 MCP tool names** (`session_open`, `session_status`, `session_revoke`, `screen_observe`, `desktop_execute_goal`, `desktop_perform_actions`, `desktop_read_result`, `voice_command`, `safety_emergency_stop`, `safety_reset`, `audit_recent`) and JSON payloads remain **100% backward-compatible**. Only the Python package/CLI names (`veripane_brain`, `veripane_core_py`, `veripane.cmd`, `dist/veripane-portable.pyz`) and MCP server identifier (`veripane`) were updated.

**Q: Does it work completely offline?**  
Yes — built-in Fast-Path + UIA/Vision Grounding requires zero network access, and you can pair it with local **Ollama** (`qwen2.5vl:7b`) + offline **faster-whisper** for 100% air-gapped desktop automation.

---

## License

MIT License — see [LICENSE](LICENSE).

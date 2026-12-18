---
name: veripane-computer-use
description: Install, diagnose, and operate VeriPane Windows Computer-Use MCP tools & declarative playbooks from Claude Code, Codex, Cursor, or Antigravity without modifying existing model providers or credentials.
---

# VeriPane Windows Computer-Use Setup, Zero-Coordinate Workflow & MCP Skill

Use this skill to install **VeriPane** on Windows 10/11, verify hardware capture / Windows UI Automation / Smart App Control readiness, wire VeriPane's **11 MCP tools** into your coding agent (**Claude Code**, **Codex**, **Cursor**, or **Antigravity**), and automate any Windows desktop application with minimal latency and token cost.

## 1. Prerequisites & Installation

VeriPane runs natively on **Windows 10/11 (x64)** with **Python 3.11+** and uses only Microsoft-signed Windows system DLLs (`d3d11.dll`, `dxgi.dll`, `gdiplus.dll`, `UIAutomationCore.dll`, `Windows.Media.Ocr.dll`, `user32.dll`, `gdi32.dll`), so it works even on machines where **Windows Smart App Control (SAC)** is enforced.

### Option A — Portable Zero-Install Bundle (Recommended)

Download or build `dist/veripane-portable.pyz`, install lightweight Python runtime packages once (`pydantic`, `numpy`, `websockets`, `httpx`, `mcp`), and verify host readiness:

```powershell
python dist\veripane-portable.pyz doctor --json
```

### Option B — From Source Repository

```powershell
git clone https://github.com/f8wco/veripane.git VeriPane
cd VeriPane
pip install -e core_py -e brain
```

## 2. Verify Host Readiness (`doctor --json`)

Always run the machine-readable diagnostic before wiring MCP:

```powershell
.\veripane.cmd doctor --json
```

Confirm:
- `capture_and_dpi.ok == true` (DXGI Desktop Duplication ~9.2 ms or self-healing GDI fallback)
- `windows_uia.ok == true` (Hybrid Shallow-First COM `IUIAutomation` live tree)
- `windows_ocr.available == true` (Offline Microsoft-signed Dual-Polarity `Windows.Media.Ocr`)
- `image_codec.ok == true` (`gdiplus.dll` SAC-safe codec active even if Pillow is blocked)

Optionally run the reproducible v2 host benchmark (`capture_ms`, `window_list_ms`, `uia_ms`, `som_render_ms`, `verifier_ms`, `win_ocr_ms`, `click_ms`, `estop_local_ms`, `estop_ipc_ms`):

```powershell
.\veripane.cmd bench --micro-only --json
```

## 3. Generate & Add Non-Destructive MCP Config

Generate exact resolved paths for your host IDE/agent:

```powershell
# All hosts (stdio — starts cleanly on demand, zero background ports)
.\veripane.cmd setup --target all --transport stdio --json

# Or Streamable HTTP loopback daemon (strictly 127.0.0.1:18766, never 0.0.0.0)
.\veripane.cmd setup --target all --transport streamable-http --json
```

Apply **ONLY** the `veripane` server entry to your target host:
- **Claude Code**: `.mcp.json` (or run the printed `claude mcp add ...` command)
- **Codex**: append `[mcp_servers.veripane]` to `~/.codex/config.toml`
- **Cursor**: merge into `.cursor/mcp.json` under `"mcpServers"`
- **Antigravity**: merge into `~/.gemini/config/mcp_config.json` under `"mcpServers"`

**Config hygiene rules**:
1. Never overwrite existing MCP servers, model providers, or `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`.
2. Never bind `0.0.0.0`, never expose ports publicly, and never alter Windows Firewall or Smart App Control settings.

## 4. Recommended Agent Workflow — Zero-Coordinate First (Zero Image Tokens!)

Prefer single-batch **`desktop_perform_actions`** with VeriPane's **34 zero-coordinate semantic primitives** before sending full-screen screenshots to a vision model:

| Action `kind` | What it does | Grounding / Safety |
|---|---|---|
| `launch_app` | Launch (or reuse) an app by alias/exe (`notepad`, `calculator`, `charmap`, `paint`, `msinfo32`, `edge`) and wait until visible & focused | Tier-3 hard-denies `regedit`/`taskmgr`; Tier-2 guards `powershell`/`cmd`; Tier-1 checks session grant |
| `focus_window` | Restore/focus any open window by `hwnd`, `process_name`, or `title_contains` | Full 4-tier gatekeeper + E-Stop |
| `window_arrange` | Zero-coordinate window tiling & sizing (`snap_left`/`snap_right`/`snap_top`/`snap_bottom`/`maximize`/`minimize`/`restore`/`move_resize`) mapped onto any monitor's taskbar-free `work_area` (`monitor_index`, `rect_norm`) | Full 4-tier gatekeeper (Tier-3 hard deny) + E-Stop + live `after_rect_px` readback |
| `close_window` | Gracefully close a target window via targeted `WM_CLOSE` (by `hwnd`, `process_name`, or `title_contains`) and wait until gone (`allow_missing` supported) | Full 4-tier gatekeeper (Tier-3 hard deny, Tier-1 session check) + E-Stop; never blind `Alt+F4` or `taskkill /F` |
| `clipboard_ops` | Deterministic zero-screenshot clipboard `read`, `write`, `clear`, and `copy_selection` (`Ctrl+C` + `GetClipboardSequenceNumber` polling + optional clipboard restore) | Tier-3 window redaction + automatic high-confidence secret/API-key redaction + One-Time Auth write guard + E-Stop |
| `file_dialog` | One-step Windows `#32770` Open / Save As file dialog automation (`path`, `mode: "open"\|"save"`, `overwrite`, `verify_file`) | Tier-3 hard-blocks OS/credential paths (`.ssh`, `.secrets`, `*.pem`, `System32`, browser profiles), blocks silent overwrite (`overwrite=False`), Tier-2 guards `overwrite=True`, verifies saved file on disk |
| `read_table` | Zero-image structured 2D table / ListView / DataGrid / PDF grid extraction (`headers`, `rows`, `records`, optional `filter` / `match_mode`) via single-IPC COM UIA (`com_uia_table`) + automatic offline OCR enrichment | Read-only (works in `read_only_mode`); Tier-3 window redaction + cell-level secret redaction (`[REDACTED]`) + E-Stop |
| `context_menu` | Zero-coordinate right-click on any visible control/label (or focused `Shift+F10`) + single or multi-level submenu selection (`item` / `menu_path`) across Win32 `#32768`, WinUI 3 `PopupHost`, and OCR popups | Pre-audits right-click & matched `MenuItem` label through Gatekeeper (blocks `"Delete"`/`"删除"`/`"Format"` unless locally confirmed), detects grayed-out disabled items (`menu_item_disabled`), auto-dismisses with `Esc` on miss/deny + E-Stop |
| `set_slider` | Zero-coordinate lossless slider positioning (`value` or `percent` 0–100) via pure-`ctypes` COM UIA `IUIAutomationRangeValuePattern` (`SetValue` + live `after_value` readback, idempotent `already_at_value`) with horizontal/vertical track-click fallback | Full 4-tier gatekeeper (Tier-3 hard deny) + One-Time Auth (`read_only_mode`) + E-Stop + Dry-Run |
| `select_tab` | Zero-coordinate multi-tab switching (`target` title/regex or zero-based `index`) via pure-`ctypes` COM UIA `IUIAutomationSelectionItemPattern` (`Select()` + `IsSelected` readback, idempotent `already_selected`) with grounded click fallback | Full 4-tier gatekeeper (Tier-3 hard deny) + One-Time Auth (`read_only_mode`) + E-Stop + Dry-Run |
| `expand_tree` | Zero-coordinate hierarchical TreeView navigation (`target` or multi-level `path: ["硬件资源", "内存"]`, `state: "expand"\|"collapse"\|"select"`) via pure-`ctypes` COM UIA `ExpandCollapsePattern` + `SelectionItemPattern` (idempotent `already_in_state`) | Full 4-tier gatekeeper (Tier-3 hard deny) + One-Time Auth (`read_only_mode`) + E-Stop + Dry-Run |
| `invoke_menu_bar` | Zero-coordinate application MenuBar + cascaded dropdown navigation (`menu_path: ["编辑", "查找"]` / `["View", "Word Wrap"]`, auto-normalizes Win32 mnemonics like `"文件(F)"` → `"文件"` and `"&File"` → `"File"`, supports `open_only`) via pure-`ctypes` COM UIA `MenuBar` + Z-order `#32768`/WinUI 3 popup discovery | Pre-audits every segment + matched UIA label through Gatekeeper (blocks `"Delete"`/`"删除"`/`"Format"` with 0 clicks), detects disabled items (`menu_item_disabled`), auto-dismisses with `Esc` on miss/deny + E-Stop |
| `read_control_state` | Zero-screenshot multi-pattern live control inspector (`target` / `control_type` / `automation_id`) reading `is_enabled`, `value`/`is_read_only`, `range_value/min/max`, `expand_state`, `is_selected`, and `toggle_state` in 1 COM UIA call, with optional inline `expect_*` assertions | Read-only (works in `read_only_mode`!); Tier-3 window hard-deny + `PasswordBox` & secret `[REDACTED]` masking + E-Stop |
| `read_focused_control` | Zero-screenshot, zero-tree-walk live keyboard-focus inspector via `IUIAutomation::GetFocusedElement()` (slot 8) returning the exact currently focused control's `name`, `control_type`, `automation_id`, `bbox_norm`, `value`, `toggle_state`, `is_selected`, and foreground window, with optional inline `expect_*` assertions | Read-only (works in `read_only_mode`!); Tier-3 foreground hard-deny + `PasswordBox` & secret `[REDACTED]` masking + E-Stop |
| `read_text_selection` | Zero-screenshot, zero-`Ctrl+C`, zero-clipboard-disturbance reader via COM UIA `IUIAutomationTextPattern` (`10014`) + `IUIAutomationTextRange::GetText()` (`scope: "selection"\|"document"\|"both"`, `max_chars`, `expect_contains`) — reads highlighted text or entire Notepad/editor documents directly (`clipboard_touched == false`, `cursor_moved == false`) | Read-only (works in `read_only_mode`!); Tier-3 foreground hard-deny + `PasswordBox` hard-deny + secret `[REDACTED]` masking + E-Stop |
| `read_control_tree` | Zero-screenshot nested hierarchical Windows UIA DOM tree capture via cached COM UIA child IPC (`max_depth: 1..8`, `max_nodes: 1..200`, `interactive_only`, optional `root_target`/`root_control_type`/`root_automation_id` subtree scoping) — preserves parent-child container structure (`children: [...]`) | Read-only (works in `read_only_mode`!); Tier-3 foreground hard-deny + recursive `PasswordBox` & secret `[REDACTED]` scrubbing + E-Stop |
| `fill_form` | Atomic zero-coordinate multi-field form filler (`fields: [{target, value, field_type: "auto"\|"text"\|"toggle"\|"select"\|"slider"}]` + optional `submit_button`) auto-routing to `type_into` / `set_toggle` / `select_option` / `set_slider` | Atomically pre-audits ALL field labels, payloads, AND `submit_button` through Gatekeeper BEFORE touching field #1 (blocks password/CAPTCHA/payment/send with 0 mutations!) + One-Time Auth + E-Stop |
| `read_window_list` | Zero-screenshot structured multi-monitor desktop window inventory (`process_name`, `title_contains`, `include_minimized`, `monitor_index`, `max_windows`, `require_match`) returning `hwnd`, `pid`, `bbox_norm`, `is_foreground`, `is_minimized`, `monitor_index` | Read-only (works in `read_only_mode`!); automatic Tier-3 window title `[REDACTED Tier-3 Window]` masking (zero title-oracle leakage) + E-Stop |
| `read_monitors` | Zero-screenshot multi-monitor physical geometry & DPI inventory (`include_cursor`, `primary_only`) returning physical `left/top/width/height`, taskbar-free `work_area`, `dpi_x/dpi_y`, `scale_percent`, `is_primary`, `virtual_screen`, and live `cursor_px` / `cursor_monitor_index` | Read-only (works in `read_only_mode`!) + immediate `EMERGENCY_STOP` abort |
| `invoke_control` | Zero-cursor-hijack native COM UIA control invocation (`target`, `control_type`, `automation_id`, `match_mode`, `index`) via `IUIAutomationInvokePattern` (with optional `TogglePattern`/`SelectionItemPattern`/`ExpandCollapsePattern` or `fallback_click`) — triggers buttons/menus/tabs WITHOUT moving the mouse cursor (`cursor_moved == false`) | Pre-audits requested selector AND mandatory post-match re-audit on the REAL matched control label BEFORE `Invoke()` fires (blocks dangerous buttons even via `automation_id`-only) + disabled-control check + One-Time Auth + E-Stop |
| `focus_control` | Zero-cursor-hijack native COM UIA keyboard focus (`target`, `control_type`, `automation_id`, `verify_focus`, `fallback_click`) via `IUIAutomationElement::SetFocus()` + idempotent `CurrentHasKeyboardFocus` verification — moves keyboard focus directly to any `Edit`/`ComboBox`/`Button`/`Document` WITHOUT moving the mouse cursor (`cursor_moved == false`) | Hard-denies `PasswordBox` (Tier-3), pre-audits AND post-match re-audits matched control BEFORE `SetFocus()`, refuses disabled/unfocusable controls, One-Time Auth + E-Stop |
| `set_value` | Zero-cursor, zero-clipboard, zero-keystroke native COM UIA value write (`value`, `target`/`control_type`/`automation_id`, `verify_value`, `skip_if_unchanged`) via `IUIAutomationValuePattern::SetValue()` (`10002`) + instant `CurrentValue` readback verification (`cursor_moved == false`, `clipboard_touched == false`, idempotent `already_at_value`) | Hard-denies `PasswordBox` (explicit or post-match), audits BOTH matched control & written payload through Gatekeeper, refuses disabled/`IsReadOnly` controls, masks secrets in readback, One-Time Auth + E-Stop |
| `scroll_control` | Zero-cursor-hijack native COM UIA scrolling via `IUIAutomationScrollPattern` (`10004`: exact `vertical_percent`/`horizontal_percent` `[0..100]` via `SetScrollPercent()` or directional `direction` + `amount` + `count` via `Scroll()`, with live before/after percent readback & idempotent `already_at_position`) AND `IUIAutomationScrollItemPattern` (`10017`: `scroll_into_view: true` to reveal offscreen `ListItem`/`TreeItem`/`DataItem` with zero cursor movement) | Full 4-tier gatekeeper pre-audit + mandatory post-match audit on REAL matched control BEFORE mutating + One-Time Auth (`read_only_mode`) + E-Stop + Dry-Run |
| `select_list_item` | Zero-cursor-hijack native COM UIA list/grid/tree selection via `IUIAutomationSelectionItemPattern` (`10010`: `mode: "select"\|"add"\|"remove"` + live `CurrentIsSelected` readback + idempotent `already_selected`/`already_unselected`) with automatic `ScrollItemPattern::ScrollIntoView()` for offscreen rows (`cursor_moved == false`) | Full 4-tier gatekeeper pre-audit + mandatory post-match re-audit on REAL matched item label BEFORE scrolling/selecting + One-Time Auth (`read_only_mode`) + E-Stop + Dry-Run |
| `scroll_until` | Scroll `down`/`up` until target text appears; auto-stops at page bottom (`reached_scroll_end`) | Hybrid COM UIA + Dual-Polarity OCR + Gatekeeper |
| `click_text` | Locate & click any visible button/menu/Canvas label by text (`contains`/`exact`/`regex`) | COM UIA first (`~28 ms`), OCR fallback (`~65 ms`), full Tier-2/3 checks |
| `hover_text` | Move cursor over any visible control/menu/tooltip label without clicking (optional `dwell_ms` for hover menus/tooltips) | Hybrid COM UIA + OCR + full 4-tier gatekeeper + E-Stop |
| `drag_text` | Drag directly from `from_text` to `to_text` (or relative `dx_norm`/`dy_norm` offset for sliders/cards/lists) with zero coordinates | Hybrid COM UIA + OCR + full 4-tier gatekeeper + `PostActionVerifier` + E-Stop |
| `set_toggle` | Idempotently set any CheckBox / ToggleSwitch / RadioButton to `on`/`off` (reads live COM UIA `TogglePattern` first — **0 clicks** if already in desired state!) | Full 4-tier gatekeeper + post-toggle COM UIA verification + E-Stop |
| `select_option` | Idempotently pick a dropdown / ComboBox option by text (reads live COM UIA `ValuePattern` first — **0 clicks** if already selected! Supports UIA list-item click + scrolled Win32 ComboBox prefix navigation) | Gatekeeper + post-selection COM UIA value verification + E-Stop |
| `type_into` | Focus input field (direct `Edit`/`ComboBox` or label-adjacent `Edit` + OCR fallback), clear, type Unicode, optional `submit` | Audits BOTH click & typed payload BEFORE first click |
| `wait_until` | Deterministic poll for `uia_text`, `ocr_text`, `window_title`, `process_name`, `screen_changed`, or `screen_stable` | E-Stop checked every poll tick |
| `assert_screen` | Playwright-style instant assertion (`uia_text`, `ocr_text`, `window_title`, `process_name`, `window_open`, `negate`) with zero wait overhead | Tier-3 privacy redaction + E-Stop |
| `read_text` | Inline zero-image text extraction (`source: "auto"\|"uia"\|"ocr"`, optional `filter`, `require_match`) | Tier-3 privacy redaction (zero leakage) |

Example single-call cold-desktop-to-clean-close workflow with assertions (zero coordinates, zero screenshots):

```json
[
  {"kind": "launch_app", "app": "charmap"},
  {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe"},
  {"kind": "hover_text", "text": "高级查看", "dwell_ms": 80},
  {"kind": "click_text", "text": "高级查看"},
  {"kind": "wait_until", "condition": "uia_text", "value": "搜索(E)"},
  {"kind": "type_into", "target": "搜索", "text": "alpha", "submit": true},
  {"kind": "assert_screen", "condition": "uia_text", "value": "搜索"},
  {"kind": "close_window", "process_name": "charmap.exe"},
  {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": true}
]
```

When visual layout inspection IS needed (e.g., Paint canvas, unlabeled icons, diagrams), call `screen_observe(annotate_som=True, include_ocr="auto", include_windows=True)` and click directly by `{"kind": "click", "element_id": N}`.

### Declarative CLI Playbooks & HTML Execution Traces (`veripane run`)

Run reusable parameterized JSON action batches (`{{var}}` placeholders via `--var KEY=VALUE` or playbook `"vars"` defaults) directly from the terminal or CI (defaults strictly to safe **Dry-Run**; pass `--live` for real Win32 input and `--trace-out report.html` to export a self-contained offline waterfall trace):

```powershell
.\veripane.cmd record --out .\my_flow.json --duration 30 --json
.\veripane.cmd validate .\my_flow.json --strict --json
.\veripane.cmd run .\playbook.json --var app=charmap --var query=alpha --json
.\veripane.cmd run .\playbook.json --live --var app=charmap --trace-out .\trace.html --json
.\veripane.cmd audit-replay .\logs\mcp_audit.jsonl --html .\audit_timeline.html --export-playbook .\replay.json --json
```

## 5. Optional: Connect Any Vision Model (BYOM) via `.secrets/env`

VeriPane's built-in Fast-Path + UIA/OCR Grounding works with **zero API keys**. For open-ended visual tasks, configure **any model** outside git:
1. Copy `config/secrets.env.example` to `.secrets/env` (gitignored).
2. Add your chosen provider key (`OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `DASHSCOPE_API_KEY`) — **OR** run **100% offline local Ollama** (`OLLAMA_HOST=http://127.0.0.1:11434`, e.g. `qwen2.5vl:7b`).
3. Never commit `.secrets/env` or print keys to logs.

## 6. Safety Rules When Calling VeriPane MCP Tools

- **Always check inner business status**: HTTP 200 can carry structured rejections (`ok: false`, `status: "denied" | "confirmation_required" | "read_only_mode" | "timeout" | "target_mismatch" | "invalid_input" | "blocked_by_emergency_stop"`).
- **Default One-Time Authorization Mode (`strict_mode = false`)**:
  - **One-Time Grant**: On startup/first command (or `session_open(scope="all"|"allowlist"|"read_only", duration_mode="session"|"24h")`), the host user approves **ONCE** on the local desktop dialog (`VeriPane 本地安全授权确认`). Remote callers can NEVER self-approve or silently extend authorization.
  - **Zero Popups After Grant**: Click, type, scroll, drag, launch/close/focus windows, copy/paste, and save run with **0 popups** inside the authorized scope. The floating HUD pill shows live status + remaining time and offers one-click **Revoke** (`撤销授权`); expiry or revocation automatically reverts to **Read-Only**.
  - **5 Real Danger Classes (Local-Only Confirmation Modal, AI Cannot Click)**: (1) Delete files / empty Recycle Bin / format, (2) Pay / transfer / checkout / place order, (3) Send message / send email / publish, (4) System / security settings / shell commands, (5) Install / uninstall software.
  - **Hard Deny (Never Touch — Hand Back to Human)**: Passwords (login & payment passwords, PIN/CVV, `PasswordBox`), CAPTCHAs, password managers, UAC, `regedit`/`taskmgr`, and VeriPane's own consent/HUD windows (and `read_text` redacts them).
  - **Strict Mode Switch**: Pass `--strict-auth` (or `strict_mode = true` in TOML config) to switch back to legacy 4-tier per-app/per-action authorization.
- **Paint / Canvas Flood-Fill Protection**: Pass `expect={"prevent_flood_leak": true}` on fill clicks so VeriPane simulates connected-region coverage before clicking and aborts with `0` ruined pixels if a boundary is open.
- **All 4 Emergency Stops (`EMERGENCY_STOP`)**: (1) Voice stop (`voice_command("停")`), (2) Double-`Esc` / `F8`, (3) Desktop HUD **`急停`** button, and (4) Physical human mouse/keyboard takeover (`human_mouse_override` / `human_keyboard_override`). Remote `safety_reset` is permanently rejected; the host user resets via the non-focus-stealing desktop **`VeriPane 本地急停控制条`** HUD pill (`WS_EX_NOACTIVATE` + `WDA_EXCLUDEFROMCAPTURE`).

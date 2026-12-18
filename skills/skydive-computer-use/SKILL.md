---
name: skydive-computer-use
description: Install, diagnose, and wire Skydive Windows Computer-Use MCP tools into Claude Code, Codex, Cursor, or Antigravity without modifying existing model providers or credentials.
---

# Skydive Windows Computer-Use Setup & MCP Skill

Use this skill to install **Skydive** on Windows 10/11, verify hardware capture / Windows UI Automation / Smart App Control readiness, and attach Skydive's 11 MCP tools to your coding agent (**Claude Code**, **Codex**, **Cursor**, or **Antigravity**) non-destructively.

## 1. Prerequisites & Installation

Skydive runs natively on **Windows 10/11 (x64)** with **Python 3.11+** and uses only Microsoft-signed Windows system DLLs (`d3d11.dll`, `dxgi.dll`, `gdiplus.dll`, `UIAutomationCore.dll`, `user32.dll`, `gdi32.dll`), so it works even on machines where **Windows Smart App Control (SAC)** is enforced.

### Option A — Portable Zero-Install Bundle (Recommended for Windows Smart App Control hosts)

Download or build `dist/skydive-portable.pyz`, then install lightweight Python runtime packages once (`pydantic`, `numpy`, `websockets`, `httpx`, `mcp`):

```powershell
python dist\skydive-portable.pyz doctor --json
```

### Option B — From Source Repository

```powershell
git clone <repo-url> Skydive
cd Skydive
pip install -e core_py -e brain
```

## 2. Verify Host Readiness (`doctor --json`)

Always run the machine-readable diagnostic before wiring MCP:

```powershell
$env:PYTHONPATH = "<SKYDIVE_DIR>\core_py;<SKYDIVE_DIR>\brain"
python -m skydive_brain.setup_cli doctor --json
```

Confirm:
- `capture_and_dpi.ok == true` (DXGI Desktop Duplication ~19 ms or GDI fallback)
- `windows_uia.ok == true` (COM `IUIAutomation` live tree)
- `image_codec.ok == true` (`gdiplus.dll` SAC-safe codec active even if Pillow is blocked)

## 3. Generate & Add Non-Destructive MCP Config

Generate exact resolved paths for your host IDE/agent:

```powershell
# All hosts (stdio — starts cleanly on demand, zero background ports)
python -m skydive_brain.setup_cli setup --target all --transport stdio --json

# Or Streamable HTTP loopback daemon (strictly 127.0.0.1:18766, never 0.0.0.0)
python -m skydive_brain.setup_cli setup --target all --transport streamable-http --json
```

Apply **ONLY** the `skydive-win-agent` server entry to your target host:
- **Claude Code**: `.mcp.json` (or run the printed `claude mcp add ...` command)
- **Codex**: append `[mcp_servers.skydive-win-agent]` to `~/.codex/config.toml`
- **Cursor**: merge into `.cursor/mcp.json` under `"mcpServers"`
- **Antigravity**: merge into `~/.gemini/config/mcp_config.json` under `"mcpServers"`

**Config hygiene rules**:
1. Never overwrite existing MCP servers, model providers, or `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL`.
2. Never bind `0.0.0.0`, never expose ports publicly, and never alter Windows Firewall or Smart App Control settings.

## 4. Optional: Connect Any Vision Model (BYOM) via `.secrets/env`

Skydive's built-in Fast-Path + UIA/Vision Grounding works with **zero API keys**. For open-ended tasks in arbitrary software, configure **any model** outside git:

1. Copy `config/secrets.env.example` to `.secrets/env` (gitignored).
2. Add your chosen provider key (`OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `OPENROUTER_API_KEY`, `DASHSCOPE_API_KEY`) — **OR** run **100% offline local Ollama** (`OLLAMA_HOST=http://127.0.0.1:11434`, e.g. `qwen2.5vl:7b`) with zero API keys.
3. Never commit `.secrets/env` or print keys to logs.

## 5. Safety Rules When Calling Skydive MCP Tools

- **Always check inner business status**: HTTP 200 can carry structured rejections (`ok: false`, `status: "denied" | "timeout" | "target_mismatch" | "invalid_input" | "blocked_by_emergency_stop"`).
- **4-Tier Authorization**:
  - **Tier 0**: `screen_observe`, `desktop_read_result`, benign clicks/typing in normal apps.
  - **Tier 1**: Guarded apps (`msedge.exe`, browsers, chat/mail) & logins require `session_open(...)` approved locally by the host user on the desktop modal.
  - **Tier 2**: Send / Delete / Pay / Publish always require per-action user confirmation.
  - **Tier 3 (Hard Deny)**: Never touch CAPTCHAs, payment passwords/PINs, password managers, UAC, or Skydive's own consent/HUD windows.
- **Paint / Canvas Flood-Fill Protection**: Pass `expect={"prevent_flood_leak": true}` on fill clicks so Skydive simulates connected-region coverage before clicking and aborts with `0` ruined pixels if a boundary is open.
- **Emergency Stop (`EMERGENCY_STOP`)**: Any client can trigger `safety_emergency_stop`, and the host user can interrupt instantaneously by moving the physical mouse or double-tapping `Esc`. Remote `safety_reset` is permanently rejected; the host user resets via the desktop **`Skydive 本地急停控制条`** HUD pill (excluded from AI screenshots via `WDA_EXCLUDEFROMCAPTURE`).

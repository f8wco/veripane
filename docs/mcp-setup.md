# MCP Client Integration Guide (Claude / Codex / Gemini / Antigravity / 甜豆)

`skydive-win-agent` acts as a **Windows Real-Human Computer-Use MCP Plugin** — external AI tools connect over MCP (`stdio`, `sse`, or `streamable-http`) to observe the screen, inspect Windows UIA trees, and operate existing desktop software under **4-tier authorization** and a **hardware-level kill-switch**.

## 1. MCP Server Registration Example (`stdio`)

Add to your MCP client config (e.g. Antigravity, Claude Code, Codex, Gemini CLI, or 甜豆):

```json
{
  "mcpServers": {
    "skydive-win-agent": {
      "command": "python",
      "args": [
        "-m",
        "skydive_brain.mcp_server",
        "--transport",
        "stdio",
        "--live"
      ],
      "env": {
        "PYTHONPATH": "C:\\Users\\Li\\Desktop\\Skydive\\core_py;C:\\Users\\Li\\Desktop\\Skydive\\brain"
      }
    }
  }
}
```

> Omit `--live` to run in safe **Dry-Run** mode where zero OS mouse/keyboard input is injected.
> Set `OPENAI_API_KEY` / `GEMINI_API_KEY` / `DASHSCOPE_API_KEY` in your own environment if you want open-ended cloud VLM planning on top of the built-in zero-key Fast-Path & Local Visual+UIA Grounding Brain.

## 2. Four-Tier Authorization Model

| Tier | Scope | Policy |
|---|---|---|
| **Tier 0 (`default_open`)** | Screen observation, UIA tree inspection, benign clicks/typing in normal apps (Notepad, Calculator, Paint) | Enabled by default |
| **Tier 1 (`session_grant`)** | Login screens & guarded apps (`msedge.exe`, `chrome.exe`, `wechat.exe`, `outlook.exe`, `slack.exe`, etc.) | Requires active user-opened `session_open(...)` grant with TTL & app allowlist |
| **Tier 2 (`confirm_each`)** | Sending (`发送`/`Send`), Deleting (`删除`/`Delete`), Payments (`付款`/`支付`/`Pay`), Publishing (`发布`/`Publish`), Shell/Run (`Shift+Delete`, `Win+R`, terminals) | Pauses with click-through Overlay countdown and requires explicit per-action user confirmation |
| **Tier 3 (`never_touch`)** | **CAPTCHAs** (`验证码`/`reCAPTCHA`/`Turnstile`/`滑块验证`), **Payment Passwords / PIN / CVV** (`支付密码`/`付款密码`/`交易密码`), Password Managers (`1Password`/`KeePass`/`Bitwarden`), UAC | **Absolute HARD DENY** — never touched, cannot be overridden by any session grant |

## 3. Exposed MCP Tools

- `session_open` / `session_status` / `session_revoke` — Tier-1 session authorization lifecycle (**`session_open` prompts the local desktop user for approval by default** via a topmost countdown modal; configurable via `[safety] require_local_session_approval` in `brain/config.toml`)
- `screen_observe` — Live screenshot metadata (optional base64 JPEG) + foreground app + Windows `IUIAutomation` semantic tree
- `desktop_execute_goal` — Single-sentence cross-app orchestration (Fast-Path + Action Memory Replay + Multi-Step Vision+UIA Pipeline + Post-Action Verification + Result Readback)
- `desktop_perform_actions` — Direct multi-step action batch under 4-tier safety gating + **automatic post-action visual/window verification** (aborts remaining actions on canvas flood-fill leaks, unexpected window loss, or missed strokes)
- `desktop_read_result` — Live UIA value & visible text readback
- `voice_command` — Local offline `faster-whisper` audio transcription → cross-app execution
- `safety_emergency_stop` — Immediate remote kill-switch callable by any client
- `safety_reset` — **Rejected for remote MCP callers** (logged to audit); only the local host user may reset `EMERGENCY_STOP`
- `audit_recent` — Query structured JSONL audit logs (`logs/mcp_audit.jsonl`)

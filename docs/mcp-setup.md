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

## 1.5 Streamable HTTP Transport (`127.0.0.1` Loopback Only)

For remote AI orchestrators connecting over a local SSH tunnel (never bind `0.0.0.0` or open public firewall ports):

```powershell
$env:PYTHONPATH = "C:\Users\Li\Desktop\Skydive\core_py;C:\Users\Li\Desktop\Skydive\brain"
python -m skydive_brain.mcp_server --transport streamable-http --host 127.0.0.1 --http-port 18766 --live
```

### Executable Streamable HTTP Handshake, Tool Call & Session Close

Every Streamable HTTP request must send `Accept: application/json, text/event-stream` and `Content-Type: application/json`, and reuse the `Mcp-Session-Id` returned by `initialize`. Close the HTTP transport session with `DELETE /mcp` when finished:

```python
import json, urllib.request

URL = "http://127.0.0.1:18766/mcp"
BASE_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json, text/event-stream",
}

def rpc(body: dict, session_id: str | None = None, timeout: float = 15.0):
    headers = dict(BASE_HEADERS)
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    req = urllib.request.Request(URL, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.headers.get("Mcp-Session-Id"), resp.read().decode("utf-8")

# 1. Initialize (returns serverInfo.version e.g. "0.2.0+<sha>" and Mcp-Session-Id)
_, sid, init_body = rpc({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1.0"}},
})
# 2. Send notifications/initialized (HTTP 202)
rpc({"jsonrpc": "2.0", "method": "notifications/initialized"}, session_id=sid)
# 3. Call session_status (read structuredContent directly or parse content[0].text)
_, _, status_body = rpc({
    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
    "params": {"name": "session_status", "arguments": {}},
}, session_id=sid)
# 4. Close HTTP transport session cleanly (HTTP 200)
del_req = urllib.request.Request(URL, headers={"Mcp-Session-Id": sid}, method="DELETE")
with urllib.request.urlopen(del_req, timeout=5.0) as resp:
    assert resp.status == 200
```

### Protocol Success vs Business Status & Timeout Budgets

- **Always inspect inner business fields**: MCP transport returns HTTP 200 (`isError=false`) for structured business rejections (such as `denied_remote_reset`, `local_consent_timeout`, `target_mismatch`, `invalid_input`, `blocked_by_emergency_stop`, or `confirmation_required`). Check `structuredContent["ok"]` / `structuredContent["status"]` / `structuredContent["error_code"]` (or `all_passed` on `desktop_execute_goal`).
- **Recommended client timeouts**:
  - `initialize`, `tools/list`, `session_status`, `audit_recent`, `safety_emergency_stop`: **5–10 s**
  - `screen_observe` (with `require_fresh=True`), `desktop_read_result`: **10 s**
  - `desktop_execute_goal`, `desktop_perform_actions`: **30–60 s**
  - `session_open` (waits for local desktop user confirmation, default server timeout 30 s): **45–60 s**
- **Local Desktop Reset Entry (`EMERGENCY_STOP`)**:
  - Remote MCP `safety_reset` is always denied and audited.
  - When `--live` runs inside the interactive desktop session, Skydive shows a compact floating bottom-right control pill titled **`Skydive 本地急停控制条`** (Tier-3 blacklisted so AI cannot click it). When `EMERGENCY_STOP` is active, click **`点此复位急停`** → confirm in the **`Skydive 本地安全授权确认`** modal (also Tier-3 blacklisted) to re-arm control.
  - Note: invoking GUI consent dialogs from a non-interactive Windows Session 0 SSH shell cannot render on the interactive desktop; `ConsentResult` reports `windows_session_id` and `dialog_shown=false` to make this immediately diagnosable.
- **SSH Tunnel Troubleshooting (Windows)**:
  - Keep SSH port forwarding strictly loopback (`ssh -L 127.0.0.1:18766:127.0.0.1:18766 ...`).
  - If Windows' built-in OpenSSH client truncates long remote command stdout on a remote workstation, use Git-bundled OpenSSH for remote shell inspection while keeping loopback tunnel bindings unchanged (never expose `0.0.0.0` or modify host firewall rules).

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

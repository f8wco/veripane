<div align="center">

<img src="assets/veripane-banner.svg" alt="VeriPane for Windows" width="840">

# VeriPane for Windows

**Verified Windows-native Computer-Use MCP Plugin & Desktop Agent** *(formerly Skydive)*.  
**19.5 ms DXGI capture · 7.2 ms SendInput clicks · 26.9 ms control loop · 4-Tier Safety · Any Model · Smart App Control Ready.**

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
  <img alt="Capture: 19.5ms DXGI" src="https://img.shields.io/badge/DXGI%20capture-19.5%20ms-0284C7?style=flat-square">
  <img alt="Portable: 138 KB" src="https://img.shields.io/badge/portable%20bundle-138%20KB-059669?style=flat-square">
  <img alt="MCP: 11 Tools" src="https://img.shields.io/badge/MCP-stdio%20%2B%20HTTP%20(11%20tools)-6D28D9?style=flat-square">
</p>

<img src="assets/veripane-demo.gif" alt="VeriPane live workflow: UIA rectangle drawing, pre-action flood-leak guard, enclosed fill, and 4.1ms hardware E-Stop" width="680">

<sub>Workflow preview: UIA-grounded shape drawing -> pre-action flood-leak guard -> verified enclosed fill -> 4.1 ms hardware kill-switch with local HUD reset (excluded from capture via <code>WDA_EXCLUDEFROMCAPTURE</code>).</sub>

</div>

---

## Why VeriPane for Windows?

Most computer-use agents either lock you to macOS and a \$100+/mo subscription, rely on slow full-screen polling without verifying what actually happened, or break immediately on Windows 11 machines with **Smart App Control (SAC)** enforced.

**VeriPane for Windows** is built from the ground up as a **Windows-first Computer-Use MCP Plugin** for coding agents (**Claude Code**, **Codex**, **Cursor**, **Antigravity**) and standalone workflows:

- **Millisecond Windows Core**: Pure-`ctypes` DirectX 11 **DXGI Desktop Duplication** (`d3d11.dll` + `dxgi.dll`, **19.5 ms p50** live `3440×1440 → 1280×536` JPEG), **7.2 ms** `SendInput` clicks, and **26.9 ms/step** (~37 steps/s) full local control loops — plus a companion ~1.2 MB native Rust engine in `core/` (CI-verified on `windows-latest`).
- **Hybrid UIA + Vision Grounding & Self-Verification**: Combines real in-process Windows COM **`IUIAutomation`** semantic trees with pixel-level **pre-action flood-leak simulation** (`predict_flood_fill_coverage`) and **post-action visual + PID/HWND verification** (`PostActionVerifier`) — never silently reporting false success.
- **4-Tier Authorization & Hardware Override**: Independent `WH_MOUSE_LL` / `WH_KEYBOARD_LL` hooks detect physical human input via `LLMHF_INJECTED` / `LLKHF_INJECTED` (**4.1 ms** halt, auto-releasing held modifiers). Remote `safety_reset` is permanently rejected; only the host user can re-arm via the desktop HUD pill (`WDA_EXCLUDEFROMCAPTURE` + Tier-3 blacklisted).
- **100% Windows Smart App Control Resilient**: Runs using **only Microsoft-signed Windows system DLLs** (`d3d11.dll`, `dxgi.dll`, `gdiplus.dll`, `gdi32.dll`, `user32.dll`, `ole32.dll`, `UIAutomationCore.dll`, `winmm.dll`) — zero unsigned `.exe` or `.pyd` dependencies required.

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

Measured live on **Windows 11 Pro (`3440×1440` Ultrawide @ 96 DPI, Smart App Control Enforced)** using `python -m veripane_brain.bench --json` — every number is directly measured (zero estimates):

| Benchmark (`3440×1440 → 1280×536`) | Before Optimization | After Optimization | Speedup |
|---|---:|---:|---:|
| **Live Changing-Screen Capture + JPEG** (`n=20`) | `199.17 ms` p50 (`249.93 ms` p95) | **`19.47 ms` p50** (`25.25 ms` p95) | **10.2×** |
| **Static-Screen Hardware Change Check** (`n=20`) | `199.17 ms` p50 | **`0.02 ms` p50** (`0.15 ms` p95) | **~9,900×** |
| **Win32 `SendInput` Click** (`n=15`) | `29.36 ms` p50 (`30.84 ms` p95) | **`7.22 ms` p50** (`8.03 ms` p95) | **4.1×** |
| **Full Control Loop Step** (capture + fg + gate + click, `n=12`) | `222.00 ms` p50 (`260.03 ms` p95) | **`26.92 ms` p50** (`38.63 ms` p95) | **8.2×** |
| **Hardware Emergency Stop** (local / IPC WS ack, `n=15`) | `4.08 ms` / `0.46 ms` p50 | **`4.16 ms` / `0.47 ms` p50** | Maintained |
| **Notepad Write + Save + Exact Readback** (`n=3`) | `938.8 ms` p50 (`1148.2 ms` max) | **`343.5 ms` p50** (`284–561 ms`) | **2.7×** |
| **Calculator Eval + Exact `Decimal` Readback** (`n=4`) | `1865.9 ms` p50 (prev 10x `~3.9 s`) | **`832.1 ms` p50** (`823 ms` warm / `2501 ms` cold) | **2.2×–4.7×** |

---

## Unseen App Grounding & Paint Flood Guard

Verified live on **4 non-preset Windows 11 apps** (`scripts/v2_unseen_apps_verify.py`):

| Unseen App | Live Task | Verification & Metrics | Result |
|---|---|---|---:|
| **Microsoft Paint (`mspaint.exe`)** | 1) Blank-canvas fill click (`prevent_flood_leak=True`)<br>2) Native UIA `矩形` draw + pre-checked interior Red fill | 1) Pre-action simulator predicted `98.53%` leak -> **aborted before clicking (`0` pixels ruined)**<br>2) Simulator predicted `12.94%` enclosed -> actual fill **`13.34%`** (`0%` leak!) | **PASS** |
| **Character Map (`charmap.exe`)** | Locate & toggle `高级查看(V)` checkbox via generic UIA | `707 ms`, UIA tree verified expansion **`18 → 29`** controls | **PASS** |
| **Windows Settings (`SystemSettings.exe`)** | Non-destructive subpage click (`蓝牙和其他设备`) + honest RDP check | Page transition verified (`61 → 54` UIA items); RDP-disabled display dropdown honestly reported `NEEDS_MODEL` (zero fake success) | **PASS** |
| **File Explorer (`explorer.exe`)** | Read-only item count inspection on repo folder | **`232 ms`**, **0 mutating actions**, exact readback **`12 个项目`** | **PASS** |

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
| **`dist/veripane-portable.pyz`** (single-file zipapp) | **138.0 KB** | **~96 ms p50** | **PASS (zero unsigned binaries; uses Microsoft-signed OS DLLs)** |
| **`dist/veripane-portable-win64.zip`** | **138.7 KB** | **~96 ms p50** | **PASS (drop-in portable bundle + `veripane.cmd` + `SKILL.md`)** |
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

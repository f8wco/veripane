# Skydive-Win-Agent (Private)

> Safety-first **Windows Real-Human Computer-Use MCP Plugin** built on a hybrid **Rust Native Engine + Python ctypes Core + Multimodal Brain** architecture. External AI tools (Claude / Codex / Gemini / Antigravity / 甜豆) connect via **MCP (`stdio` / `sse` / `streamable-http`)** to see the live screen, inspect Windows `IUIAutomation` trees, and operate existing desktop software under **4-tier authorization** and a **hardware-level kill-switch**.

See [docs/mcp-setup.md](docs/mcp-setup.md) for MCP client configuration and tool documentation.

---

## Architecture Overview / 核心架构

Instead of traditional turn-based RPA (`screenshot -> serial request -> blind coordinate click`), this project splits execution into an **asynchronous streaming pipeline** with an independent OS-level hardware safety brake:

```mermaid
flowchart LR
    subgraph RustCore["Rust Native Engine (skydive-core)"]
        DPI["Per-Monitor DPI Aware v2"]
        Hooks["High-Priority LL Hooks<br/>WH_MOUSE_LL / WH_KEYBOARD_LL<br/>(LLMHF_INJECTED Kill-Switch)"]
        Cap["Incremental Capture Thread<br/>DXGI Dirty Rects + GDI Fallback<br/>Full-Res ROI Cache"]
        UIA["Windows UIA Tree<br/>GetForegroundWindow + IUIAutomation"]
        Exec["Win32 SendInput Executor<br/>VirtualDesk [0,65535] + Unicode"]
        Ov["Click-Through Overlay<br/>WS_EX_LAYERED | TRANSPARENT<br/>WDA_EXCLUDEFROMCAPTURE"]
        IPC["Loopback WebSocket Server<br/>127.0.0.1 + Token Auth"]
    end

    subgraph PyBrain["Python Agent Brain (skydive_brain)"]
        Slot["LatestFrameSlot<br/>(Drop-Oldest Backpressure)"]
        VLM["Unified Multi-Model Adapter<br/>OpenAI / Gemini / Qwen-VL<br/>UI-TARS / Ollama / Custom"]
        Ground["Hybrid Grounding<br/>UIA BoundingRect Snap +<br/>Stage-2 High-Res Crop"]
        Gate["Pre-Action Gatekeeper<br/>Context Blacklist + Risk Countdown<br/>+ Prompt-Injection Shield"]
    end

    Cap -- "Dirty Frames Only" --> IPC
    Hooks -- "Instant EMERGENCY_STOP" --> Exec
    Hooks -- "SafetyEvent" --> IPC
    IPC <--> Slot
    Slot --> VLM
    UIA --> IPC --> Ground
    VLM --> Ground --> Gate
    Gate -- "Highlight / Countdown / Guide" --> Ov
    Gate -- "Verified Action" --> Exec
```

---

## Key Features / 核心特性

1. **Incremental Screen Streaming (`core/src/capture.rs`)**
   - Native **DXGI Desktop Duplication API** with `GetFrameDirtyRects` & `GetFrameMoveRects`, skipping encode/transmit entirely when the desktop is static (*static-screen silence*).
   - Automatic **GDI `BitBlt` fallback** with strided diff detection for Windows Sandbox / RDP / software GPUs.
   - **Dual-stream architecture**: scaled streaming JPEG for fast VLM ingestion + native full-resolution frame cache for on-demand Stage-2 lossless PNG ROI crops (`request_crop`).
2. **Hybrid Visual + Windows UIA Grounding (`core/src/uia.rs`, `brain/skydive_brain/grounding.py`)**
   - Strictly initializes **Per-Monitor DPI Aware v2** (`SetProcessDpiAwarenessContext`) on line 1 of `main()`.
   - Unified `[0, 1000]` normalized coordinates across all VLMs, snapped against native Windows `IUIAutomation` `BoundingRectangle` when available, with pure visual fallback + Stage-2 high-res ROI zoom for games/Canvas/custom UIs.
   - Accurate multi-monitor & negative-coordinate mapping via `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` (`[0, 65535]`).
3. **Multi-Provider Multimodal Model Support (`brain/skydive_brain/models/`)**
   - One unified adapter interface supporting **OpenAI**, **Google Gemini (native REST)**, **Qwen-VL (DashScope)**, **UI-TARS (vLLM/SGLang, including native `Thought/Action` syntax)**, **Ollama**, **OpenRouter**, and any OpenAI-compatible endpoint.
   - Supports both **Control Mode** (direct execution with visual highlights) and **Guide Mode** (annotate-only circles/boxes on screen, zero input injection).
4. **Click-Through Transparent Overlay (`core/src/overlay.rs`)**
   - Layered borderless topmost window (`WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_NOACTIVATE`) rendered via premultiplied alpha `UpdateLayeredWindow`.
   - Calls `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` so screen capture never sees the agent's own annotations (preventing visual feedback loops).
5. **Three-Layer Safety Architecture ("先装刹车、再装引擎")**
   - **Layer 1 — Hardware Kill-Switch & Human Override (`core/src/safety.rs`)**: Dedicated `THREAD_PRIORITY_HIGHEST` thread installing `WH_MOUSE_LL` & `WH_KEYBOARD_LL`. Inspects `LLMHF_INJECTED` / `LLKHF_INJECTED` so physical human mouse movement or double-pressing `Esc` within 1s flips `AtomicBool EMERGENCY_STOP = true` and releases all held modifier keys (`Ctrl/Shift/Alt/Win`).
   - **Layer 2 — Pre-Action Gatekeeper (`brain/skydive_brain/gatekeeper.py`)**: Hard-denies password managers, UAC/Windows Security, and online banking windows; freezes high-risk actions (`Shift+Delete`, `Win+R`, shell commands, buttons labeled "发送/Send/支付/Pay/确认转账/永久删除") with an Overlay countdown bar that auto-cancels unless explicitly approved.
   - **Layer 3 — Prompt-Injection Shield & Windows Sandbox (`sandbox/skydive.wsb`)**: Detects indirect prompt-injection text in screen UIA elements and provides a read-only, clipboard-isolated Windows Sandbox configuration for safe live testing.

---

## Repository Structure / 目录结构

```text
├── core/                 # Rust native engine (skydive-core, verified in GitHub Actions CI)
│   ├── src/
│   │   ├── dpi.rs        # Per-Monitor DPI Aware v2 & multi-monitor coordinate math
│   │   ├── safety.rs     # Atomic EMERGENCY_STOP + WH_MOUSE_LL / WH_KEYBOARD_LL hooks
│   │   ├── capture.rs    # DXGI dirty-rect capture + GDI fallback + ROI PNG crop cache
│   │   ├── uia.rs        # Foreground process/title & IUIAutomation control walker
│   │   ├── input.rs      # Win32 SendInput (VirtualDesk, Unicode CJK, ScanCode, Dry-Run)
│   │   ├── overlay.rs    # Click-through layered overlay + WDA_EXCLUDEFROMCAPTURE
│   │   └── ipc.rs        # Token-authenticated 127.0.0.1 WebSocket server
│   └── tests/            # Non-invasive IPC integration tests (dry-run only)
├── core_py/              # Pure Python ctypes Win32 drop-in engine (same IPC protocol, runs under Smart App Control!)
│   ├── skydive_core_py/  # ctypes DPI, LL kill-switch hooks, GDI capture + ROI crop, SendInput, layered Overlay, WS IPC
│   └── tests/            # Unit + real cross-package core_py <-> brain Dry-Run integration tests
├── brain/                # Python multimodal brain (skydive_brain)
│   ├── skydive_brain/
│   │   ├── models/       # OpenAI, Gemini, Qwen-VL, UI-TARS, Ollama adapters
│   │   ├── grounding.py  # Hybrid UIA snapping + Stage-2 crop remapping
│   │   ├── gatekeeper.py # Context blacklist, high-risk confirmation, prompt-injection shield
│   │   ├── ipc_client.py # Async WS client with drop-oldest LatestFrameSlot
│   │   ├── pipeline.py   # Async Control / Guide pipeline orchestrator
│   │   └── cli.py        # CLI runner
│   └── tests/            # Unit + mock-IPC end-to-end async tests
├── .github/workflows/    # Windows CI running Rust cargo test/build + Python pytest
├── protocol/schema.md    # Shared Local WebSocket IPC v1 specification
└── sandbox/              # Windows Sandbox (.wsb) isolated testing kit
```

---

## Quick Start / 快速开始

### Option A: Pure Python Native Engine (`core_py/`) — Works Out-of-the-Box (Even with Smart App Control)

```powershell
# Run all core_py & brain unit + cross-package Dry-Run IPC tests
$env:PYTHONPATH = "$PWD\core_py;$PWD\brain"
pytest core_py/tests brain/tests -v

# Non-invasive read-only diagnostics (DPI, capture latency, foreground controls)
python -m skydive_core_py.cli --self-test

# Start local WebSocket engine in safe DRY-RUN mode (add --live to enable real SendInput)
python -m skydive_core_py.cli --port 18765 --token skydive-local-dev-token
```

### Option B: Rust Native Engine (`core/`) — Production Performance & CI Artifact

> Verified automatically on every push via [.github/workflows/ci.yml](.github/workflows/ci.yml) (`windows-latest`: `cargo test`, `cargo build --release`, and artifact archival of `skydive-core.exe`).

```powershell
cd core
cargo test
cargo build --release
.\target\release\skydive-core.exe --self-test
```

### 2. Install & Test Python Brain

```powershell
cd brain
python -m pip install -e ".[dev]"
pytest -v
```

### 3. Configure a Vision Model Provider

Copy [`brain/config.example.toml`](brain/config.example.toml) to `brain/config.toml` or pass CLI flags:

| Provider | CLI Flag | Default Env Var / Endpoint |
|---|---|---|
| OpenAI | `--provider openai --model gpt-4o` | `OPENAI_API_KEY` |
| Google Gemini | `--provider gemini --model gemini-2.5-flash` | `GEMINI_API_KEY` |
| Alibaba Qwen-VL | `--provider qwen-vl --model qwen3-vl-plus` | `DASHSCOPE_API_KEY` |
| UI-TARS (vLLM/SGLang) | `--provider ui-tars --model UI-TARS-1.5-7B --base-url http://127.0.0.1:8000/v1` | Local |
| Ollama | `--provider ollama --model qwen2.5vl:7b` | `http://127.0.0.1:11434/v1` |

### 4. Safe Live Testing Inside Windows Sandbox

> **Safety Default:** Both `skydive-core` and `skydive-brain` default to **Dry-Run Mode** (zero mouse/keyboard injection). To test `--live` screen control safely, double-click [`sandbox/skydive.wsb`](sandbox/skydive.wsb) and follow [`sandbox/README.md`](sandbox/README.md).

---

## License

MIT License. See [LICENSE](LICENSE).

# Windows Sandbox Isolated Testing Guide

To avoid accidental clicks, keystrokes, or visual prompt-injection attacks affecting your host machine, **always test `--live` screen control inside Windows Sandbox**.

## Prerequisites (Windows 11 Pro / Enterprise)

1. Enable **Windows Sandbox** (one-time setup on host):
   - Open `Turn Windows features on or off` (`optionalfeatures.exe`) -> check **Windows Sandbox** -> reboot if prompted.
2. Build the Rust engine on the host (read-only compilation, zero live desktop interaction):
   ```powershell
   cd core
   cargo build --release
   cargo test
   ```
   The compiled binary at `core\target\release\veripane-core.exe` will automatically appear inside the Sandbox read-only share.

## Launching the Isolated Sandbox

Double-click **`sandbox\veripane.wsb`**!

Security boundaries enforced by `veripane.wsb`:
- **Host repo mapped Read-Only** (`<ReadOnly>true</ReadOnly>`)
- **Clipboard redirection disabled** (prevents host secret leakage)
- **Audio / Video / Printer redirection disabled**
- **vGPU enabled** (supports hardware-accelerated DXGI capture & layered overlay rendering)

## Recommended 5-Stage Verification Order Inside Sandbox

1. **DPI Awareness Check**: Set Sandbox display scaling to **125% or 150%**, then run:
   ```powershell
   .\setup-sandbox.ps1
   ```
   Confirm `veripane-core.exe --self-test` reports true physical resolution and effective DPI.
2. **Kill-Switch & Human Override Verification**:
   Start `veripane-core.exe` (dry-run) and verify moving the physical mouse (>14px) or double-pressing `Esc` within 1s immediately logs `EMERGENCY_STOP triggered`.
3. **DXGI / GDI Incremental Capture**:
   Verify static screens emit 0 frames and active window changes emit frames under ~30ms.
4. **Harmless Notepad / Calculator End-to-End Test**:
   Open `notepad.exe` or `calc.exe`, run `veripane-core.exe --live`, and run `veripane-brain run --live --goal "Type 你好 VeriPane in Notepad"`.
5. **Overlay & Gatekeeper Verification**:
   - Confirm the click-through Overlay highlights target boxes **without** appearing in captured frames (`WDA_EXCLUDEFROMCAPTURE`).
   - Test a high-risk action (e.g., `Shift+Delete` or clicking a button labeled "永久删除" / "Send") and verify the amber countdown confirmation bar freezes execution and auto-cancels!

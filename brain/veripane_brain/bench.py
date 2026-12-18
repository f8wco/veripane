"""Reproducible Windows desktop automation benchmark suite (`veripane bench --json`).

Measures real live latencies (never estimated):
  1. Screen capture + JPEG encode (`capture_ms`: p50 / p95 / mean, native resolution -> 1280w)
  2. Click execution (`click_ms`: direct Win32 SendInput + IPC round-trip)
  3. Emergency stop trigger & propagation (`estop_ms`: SafetyController -> IPC signal / ack)
  4. Control loop step (`control_step_ms`: capture + UIA foreground check + gatekeeper + click)
  5. End-to-end live single-app tasks: Notepad write+exact readback & Calculator eval+exact readback
     (both cold-start and warm-window runs reported explicitly).
"""

from __future__ import annotations

import asyncio
import json
import math
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "core_py") not in sys.path:
    sys.path.insert(0, str(ROOT / "core_py"))

from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import CrossAppOrchestrator
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, MoveAction
from veripane_core_py.capture import ScreenCapturer
from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_virtual_desktop
from veripane_core_py.input_exec import InputExecutor
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.protocol import ClickAction as CoreClickAction
from veripane_core_py.protocol import MoveAction as CoreMoveAction
from veripane_core_py.safety import SafetyController
from veripane_core_py.uia import get_foreground_window_info


def _stats(samples_ms: list[float]) -> dict[str, Any]:
    if not samples_ms:
        return {"n": 0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0, "min_ms": 0.0, "max_ms": 0.0}
    ordered = sorted(samples_ms)
    n = len(ordered)
    p95_idx = min(n - 1, max(0, math.ceil(0.95 * n) - 1))
    return {
        "n": n,
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[p95_idx], 2),
        "mean_ms": round(statistics.mean(ordered), 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
    }


async def run_benchmarks(
    *,
    capture_runs: int = 20,
    click_runs: int = 15,
    estop_runs: int = 15,
    include_live_apps: bool = True,
) -> dict[str, Any]:
    init_dpi_awareness()
    monitors = query_monitors()
    mon = monitors[0]
    vdesk = query_virtual_desktop()

    # 1a. Live changing-desktop capture + JPEG encode (a ticking surface forces a real new GPU frame every sample)
    ticker_script = (
        "import tkinter as tk\n"
        "r=tk.Tk(); r.title('VeriPane Frame Ticker')\n"
        "r.geometry('240x90+40+40'); r.attributes('-topmost', True)\n"
        "c=tk.Canvas(r,width=240,height=90,bg='#111'); c.pack()\n"
        "n=[0]; colors=['#22c55e','#3b82f6','#f59e0b','#ef4444']\n"
        "rect=c.create_rectangle(10,10,230,80,fill=colors[0])\n"
        "def tick():\n"
        "    n[0]+=1; c.itemconfig(rect,fill=colors[n[0]%4]); r.after(10,tick)\n"
        "r.after(10,tick); r.after(8000,r.destroy); r.mainloop()\n"
    )
    ticker_proc = subprocess.Popen([sys.executable, "-c", ticker_script])
    await asyncio.sleep(0.40)
    capturer = ScreenCapturer(mon, scale_width=1280, jpeg_quality=78, min_dirty_ratio=0.0)
    warm = capturer.capture_next(force=True)
    cap_changing_samples: list[float] = []
    cap_changing_dirty_hits = 0
    last_pkt = warm
    try:
        attempts = 0
        max_attempts = capture_runs * 3
        while len(cap_changing_samples) < capture_runs and attempts < max_attempts:
            attempts += 1
            await asyncio.sleep(0.028)  # Ensure fresh DWM GPU frame present on screen
            t0 = time.perf_counter()
            pkt = capturer.capture_next(force=True)
            dt = (time.perf_counter() - t0) * 1000.0
            if pkt is not None:
                last_pkt = pkt
                if pkt.dirty_ratio > 0:
                    cap_changing_samples.append(dt)
                    cap_changing_dirty_hits += 1
    finally:
        try:
            ticker_proc.terminate()
            ticker_proc.wait(timeout=2)
        except Exception:
            pass
    await asyncio.sleep(0.10)

    # 1b. Static-screen forced capture (hardware DXGI change detection)
    cap_static_samples: list[float] = []
    for _ in range(capture_runs):
        t0 = time.perf_counter()
        _ = capturer.capture_next(force=True)
        cap_static_samples.append((time.perf_counter() - t0) * 1000.0)
    cap_samples = cap_changing_samples

    # 2. Direct Win32 SendInput click/move latency (safe corner/benign point or non-destructive move+click on empty area)
    # Note: To avoid clicking random UI icons during micro-bench, we open a blank Notepad window
    # and click safely inside its blank client area, OR benchmark Move+Click on a dedicated blank window.
    safety = SafetyController()
    executor = InputExecutor(dry_run=False, monitor=mon, virtual_desktop=vdesk, safety=safety)

    # Create a tiny blank Tk target window so clicks land safely on our own test surface!
    click_samples: list[float] = []
    control_step_samples: list[float] = []
    gk = PreActionGatekeeper()

    target_script = (
        "import tkinter as tk\n"
        "r=tk.Tk(); r.title('VeriPane Bench Surface')\n"
        "r.geometry('320x200+120+120'); r.attributes('-topmost', True)\n"
        "c=tk.Canvas(r,width=320,height=200,bg='#181c24'); c.pack()\n"
        "n=[0]; rect=c.create_rectangle(20,20,300,180,fill='#223344')\n"
        "def on_click(e): n[0]+=1; c.itemconfig(rect,fill='#335577' if n[0]%2 else '#223344')\n"
        "c.bind('<Button-1>', on_click)\n"
        "r.after(10000, r.destroy); r.mainloop()\n"
    )
    target_proc = subprocess.Popen([sys.executable, "-c", target_script])
    await asyncio.sleep(0.45)
    try:
        # Click center of our own safe bench surface (~280, 220 physical px)
        tx = int(round((280 - mon.left) * 1000.0 / max(1, mon.width)))
        ty = int(round((220 - mon.top) * 1000.0 / max(1, mon.height)))
        tx = max(5, min(995, tx))
        ty = max(5, min(995, ty))

        # Warm-up 1 click
        executor.execute(CoreClickAction(x=tx, y=ty))
        for _ in range(click_runs):
            t0 = time.perf_counter()
            out = executor.execute(CoreClickAction(x=tx, y=ty))
            dt = (time.perf_counter() - t0) * 1000.0
            if out.ok:
                click_samples.append(dt)

        # 3. Full local control loop step: capture + foreground OS check + gatekeeper + SendInput click
        fg_win = get_foreground_window_info()
        fg_brain = (
            ForegroundWindowInfo(
                hwnd=fg_win.hwnd,
                pid=fg_win.pid,
                process_name=fg_win.process_name,
                window_title=fg_win.window_title,
            )
            if fg_win
            else None
        )
        for _ in range(min(12, click_runs)):
            await asyncio.sleep(0.020)  # Let click color flip present so capture is a genuine new frame!
            t0 = time.perf_counter()
            _ = capturer.capture_next(force=True)
            _ = get_foreground_window_info()
            _ = gk.evaluate(action=ClickAction(x=tx, y=ty), foreground=fg_brain)
            _ = executor.execute(CoreClickAction(x=tx, y=ty))
            control_step_samples.append((time.perf_counter() - t0) * 1000.0)
    finally:
        try:
            target_proc.terminate()
            target_proc.wait(timeout=2)
        except Exception:
            pass

    # 4. Emergency stop latency (both local SafetyController atomic trip + full IPC WS round-trip)
    estop_local_samples: list[float] = []
    for _ in range(estop_runs):
        safety.reset()
        t0 = time.perf_counter()
        safety.trigger_stop("bench_stop")
        blocked = executor.execute(CoreMoveAction(x=500, y=500))
        estop_local_samples.append((time.perf_counter() - t0) * 1000.0)
        assert blocked.blocked_by_emergency_stop

    # Full IPC emergency_stop + click round-trip over local WebSocket
    estop_ipc_samples: list[float] = []
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    core_cfg = EngineConfig(
        host="127.0.0.1",
        port=0,
        auth_token=cfg.ipc.token,
        dry_run=False,
        enable_hooks=False,
        enable_overlay=False,
        max_fps=10,
        scale_width=1280,
    )
    server = CoreEngineServer(core_cfg)
    bound_port = await server.start()
    cfg.ipc.port = bound_port
    ipc = CoreIpcClient(cfg.ipc)
    await ipc.connect()

    app_benchmarks: dict[str, Any] = {}
    try:
        for _ in range(estop_runs):
            await ipc.reset_emergency_stop()
            t0 = time.perf_counter()
            ack = await ipc.trigger_emergency_stop()
            estop_ipc_samples.append((time.perf_counter() - t0) * 1000.0)
            assert ack.ok and ipc.emergency_stop
        await ipc.reset_emergency_stop()

        if include_live_apps:
            orch = CrossAppOrchestrator(config=cfg, ipc=ipc)
            # Ensure clean start (no pre-existing Calculator/Notepad)
            subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
            subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
            await asyncio.sleep(0.25)

            # Notepad benchmark (3 runs)
            notepad_runs: list[dict[str, Any]] = []
            for idx, txt in enumerate(("VeriPaneBench01", "VeriPaneBench02", "VeriPaneBench03"), 1):
                t0 = time.perf_counter()
                res = await orch.execute_goal(f"在记事本写入「{txt}」")
                dt = round((time.perf_counter() - t0) * 1000.0, 1)
                sub = res.subtasks[0] if res.subtasks else None
                notepad_runs.append(
                    {
                        "run": idx,
                        "passed": res.all_passed,
                        "duration_ms": dt,
                        "readback": sub.readback if sub else "",
                    }
                )
            subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

            # Calculator benchmark: 1 cold start + 3 consecutive expressions
            calc_runs: list[dict[str, Any]] = []
            for idx, expr in enumerate(("128*64", "37+58", "91-24", "144/12"), 1):
                t0 = time.perf_counter()
                res = await orch.execute_goal(f"用计算器算 {expr} 并读回结果")
                dt = round((time.perf_counter() - t0) * 1000.0, 1)
                sub = res.subtasks[0] if res.subtasks else None
                calc_runs.append(
                    {
                        "run": idx,
                        "expr": expr,
                        "passed": res.all_passed,
                        "duration_ms": dt,
                        "readback": sub.readback if sub else "",
                    }
                )
            subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)

            app_benchmarks = {
                "notepad": {
                    "passed": sum(1 for r in notepad_runs if r["passed"]),
                    "total": len(notepad_runs),
                    "stats": _stats([r["duration_ms"] for r in notepad_runs if r["passed"]]),
                    "runs": notepad_runs,
                },
                "calculator": {
                    "passed": sum(1 for r in calc_runs if r["passed"]),
                    "total": len(calc_runs),
                    "cold_ms": calc_runs[0]["duration_ms"] if calc_runs else 0.0,
                    "warm_stats": _stats([r["duration_ms"] for r in calc_runs[1:] if r["passed"]]),
                    "all_stats": _stats([r["duration_ms"] for r in calc_runs if r["passed"]]),
                    "runs": calc_runs,
                },
            }
    finally:
        await ipc.close()
        await server.stop()

    return {
        "timestamp_ms": int(time.time() * 1000),
        "monitor": {
            "width": mon.width,
            "height": mon.height,
            "dpi_x": mon.dpi_x,
            "scale_factor": round(mon.dpi_x / 96.0, 2),
        },
        "encoded_frame": {
            "width": last_pkt.encoded_width if last_pkt else 0,
            "height": last_pkt.encoded_height if last_pkt else 0,
            "jpeg_bytes": (len(last_pkt.image_base64) * 3 // 4) if last_pkt else 0,
            "backend": capturer.backend_name,
        },
        "capture_ms": {**_stats(cap_samples), "dirty_frames": cap_changing_dirty_hits},
        "capture_static_ms": _stats(cap_static_samples),
        "click_ms": _stats(click_samples),
        "control_step_ms": _stats(control_step_samples),
        "estop_local_ms": _stats(estop_local_samples),
        "estop_ipc_ms": _stats(estop_ipc_samples),
        "live_apps": app_benchmarks,
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="veripane-bench", description="Run real Windows latency benchmarks")
    p.add_argument("--json", action="store_true", help="Output machine-readable JSON")
    p.add_argument("--micro-only", action="store_true", help="Skip live Notepad/Calculator app tasks")
    p.add_argument("--output", default=None, help="Optional JSON output file path")
    p.add_argument("-n", "--runs", type=int, default=20, help="Capture sample count (default: 20)")
    args = p.parse_args(argv)

    res = asyncio.run(
        run_benchmarks(
            capture_runs=max(5, args.runs),
            click_runs=min(15, max(5, args.runs)),
            estop_runs=min(15, max(5, args.runs)),
            include_live_apps=not args.micro_only,
        )
    )
    txt = json.dumps(res, ensure_ascii=False, indent=2)
    if args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(txt, encoding="utf-8")
    print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

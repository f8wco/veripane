"""Reproducible Windows desktop automation benchmark suite (`veripane bench --json`).

Measures real live latencies (never estimated):
  1. Screen capture + JPEG encode (`capture_ms` changing / `capture_static_ms` DXGI hardware diff)
  2. Desktop window inventory (`window_list_ms`: cached Win32 `EnumWindows` + Tier-3 redaction)
  3. Hybrid Shallow-First COM UIA snapshot (`uia_ms`: `ControlViewCondition` + `AutomationElementMode_None`)
  4. Zero-swap BGRA Set-of-Mark JPEG render (`som_render_ms`: native GDI+ BGRA in-place badges)
  5. Zero-swizzle BGRA PostActionVerifier (`verifier_ms`: full frame diff + canvas flood check)
  6. Offline Windows.Media.Ocr (`win_ocr_ms`: parallel dual-polarity WinRT OCR when available)
  7. Click execution (`click_ms`: direct Win32 SendInput) & control loop step (`control_step_ms`)
  8. Emergency stop trigger & propagation (`estop_local_ms` atomic / `estop_ipc_ms` full WS round-trip)
  9. End-to-end live single-app tasks (`live_apps`: Notepad write+readback & Calculator eval+readback).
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
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    MonitorInfo as BrainMonitorInfo,
    MoveAction,
    UiaElementInfo as BrainUiaElementInfo,
)
from veripane_brain.som import build_som_elements, render_som_jpeg_base64
from veripane_brain.verifier import ActionExpectation, PostActionVerifier
from veripane_brain.win_ocr import WinOcrEngine
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.capture import ScreenCapturer
from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_virtual_desktop
from veripane_core_py.input_exec import InputExecutor
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.protocol import ClickAction as CoreClickAction
from veripane_core_py.protocol import MoveAction as CoreMoveAction
from veripane_core_py.safety import SafetyController
from veripane_core_py.uia import capture_uia_snapshot, get_foreground_window_info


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
    capture_backend_name = capturer.backend_name

    # 1c. Desktop window inventory (`list_desktop_windows` + Tier-3 redaction)
    mon_brain = BrainMonitorInfo(**mon.model_dump())
    gk = PreActionGatekeeper()
    window_list_samples: list[float] = []
    last_windows_count = 0
    _ = list_desktop_windows(mon_brain, gatekeeper=gk, max_windows=40)
    for _ in range(min(20, max(5, capture_runs))):
        t0 = time.perf_counter()
        wins_b = list_desktop_windows(mon_brain, gatekeeper=gk, max_windows=40)
        window_list_samples.append((time.perf_counter() - t0) * 1000.0)
        last_windows_count = len(wins_b)

    # 1d. Hybrid Shallow-First COM UIA snapshot (`capture_uia_snapshot`)
    uia_samples: list[float] = []
    uia_fg, uia_els = capture_uia_snapshot(mon, max_elements=60)
    for _ in range(min(15, max(5, capture_runs))):
        t0 = time.perf_counter()
        uia_fg, uia_els = capture_uia_snapshot(mon, max_elements=60)
        uia_samples.append((time.perf_counter() - t0) * 1000.0)
    uia_fg_proc = uia_fg.process_name if uia_fg else ""
    brain_uia_els = [
        BrainUiaElementInfo(
            name=e.name,
            control_type=e.control_type,
            automation_id=e.automation_id,
            bbox_norm=e.bbox_norm,
            bbox_px=e.bbox_px,
            is_enabled=e.is_enabled,
        )
        for e in uia_els
    ]

    # 1e. Zero-swap BGRA Set-of-Mark render + JPEG re-encode (`render_som_jpeg_base64`)
    som_samples: list[float] = []
    som_marks = build_som_elements(brain_uia_els, max_marks=40)
    if not som_marks:
        # Ensure representative workload even on sparse desktops (12 synthetic bounding boxes)
        som_marks = build_som_elements(
            [
                BrainUiaElementInfo(
                    name=f"Btn {i}",
                    control_type="Button",
                    automation_id=f"btn_{i}",
                    bbox_norm=(50 + (i % 4) * 200, 100 + (i // 4) * 180, 190 + (i % 4) * 200, 170 + (i // 4) * 180),
                    bbox_px=(50, 100, 190, 170),
                    is_enabled=True,
                )
                for i in range(12)
            ],
            max_marks=40,
        )
    if last_pkt is not None and last_pkt.image_base64:
        _ = render_som_jpeg_base64(last_pkt.image_base64, som_marks)
        for _ in range(min(15, max(5, capture_runs))):
            t0 = time.perf_counter()
            _ = render_som_jpeg_base64(last_pkt.image_base64, som_marks)
            som_samples.append((time.perf_counter() - t0) * 1000.0)

    # 1f. Zero-swizzle BGRA PostActionVerifier (`verify` on real captured frames)
    verifier_samples: list[float] = []
    if last_pkt is not None and last_pkt.image_base64:
        v_fg = (
            ForegroundWindowInfo(
                hwnd=uia_fg.hwnd,
                pid=uia_fg.pid,
                process_name=uia_fg.process_name,
                window_title=uia_fg.window_title,
            )
            if uia_fg
            else None
        )
        ver = PostActionVerifier(ActionExpectation(allow_window_switch=True))
        _ = ver.verify(
            action=ClickAction(x=500, y=500),
            before_frame_b64=last_pkt.image_base64,
            after_frame_b64=last_pkt.image_base64,
            before_fg=v_fg,
            after_fg=v_fg,
        )
        for _ in range(min(15, max(5, capture_runs))):
            t0 = time.perf_counter()
            _ = ver.verify(
                action=ClickAction(x=500, y=500),
                before_frame_b64=last_pkt.image_base64,
                after_frame_b64=last_pkt.image_base64,
                before_fg=v_fg,
                after_fg=v_fg,
            )
            verifier_samples.append((time.perf_counter() - t0) * 1000.0)

    # 1g. Offline Windows.Media.Ocr warm frame recognition (skips cleanly if unavailable)
    win_ocr_samples: list[float] = []
    win_ocr_available = False
    win_ocr_boxes = 0
    if last_pkt is not None and last_pkt.image_base64 and sys.platform == "win32":
        ocr_eng = WinOcrEngine()
        try:
            warm_ocr = ocr_eng.recognize_base64(last_pkt.image_base64, max_boxes=80, use_cache=False)
            if warm_ocr.ok:
                win_ocr_available = True
                win_ocr_boxes = len(warm_ocr.boxes)
                for _ in range(5):
                    t0 = time.perf_counter()
                    r_o = ocr_eng.recognize_base64(last_pkt.image_base64, max_boxes=80, use_cache=False)
                    if r_o.ok:
                        win_ocr_samples.append((time.perf_counter() - t0) * 1000.0)
                        win_ocr_boxes = len(r_o.boxes)
        except Exception:
            win_ocr_available = False
        finally:
            ocr_eng.close()

    # 2. Direct Win32 SendInput click/move latency (safe corner/benign point or non-destructive move+click on empty area)
    # Note: To avoid clicking random UI icons during micro-bench, we open a blank Notepad window
    # and click safely inside its blank client area, OR benchmark Move+Click on a dedicated blank window.
    safety = SafetyController()
    executor = InputExecutor(dry_run=False, monitor=mon, virtual_desktop=vdesk, safety=safety)

    # Create a tiny blank Tk target window so clicks land safely on our own test surface!
    click_samples: list[float] = []
    control_step_samples: list[float] = []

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
        capturer.close()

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
            try:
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
                orch.close()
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
            "backend": capture_backend_name,
        },
        "capture_ms": {**_stats(cap_samples), "dirty_frames": cap_changing_dirty_hits},
        "capture_static_ms": _stats(cap_static_samples),
        "window_list_ms": {**_stats(window_list_samples), "windows_found": last_windows_count},
        "uia_ms": {
            **_stats(uia_samples),
            "foreground_process": uia_fg_proc,
            "elements_count": len(brain_uia_els),
        },
        "som_render_ms": {**_stats(som_samples), "annotated_count": len(som_marks)},
        "verifier_ms": _stats(verifier_samples),
        "win_ocr_ms": {
            **_stats(win_ocr_samples),
            "available": win_ocr_available,
            "boxes": win_ocr_boxes,
        },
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

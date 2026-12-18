"""Live desktop verification suite for VeriPane v0.54.0 (Round 52 — 49 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 49th Zero-Coordinate Primitive `read_tray_icons` (read-only safe Windows taskbar/system-tray inspector):
   - Queries `category="system_tray"` on real Windows 11 `Shell_TrayWnd`, verifying built-in system tray
     icons (volume/clock/network/overflow) with valid `bbox_norm` & `center_norm` (never printing any
     third-party private tray icon labels!).
   - Queries `include_taskbar_apps=True, category="taskbar_shell"` verifying `StartButton`/`SearchButton`.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_tray_icons` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `brain/veripane_brain/verifier.py` L2-cache-resident SIMD benchmarks vs `v0.53.0` baselines
   (`316.137 ms` small-change 100×, `984.995 ms` dense-flood 100×, `133.323 ms` Paint verify 50×).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_tray_icons`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo  # noqa: E402
from veripane_brain.verifier import (  # noqa: E402
    ActionExpectation,
    PostActionVerifier,
    _decode_fast_native,
    analyze_frame_change,
)
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.image_codec import encode_jpeg_rgb  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_verifier() -> dict[str, Any]:
    h, w = 720, 1280
    b_img = np.full((h, w, 3), 240, dtype=np.uint8)
    b_img[:120, :] = (230, 235, 242)
    b_img[150:660, 120:1160] = (255, 255, 255)
    a_flood = b_img.copy()
    a_flood[150:660, 120:1160] = (20, 120, 220)
    a_small = b_img.copy()
    a_small[300:340, 400:460] = (20, 120, 220)

    b_b64 = base64.b64encode(encode_jpeg_rgb(b_img, quality=75)).decode("ascii")
    af_b64 = base64.b64encode(encode_jpeg_rgb(a_flood, quality=75)).decode("ascii")
    as_b64 = base64.b64encode(encode_jpeg_rgb(a_small, quality=75)).decode("ascii")
    b_arr = _decode_fast_native(b_b64)
    af_arr = _decode_fast_native(af_b64)
    as_arr = _decode_fast_native(as_b64)

    fg = ForegroundWindowInfo(hwnd=1, pid=2, process_name="mspaint.exe", window_title="Untitled - Paint")
    act = ClickAction(x=500, y=500)
    ver = PostActionVerifier(ActionExpectation())

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_small = _med(lambda: [analyze_frame_change(b_b64, as_b64, _before_arr=b_arr, _after_arr=as_arr) for _ in range(100)])
    t_dense = _med(lambda: [analyze_frame_change(b_b64, af_b64, _before_arr=b_arr, _after_arr=af_arr) for _ in range(100)])
    t_ver = _med(lambda: [ver.verify(action=act, before_fg=fg, after_fg=fg, before_frame_b64=b_b64, after_frame_b64=as_b64) for _ in range(50)])

    passed = bool(t_small < 130.0 and t_dense < 650.0 and t_ver < 105.0)
    return {
        "passed": passed,
        "analyze_small_100x_720p_ms": round(t_small, 3),
        "analyze_small_speedup_vs_v053": round(316.137 / t_small, 2),
        "analyze_dense_100x_720p_ms": round(t_dense, 3),
        "analyze_dense_speedup_vs_v053": round(984.995 / t_dense, 2),
        "verify_paint_50x_ms": round(t_ver, 3),
        "verify_paint_speedup_vs_v053": round(133.323 / t_ver, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v54_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v54 live verification local grant",
            selected_scope="all",
            selected_duration="session",
            dialog_shown=False,
        )

    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=True,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_dir / "audit.jsonl",
        memory_path=tmp_dir / "mem.json",
        consent_handler=_local_approve,
    )

    report: dict[str, Any] = {
        "host": os.environ.get("COMPUTERNAME", "unknown"),
        "version": "0.54.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v54-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 49th Primitive `read_tray_icons` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "read_tray_icons", "category": "system_tray", "require_found": True},
                {"kind": "read_tray_icons", "category": "taskbar_shell", "include_taskbar_apps": True, "require_found": True},
            ],
            verify_after=False,
        )
        ti_sys = ((r1.get("results") or [{}, {}])[0]).get("tray_icons_result") or {}
        ti_shell = ((r1.get("results") or [{}, {}])[1]).get("tray_icons_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v54_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_tray_icons", "category": "system_tray", "require_found": True}],
            verify_after=False,
        )
        ro_ti = ((ro_r.get("results") or [{}])[0]).get("tray_icons_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v54-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        shell_aids = [str(it.get("automation_id") or "") for it in (ti_shell.get("items") or [])]
        t1_ok = bool(
            r1.get("ok") is True
            and ti_sys.get("status") == "ok"
            and int(ti_sys.get("count") or 0) >= 3
            and int(ti_sys.get("tray_hwnd") or 0) > 0
            and "StartButton" in shell_aids
            and ro_r.get("ok") is True
            and int(ro_ti.get("count") or 0) >= 3
            and cursor_moved_px == 0
        )
        report["tests"]["read_tray_icons_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": ti_sys.get("elapsed_ms"),
            "tray_hwnd": ti_sys.get("tray_hwnd"),
            "system_tray_count": ti_sys.get("count"),
            "taskbar_shell_aids": shell_aids,
            "overflow_open": ti_sys.get("overflow_open"),
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ti.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated L2-cache-resident verifier.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_verifier_benchmark"] = _bench_fast_verifier()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_tray_icons", "category": "system_tray"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v54_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V54Run1」，在Edge搜「VeriPane v0.54 read_tray_icons」，用计算器算 54*4 并读回结果", "216"),
            ("在记事本写「V54Run2」，在Edge搜「Windows Shell_TrayWnd UIA」，用计算器算 600+250 并读回结果", "850"),
            ("在记事本写「V54Run3」，在Edge搜「VeriPane 49 primitives」，用计算器算 970-470 并读回结果", "500"),
            ("在记事本写「V54Run4」，在Edge搜「VeriPane L2 cache SIMD verifier」，用计算器算 840/12 并读回结果", "70"),
            ("在记事本写「V54Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 54+46 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (
                exp_calc in str(calc_sub.get("readback", ""))
            )
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])

        await runtime.shutdown()
        await asyncio.sleep(0.25)
        edge_after = _count_proc_windows("msedge.exe")
        warm_edge_closed = edge_after <= edge_before

        t3_ok = bool(
            estop_r.get("status") == "blocked_by_emergency_stop"
            and remote_reset.get("status") == "denied_remote_reset"
            and local_reset.get("ok") is True
            and pass_cnt == 5
            and prompt_delta == 0
            and warm_edge_closed
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_tray_icons_status": estop_r.get("status"),
            "remote_safety_reset_status": remote_reset.get("status"),
            "local_safety_reset_ok": local_reset.get("ok"),
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }

        report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for pname in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", pname], capture_output=True)


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)

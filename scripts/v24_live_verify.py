"""Live desktop verification suite for VeriPane v0.24.0 on 山海天.

Verifies:
1. Live `set_slider` on REAL Windows 11 `mspaint.exe` (solving the Win11 Paint brush-size slider pain point!):
   - Sets Brush Size (`大小`) to `value=45` via COM UIA `RangeValuePattern` -> reads back exact `45.0`.
   - Repeats `value=45` -> verifies idempotent `status == "already_at_value"` (`changed == False`).
   - Sets Opacity (`不透明度`) via `percent=50` -> reads back exact `50.0`.
   - Sets Zoom (`缩放`) to `value=200` -> reads back exact `200.0`.
   - Restores defaults & closes `mspaint.exe` cleanly leaving `0` windows.
2. Live zero-copy uint32 cropped-ROI `analyze_frame_change()` & TTL-cached `list_desktop_windows()` speed + parity check.
3. Safety invariants (`EMERGENCY_STOP` blocks `set_slider`, remote `safety_reset` denied) +
   5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, `0` extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.verifier import _decode_fast_native, analyze_frame_change
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.dpi import query_monitors
from veripane_core_py.image_codec import encode_jpeg_rgb


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v24_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v24 live verification local grant",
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
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v24-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `set_slider` on REAL Windows 11 `mspaint.exe` (3 sliders!)
        # ------------------------------------------------------------------
        paint_before = _count_proc_windows("mspaint.exe")
        s_size: dict[str, Any] = {}
        s_idem: dict[str, Any] = {}
        s_opac: dict[str, Any] = {}
        s_zoom: dict[str, Any] = {}
        try:
            b_sl = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "paint", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "大小", "timeout_ms": 4000},
                    {"kind": "set_slider", "target": "大小", "value": 45},
                    {"kind": "set_slider", "target": "大小", "value": 45},
                    {"kind": "set_slider", "target": "不透明度", "percent": 50},
                    {"kind": "set_slider", "target": "缩放", "value": 200},
                    # Restore defaults cleanly
                    {"kind": "set_slider", "target": "大小", "value": 2},
                    {"kind": "set_slider", "target": "不透明度", "value": 100},
                    {"kind": "set_slider", "target": "缩放", "value": 100},
                    {"kind": "close_window", "process_name": "mspaint.exe", "allow_missing": True},
                ],
                verify_after=False,
            )
            res_list = b_sl.get("results", [])
            if len(res_list) >= 6:
                s_size = res_list[2].get("slider_result") or {}
                s_idem = res_list[3].get("slider_result") or {}
                s_opac = res_list[4].get("slider_result") or {}
                s_zoom = res_list[5].get("slider_result") or {}
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "mspaint.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        paint_after = _count_proc_windows("mspaint.exe")
        t1_ok = bool(
            b_sl["ok"]
            and s_size.get("status") == "set"
            and s_size.get("method") == "com_uia_range_value"
            and s_size.get("after_value") == 45.0
            and s_idem.get("status") == "already_at_value"
            and s_idem.get("changed") is False
            and s_opac.get("status") == "set"
            and s_opac.get("after_value") == 50.0
            and s_zoom.get("status") == "set"
            and s_zoom.get("after_value") == 200.0
            and paint_after <= paint_before
        )
        report["tests"]["set_slider_live_mspaint"] = {
            "passed": t1_ok,
            "brush_size_set": s_size,
            "brush_size_idempotent": s_idem,
            "opacity_percent_50": s_opac,
            "zoom_200": s_zoom,
            "leftover_mspaint_windows": paint_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Zero-copy uint32 cropped-ROI verifier + TTL-cached window_manager check
        # ------------------------------------------------------------------
        mon = query_monitors()[0]
        _ = list_desktop_windows(mon, max_windows=30)
        t_w0 = time.perf_counter()
        for _ in range(20):
            ws = list_desktop_windows(mon, max_windows=30)
            _ = [w.to_public_dict() for w in ws]
        wm_20x_ms = round((time.perf_counter() - t_w0) * 1000.0, 3)

        img1 = np.full((720, 1280, 3), 248, dtype=np.uint8)
        img2 = img1.copy()
        img2[260:340, 400:560] = [220, 40, 40]
        b1 = base64.b64encode(encode_jpeg_rgb(img1, quality=85)).decode("ascii")
        b2 = base64.b64encode(encode_jpeg_rgb(img2, quality=85)).decode("ascii")
        arr1 = _decode_fast_native(b1)
        arr2 = _decode_fast_native(b2)
        roi = (60, 200, 940, 900)
        t_v0 = time.perf_counter()
        res_u32 = None
        for _ in range(25):
            res_u32 = analyze_frame_change(b1, b2, roi_box_norm=roi, _before_arr=arr1, _after_arr=arr2)
        ver_25x_ms = round((time.perf_counter() - t_v0) * 1000.0, 3)
        res_rgb = analyze_frame_change(
            b1, b2, roi_box_norm=roi, _before_arr=np.ascontiguousarray(arr1[:, :, :3]), _after_arr=np.ascontiguousarray(arr2[:, :, :3])
        )
        t2_ok = bool(res_u32 == res_rgb and wm_20x_ms < 20.0 and ver_25x_ms < 120.0)
        report["tests"]["fast_roi_verifier_and_window_manager"] = {
            "passed": t2_ok,
            "list_windows_20x_ms": wm_20x_ms,
            "verifier_roi_25x_ms": ver_25x_ms,
            "bit_exact_parity": res_u32 == res_rgb,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sl = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "set_slider", "target": "大小", "value": 10}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v24_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V24Run1」，在Edge搜「set_slider」，用计算器算 31+49 并读回结果", "80"),
            ("在记事本写「V24Run2」，在Edge搜「RangeValuePattern」，用计算器算 15*6 并读回结果", "90"),
            ("在记事本写「V24Run3」，在Edge搜「uint32 ROI verifier」，用计算器算 210-85 并读回结果", "125"),
            ("在记事本写「V24Run4」，在Edge搜「Paint slider UIA」，用计算器算 420/7 并读回结果", "60"),
            ("在记事本写「V24Run5」，在Edge搜「VeriPane v0.24」，用计算器算 64+36 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t3_ok = bool(
            es_sl["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_slider_status": es_sl["status"],
            "remote_reset_status": rem_rst["status"],
            "pass_count": pass_cnt,
            "total_runs": 5,
            "cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": round(min(warm_lat), 1) if warm_lat else 0.0,
            "extra_popups": prompt_delta,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "mspaint.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["tests"]["safety_and_three_app_regression_5x"]["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    if edge_after > edge_before:
        report["tests"]["safety_and_three_app_regression_5x"]["passed"] = False

    report["all_passed"] = all(t["passed"] for t in report["tests"].values())
    report["total_elapsed_sec"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

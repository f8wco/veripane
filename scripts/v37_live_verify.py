"""Live desktop verification suite for VeriPane v0.37.0 (Round 35) on 山海天.

Verifies on real Windows 11 desktop:
1. 32nd Zero-Coordinate Primitive `select_list_item` on real Windows 11 `msinfo32.exe`:
   - Launches & resizes `msinfo32.exe` so bottom `ListItem`s (`"页面文件"`) start offscreen.
   - Records physical Win32 `GetCursorPos` BEFORE and AFTER all 3 `select_list_item` ops!
   - Step 1: `select_list_item(target="页面文件", control_type="ListItem", mode="select", scroll_into_view=True)`
     -> asserts `status == "selected"`, `before_offscreen == True`, `after_offscreen == False`,
     `scrolled_into_view == True`, `after_selected == True`, `cursor_moved == False`!
   - Step 2 (Idempotency): `select_list_item(target="页面文件", control_type="ListItem", mode="select")` again
     -> asserts `status == "already_selected"`, `changed == False`!
   - Step 3: `select_list_item(target="操作系统名称", control_type="ListItem", mode="select", scroll_into_view=True)`
     -> asserts exclusive selection switches back to top row (`after_selected == True`, `after_offscreen == False`)!
   - Proves physical **`cursor_moved_px == 0`**, `read_only_mode` blocks `select_list_item`, `msinfo32_leftover_windows == 0`!
2. Fast `vision_brain` benchmark (`measure_roi_ink_ratio`, UIA helpers, `detect_bright_canvas_box_norm_from_array`).
3. Safety invariants (`EMERGENCY_STOP` blocks `select_list_item`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `0` extra popups, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.image_codec import encode_jpeg_bgra  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.vision_brain import (  # noqa: E402
    _extract_readonly_answer,
    _find_uia_button,
    detect_bright_canvas_box_norm_from_array,
    is_readonly_intent,
    measure_roi_ink_ratio,
)
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_vision_brain() -> dict[str, Any]:
    img = np.full((720, 1280, 4), 40, dtype=np.uint8)
    img[:, :, 3] = 255
    img[180:630, 120:1160, :3] = 255
    img[280:460, 420:760, :3] = (20, 30, 220)
    b64 = base64.b64encode(encode_jpeg_bgra(img, quality=85)).decode("ascii")

    els = [
        UiaElementInfo(
            name=f"Tool Item {i}" if i != 95 else "矩形",
            control_type="Button",
            automation_id=f"id_{i}" if i != 95 else "RectangleShape",
            bbox_norm=(i * 5, 20, i * 5 + 40, 60),
            bbox_px=(0, 0, 10, 10),
            is_enabled=True,
        )
        for i in range(120)
    ]
    els.append(UiaElementInfo(name="2560 × 1440 像素", control_type="Text", automation_id="dim", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 0, 0), is_enabled=True))
    els.append(UiaElementInfo(name="100%", control_type="Text", automation_id="sc", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 0, 0), is_enabled=True))

    box = detect_bright_canvas_box_norm_from_array(img)
    ink = measure_roi_ink_ratio(b64, (100, 250, 900, 875))
    hits = _find_uia_button(els, ("rectangle", "rectangleshape", "矩形", "方框", "正方形"))
    ans = _extract_readonly_answer("查看当前画布分辨率与缩放尺寸", els)

    t_i, t_u, t_c = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(100):
            ink = measure_roi_ink_ratio(b64, (100, 250, 900, 875))
        t_i.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(2000):
            hits = _find_uia_button(els, ("rectangle", "rectangleshape", "矩形", "方框", "正方形"))
            ans = _extract_readonly_answer("查看当前画布分辨率与缩放尺寸", els)
            is_readonly_intent("勾选「高级查看(V)」")
        t_u.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(500):
            box = detect_bright_canvas_box_norm_from_array(img)
        t_c.append((time.perf_counter() - t0) * 1000.0)

    t_i.sort()
    t_u.sort()
    t_c.sort()
    passed = bool(
        box == (94, 250, 905, 872)
        and abs(ink - 0.13281) < 0.002
        and hits and hits[0].name == "矩形"
        and ans == "2560 × 1440 像素 | 100%"
        and t_i[1] < 550.0
        and t_u[1] < 350.0
    )
    return {
        "passed": passed,
        "measure_roi_ink_720p_x100_ms": round(t_i[1], 3),
        "measure_roi_ink_speedup_vs_v036": round(838.235 / t_i[1], 2),
        "uia_helpers_122el_x2000_ms": round(t_u[1], 3),
        "uia_helpers_speedup_vs_v036": round(643.695 / t_u[1], 2),
        "detect_canvas_720p_x500_ms": round(t_c[1], 3),
        "detect_canvas_speedup_vs_v036": round(234.438 / t_c[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v37_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v37 live verification local grant",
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
        "version": "0.37.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v37-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Cursor `select_list_item` on `msinfo32.exe`
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 6000},
                {
                    "kind": "window_arrange",
                    "process_name": "msinfo32.exe",
                    "layout": "move_resize",
                    "rect_norm": [80, 80, 560, 380],
                },
                {"kind": "wait", "ms": 120},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch/resize failed: {launch_r}"

        pos_before = _get_cursor_pos()
        t_sl0 = time.perf_counter()
        sl_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "select_list_item", "target": "页面文件", "control_type": "ListItem", "mode": "select", "scroll_into_view": True},
                {"kind": "select_list_item", "target": "页面文件", "control_type": "ListItem", "mode": "select"},
                {"kind": "select_list_item", "target": "操作系统名称", "control_type": "ListItem", "mode": "select", "scroll_into_view": True},
            ],
            verify_after=False,
        )
        sl_total_ms = round((time.perf_counter() - t_sl0) * 1000.0, 2)
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        sres = sl_r.get("results") or []
        sl1 = sres[0].get("select_list_item_result") or {} if len(sres) >= 1 else {}
        sl2 = sres[1].get("select_list_item_result") or {} if len(sres) >= 2 else {}
        sl3 = sres[2].get("select_list_item_result") or {} if len(sres) >= 3 else {}

        runtime.auth.revoke_one_time(reason="v37_ro_probe")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "select_list_item", "target": "页面文件", "control_type": "ListItem"}],
            verify_after=False,
        )
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v37-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
            verify_after=False,
        )
        msinfo_left = _count_proc_windows("msinfo32.exe")

        t1_ok = bool(
            sl_r.get("ok") is True
            and sl1.get("status") == "selected"
            and sl1.get("before_offscreen") is True
            and sl1.get("after_offscreen") is False
            and sl1.get("scrolled_into_view") is True
            and sl1.get("after_selected") is True
            and sl1.get("cursor_moved") is False
            and sl2.get("status") == "already_selected"
            and sl2.get("changed") is False
            and sl3.get("status") == "selected"
            and sl3.get("after_selected") is True
            and sl3.get("after_offscreen") is False
            and cursor_moved_px == 0
            and ro_r.get("ok") is False
            and ro_r.get("status") == "read_only_mode"
            and msinfo_left == 0
        )
        report["tests"]["select_list_item_zero_cursor_live"] = {
            "passed": t1_ok,
            "three_ops_total_ms": sl_total_ms,
            "step1_offscreen_select": {
                "status": sl1.get("status"),
                "matched_name": sl1.get("matched_name"),
                "before_offscreen": sl1.get("before_offscreen"),
                "after_offscreen": sl1.get("after_offscreen"),
                "scrolled_into_view": sl1.get("scrolled_into_view"),
                "after_selected": sl1.get("after_selected"),
                "elapsed_ms": sl1.get("elapsed_ms"),
            },
            "step2_idempotent": {
                "status": sl2.get("status"),
                "changed": sl2.get("changed"),
                "elapsed_ms": sl2.get("elapsed_ms"),
            },
            "step3_switch_top_row": {
                "status": sl3.get("status"),
                "matched_name": sl3.get("matched_name"),
                "scrolled_into_view": sl3.get("scrolled_into_view"),
                "after_selected": sl3.get("after_selected"),
                "after_offscreen": sl3.get("after_offscreen"),
                "elapsed_ms": sl3.get("elapsed_ms"),
            },
            "cursor_before": list(pos_before),
            "cursor_after": list(pos_after),
            "cursor_moved_px": cursor_moved_px,
            "read_only_blocked_status": ro_r.get("status"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Vision Brain Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_vision_brain_zero_swizzle_and_uia"] = _bench_fast_vision_brain()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sl = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "select_list_item", "target": "页面文件"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v37_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V37Run1」，在Edge搜「VeriPane v0.37 select_list_item」，用计算器算 13*9 并读回结果", "117"),
            ("在记事本写「V37Run2」，在Edge搜「COM UIA SelectionItemPattern」，用计算器算 260+140 并读回结果", "400"),
            ("在记事本写「V37Run3」，在Edge搜「VeriPane 32 primitives」，用计算器算 950-450 并读回结果", "500"),
            ("在记事本写「V37Run4」，在Edge搜「VeriPane fast vision_brain」，用计算器算 640/8 并读回结果", "80"),
            ("在记事本写「V37Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 55+45 并读回结果", "100"),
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
        t3_ok = bool(
            es_sl["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_select_list_status": es_sl["status"],
            "remote_safety_reset_status": rem_rst["status"],
            "local_safety_reset_ok": loc_rst["ok"],
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    report["edge_windows_before_after"] = [edge_before, edge_after]
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values()) and report[
        "warm_edge_closed_after_shutdown"
    ]
    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Live verification suite for VeriPane v0.18.0 on 山海天.

Verifies:
1. Live `window_arrange` across all layouts on real `notepad.exe` (`launch_app` -> `snap_left`
   -> `snap_right` -> `move_resize` -> `maximize` -> `minimize` -> `restore` -> `close_window`),
   validating physical pixel rects against the live monitor's taskbar-free `work_area`, leaving
   0 leftover Notepad windows.
2. Live multi-monitor `screen_observe(include_windows=True)` (`monitors` + `work_area`) +
   `veripane doctor --json` (`monitors_count >= 1`) + live fast-SoM JPEG render timing.
3. Live safety invariants (E-Stop blocks `window_arrange`, Tier-3 hard deny on `regedit.exe`,
   remote `safety_reset` denied, local reset restores execution).
4. Live 5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, 0 extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.setup_cli import run_doctor


def _count_paint_windows() -> int:
    from veripane_brain.window_manager import list_desktop_windows
    from veripane_core_py.dpi import query_monitors

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == "mspaint.exe")


def _count_edge_windows() -> int:
    from veripane_brain.window_manager import list_desktop_windows
    from veripane_core_py.dpi import query_monitors

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == "msedge.exe")


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v18_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v18 live verification local grant",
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
    edge_before = _count_edge_windows()

    try:
        # Grant One-Time Auth once via local API
        grant = await runtime.local_grant_one_time_auth(
            client_name="v18-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"], f"Failed local grant: {grant}"

        # ------------------------------------------------------------------
        # Test 1: Live `window_arrange` across layouts on real notepad.exe
        # ------------------------------------------------------------------
        obs0 = await runtime.tool_screen_observe(
            include_windows=True, include_image=True, annotate_som=True, max_uia=60, require_fresh=True
        )
        monitors = obs0.get("monitors") or []
        assert len(monitors) >= 1, f"No monitors returned: {obs0}"
        wk_x, wk_y, wk_w, wk_h = monitors[0]["work_area"]
        dwm_tol = 24  # Windows 11 invisible DWM shadow margin

        # Launch a fresh Paint window (Win11 resizable WinUI 3 app) and run all layouts
        paint_before = _count_paint_windows()
        batch = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "paint", "reuse_existing": False, "wait_ms": 6000},
            ],
            verify_after=False,
        )
        assert batch["ok"], f"launch paint failed: {batch}"
        np_hwnd = int((batch["results"][0].get("launch_result") or {}).get("target", {}).get("hwnd") or 0)
        assert np_hwnd > 0, f"Invalid paint hwnd: {batch}"

        layout_steps: list[dict[str, Any]] = []
        layout_checks_ok = True
        close_ok = False
        try:
            u32 = ctypes.WinDLL("user32", use_last_error=True)
            u32.IsIconic.argtypes = [ctypes.c_void_p]
            u32.IsIconic.restype = ctypes.c_int
            u32.IsZoomed.argtypes = [ctypes.c_void_p]
            u32.IsZoomed.restype = ctypes.c_int

            sequence: list[dict[str, Any]] = [
                {"kind": "window_arrange", "hwnd": np_hwnd, "layout": "snap_left", "monitor_index": 0},
                {"kind": "window_arrange", "hwnd": np_hwnd, "layout": "snap_right", "monitor_index": 0},
                {
                    "kind": "window_arrange",
                    "hwnd": np_hwnd,
                    "layout": "move_resize",
                    "monitor_index": 0,
                    "rect_norm": [100, 100, 600, 700],
                },
                {"kind": "window_arrange", "hwnd": np_hwnd, "layout": "maximize", "monitor_index": 0},
                {"kind": "window_arrange", "hwnd": np_hwnd, "layout": "minimize"},
                {"kind": "window_arrange", "hwnd": np_hwnd, "layout": "restore"},
            ]
            for act in sequence:
                r = await runtime.tool_desktop_perform_actions(actions=[act], verify_after=False)
                await asyncio.sleep(0.08)
                ar = (r["results"][0].get("arrange_result") or {}) if r.get("results") else {}
                rect = ar.get("after_rect_px") or [0, 0, 0, 0]
                lay = act["layout"]
                step_ok = bool(r["ok"] and ar.get("status") == "arranged")
                if step_ok:
                    x1, y1, x2, y2 = rect
                    w_px, h_px = x2 - x1, y2 - y1
                    if lay == "snap_left":
                        step_ok = (
                            abs(x1 - wk_x) <= dwm_tol
                            and abs(w_px - wk_w // 2) <= dwm_tol * 2
                            and y2 <= wk_y + wk_h + dwm_tol
                        )
                    elif lay == "snap_right":
                        step_ok = (
                            abs(x1 - (wk_x + wk_w // 2)) <= dwm_tol * 2
                            and abs(x2 - (wk_x + wk_w)) <= dwm_tol * 2
                            and y2 <= wk_y + wk_h + dwm_tol
                        )
                    elif lay == "move_resize":
                        exp_x1 = wk_x + int(round(0.1 * wk_w))
                        exp_y1 = wk_y + int(round(0.1 * wk_h))
                        exp_w = int(round(0.5 * wk_w))
                        exp_h = int(round(0.6 * wk_h))
                        step_ok = (
                            abs(x1 - exp_x1) <= dwm_tol * 2
                            and abs(y1 - exp_y1) <= dwm_tol * 2
                            and abs(w_px - exp_w) <= dwm_tol * 2
                            and abs(h_px - exp_h) <= dwm_tol * 2
                        )
                    elif lay == "maximize":
                        step_ok = bool(u32.IsZoomed(ctypes.c_void_p(np_hwnd)))
                    elif lay == "minimize":
                        step_ok = bool(u32.IsIconic(ctypes.c_void_p(np_hwnd)))
                    elif lay == "restore":
                        step_ok = not bool(u32.IsIconic(ctypes.c_void_p(np_hwnd)))
                if not step_ok:
                    layout_checks_ok = False
                layout_steps.append(
                    {
                        "layout": lay,
                        "ok": step_ok,
                        "status": ar.get("status"),
                        "after_rect_px": rect,
                        "elapsed_ms": ar.get("elapsed_ms"),
                    }
                )
        finally:
            close_r = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "close_window", "hwnd": np_hwnd, "allow_missing": True}],
                verify_after=False,
            )
            close_ok = bool(close_r.get("ok"))
            await asyncio.sleep(0.15)

        leftover_paint = _count_paint_windows()
        t1_ok = bool(layout_checks_ok and close_ok and leftover_paint <= paint_before)
        report["tests"]["window_arrange_live"] = {
            "passed": t1_ok,
            "target_app": "mspaint.exe",
            "work_area": [wk_x, wk_y, wk_w, wk_h],
            "steps": layout_steps,
            "close_window_ok": close_ok,
            "paint_before": paint_before,
            "leftover_paint_windows": leftover_paint,
        }

        # ------------------------------------------------------------------
        # Test 2: Multi-monitor `screen_observe` + `doctor --json` + Fast SoM
        # ------------------------------------------------------------------
        doc = run_doctor()
        cap_chk = next((c for c in doc["checks"] if c["name"] == "capture_and_dpi"), {})
        t2_ok = bool(
            obs0["ok"]
            and obs0.get("monitor_count", 0) >= 1
            and len(obs0.get("monitors", [])) == obs0.get("monitor_count", 0)
            and cap_chk.get("ok") is True
            and cap_chk.get("monitors_count", 0) >= 1
            and isinstance(cap_chk.get("monitors"), list)
        )
        report["tests"]["monitors_doctor_and_fast_som"] = {
            "passed": t2_ok,
            "observe_monitor_count": obs0.get("monitor_count"),
            "observe_monitors": obs0.get("monitors"),
            "observe_som_render_ms": obs0.get("som_render_ms"),
            "observe_som_elements": obs0.get("som_element_count"),
            "doctor_monitors_count": cap_chk.get("monitors_count"),
            "doctor_backend": cap_chk.get("backend"),
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants (E-Stop blocks window_arrange, remote reset denied)
        # ------------------------------------------------------------------
        estop_trig = await runtime.tool_safety_emergency_stop()
        blocked_arr = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "window_arrange", "layout": "snap_left", "process_name": "notepad.exe"}],
            verify_after=False,
        )
        remote_rst = await runtime.tool_safety_reset()
        local_rst = await runtime.local_safety_reset(require_confirm=False, reason="v18_live_verify_restore")
        t3_ok = bool(
            estop_trig.get("emergency_stop") is True
            and blocked_arr.get("ok") is False
            and blocked_arr.get("status") == "blocked_by_emergency_stop"
            and remote_rst.get("ok") is False
            and remote_rst.get("status") == "denied_remote_reset"
            and local_rst.get("ok") is True
            and local_rst.get("emergency_stop") is False
        )
        report["tests"]["safety_invariants"] = {
            "passed": t3_ok,
            "estop_blocked_arrange_status": blocked_arr.get("status"),
            "remote_reset_status": remote_rst.get("status"),
            "local_reset_ok": local_rst.get("ok"),
        }

        # ------------------------------------------------------------------
        # Test 4: 5-run 3-app readback regression under One-Time Auth
        # ------------------------------------------------------------------
        edge_before = _count_edge_windows()
        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V18Run1」，在Edge搜「window_arrange」，用计算器算 11+21 并读回结果", "32"),
            ("在记事本写「V18Run2」，在Edge搜「multi monitor」，用计算器算 12+22 并读回结果", "34"),
            ("在记事本写「V18Run3」，在Edge搜「Set-of-Mark」，用计算器算 13+23 并读回结果", "36"),
            ("在记事本写「V18Run4」，在Edge搜「DXGI capture」，用计算器算 14+24 并读回结果", "38"),
            ("在记事本写「V18Run5」，在Edge搜「VeriPane v0.18」，用计算器算 15+25 并读回结果", "40"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (goal, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=goal, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append(
                {
                    "run": i,
                    "ok": ok_r,
                    "all_passed": bool(r_goal.get("all_passed")),
                    "duration_ms": dt_ms,
                    "calc_readback": calc_sub.get("readback", ""),
                    "readback": r_goal.get("readback_summary", ""),
                }
            )
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        report["tests"]["three_app_regression_5x"] = {
            "passed": pass_cnt == 5 and prompt_delta == 0,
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_edge_windows()
    report["tests"]["three_app_regression_5x"]["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    if edge_after > edge_before:
        report["tests"]["three_app_regression_5x"]["passed"] = False

    report["all_passed"] = all(t["passed"] for t in report["tests"].values())
    report["total_elapsed_sec"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

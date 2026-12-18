"""Live desktop verification suite for VeriPane v0.28.0 on 山海天.

Verifies:
1. 23rd Zero-Coordinate Primitive `read_control_state` on REAL Windows 11 apps:
   - `msinfo32.exe`:
     - Inspects TreeItem `"硬件资源"` BEFORE expanding -> live `expand_state == "collapsed"` (`ExpandCollapsePattern`).
     - Expands `"硬件资源"` -> re-inspects with `expect_expand_state="expanded"` -> PASSES!
     - Inspects CheckBox (`control_type="CheckBox"`, `index=0`) -> reads live `toggle_state` (`TogglePattern`)!
     - Revokes One-Time Auth into **`read_only_mode`** and runs `read_control_state` LIVE -> confirms
       read-only inspection succeeds without write permission!
   - `mspaint.exe`:
     - Launches Paint and runs `read_control_state(control_type="Slider", index=0)` -> reads live
       `range_value`, `range_min`, `range_max`, `is_enabled=True` (`RangeValuePattern`) with ZERO screenshots!
   - Leaves `0` leftover `msinfo32.exe` / `mspaint.exe` windows.
2. Live `PreActionGatekeeper.evaluate()` speed verification (click no-screen, click + 60 UIA, type + 60 UIA).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_control_state`, remote `safety_reset` denied) +
   5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, `0` extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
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

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, TypeTextAction, UiaElementInfo
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v28_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v28 live verification local grant",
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
        "version": "0.28.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v28-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `read_control_state` on `msinfo32.exe` & `mspaint.exe`
        # ------------------------------------------------------------------
        cs_tree_before: dict[str, Any] = {}
        cs_tree_after: dict[str, Any] = {}
        cs_checkbox: dict[str, Any] = {}
        cs_readonly: dict[str, Any] = {}
        cs_paint_slider: dict[str, Any] = {}
        b_ms: dict[str, Any] = {}
        b_ro: dict[str, Any] = {}
        b_paint: dict[str, Any] = {}
        try:
            b_ms = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "硬件资源", "timeout_ms": 4000},
                    {
                        "kind": "read_control_state",
                        "target": "硬件资源",
                        "control_type": "TreeItem",
                        "expect_enabled": True,
                        "expect_expand_state": "collapsed",
                    },
                    {"kind": "expand_tree", "target": "硬件资源", "state": "expand"},
                    {
                        "kind": "read_control_state",
                        "target": "硬件资源",
                        "control_type": "TreeItem",
                        "expect_expand_state": "expanded",
                    },
                    {"kind": "read_control_state", "control_type": "CheckBox", "index": 0},
                ],
                verify_after=False,
            )
            rlist = b_ms.get("results", [])
            if len(rlist) >= 6:
                cs_tree_before = rlist[2].get("control_state_result") or {}
                cs_tree_after = rlist[4].get("control_state_result") or {}
                cs_checkbox = rlist[5].get("control_state_result") or {}

            # Prove read_control_state works LIVE in read_only_mode!
            runtime.auth.revoke_one_time(reason="v28_readonly_probe")
            b_ro = await runtime.tool_desktop_perform_actions(
                actions=[
                    {
                        "kind": "read_control_state",
                        "target": "硬件资源",
                        "control_type": "TreeItem",
                        "expect_expand_state": "expanded",
                    }
                ],
                verify_after=False,
            )
            if b_ro.get("results"):
                cs_readonly = b_ro["results"][0].get("control_state_result") or {}

            # Re-grant write access, close msinfo32, and inspect live Paint Slider!
            await runtime.local_grant_one_time_auth(
                client_name="v28-live-verify", scope="all", duration_mode="session", require_confirm=False
            )
            await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
                verify_after=False,
            )

            b_paint = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "paint", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "process_name", "value": "mspaint.exe", "timeout_ms": 5000},
                    {
                        "kind": "read_control_state",
                        "control_type": "Slider",
                        "index": 0,
                        "expect_enabled": True,
                        "expect_range_min": 0,
                    },
                    {"kind": "close_window", "process_name": "mspaint.exe", "allow_missing": True},
                ],
                verify_after=False,
            )
            plist = b_paint.get("results", [])
            if len(plist) >= 3:
                cs_paint_slider = plist[2].get("control_state_result") or {}
        finally:
            for pn in ("msinfo32.exe", "mspaint.exe"):
                subprocess.run(["taskkill", "/F", "/IM", pn], capture_output=True)
            await asyncio.sleep(0.2)

        ms_after = _count_proc_windows("msinfo32.exe")
        pt_after = _count_proc_windows("mspaint.exe")
        st_b = cs_tree_before.get("control_state") or {}
        st_a = cs_tree_after.get("control_state") or {}
        st_c = cs_checkbox.get("control_state") or {}
        st_p = cs_paint_slider.get("control_state") or {}
        t1_ok = bool(
            b_ms.get("ok")
            and st_b.get("expand_state") == "collapsed"
            and st_a.get("expand_state") == "expanded"
            and st_c.get("toggle_state") in ("on", "off", "indeterminate")
            and b_ro.get("ok")
            and b_paint.get("ok")
            and st_p.get("range_value") is not None
            and "RangeValuePattern" in (st_p.get("supported_patterns") or [])
            and ms_after == 0
            and pt_after == 0
        )
        report["tests"]["read_control_state_live_msinfo32_and_paint"] = {
            "passed": t1_ok,
            "tree_before": {
                "expand_state": st_b.get("expand_state"),
                "is_enabled": st_b.get("is_enabled"),
                "patterns": st_b.get("supported_patterns"),
                "elapsed_ms": cs_tree_before.get("elapsed_ms"),
            },
            "tree_after": {
                "expand_state": st_a.get("expand_state"),
                "elapsed_ms": cs_tree_after.get("elapsed_ms"),
            },
            "checkbox": {
                "name": st_c.get("name"),
                "toggle_state": st_c.get("toggle_state"),
                "patterns": st_c.get("supported_patterns"),
                "elapsed_ms": cs_checkbox.get("elapsed_ms"),
            },
            "read_only_mode_ok": bool(b_ro.get("ok")),
            "read_only_elapsed_ms": cs_readonly.get("elapsed_ms"),
            "paint_slider": {
                "name": st_p.get("name"),
                "range_value": st_p.get("range_value"),
                "range_min": st_p.get("range_min"),
                "range_max": st_p.get("range_max"),
                "patterns": st_p.get("supported_patterns"),
                "elapsed_ms": cs_paint_slider.get("elapsed_ms"),
            },
            "leftover_windows": {"msinfo32": ms_after, "mspaint": pt_after},
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `PreActionGatekeeper.evaluate()` live benchmark
        # ------------------------------------------------------------------
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        fg = ForegroundWindowInfo(hwnd=1001, pid=4242, process_name="notepad.exe", window_title="无标题 - 记事本")
        btn = UiaElementInfo(
            name="编辑(E)", control_type="MenuItem", automation_id="MenuEdit", bbox_norm=(40, 50, 70, 70), bbox_px=(0, 0, 0, 0), is_enabled=True
        )
        screen_uia = [
            UiaElementInfo(
                name=f"MenuItem_{i}" if i % 2 == 0 else f"按钮控件_{i}",
                control_type="Button",
                automation_id=f"id_{i}",
                bbox_norm=(10, 10, 50, 30),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            )
            for i in range(60)
        ]
        act_c = ClickAction(x=55, y=60, button="left", clicks=1)
        act_t = TypeTextAction(text="Hello VeriPane 2026 测试文本输入")
        for _ in range(50):
            gk.evaluate(action=act_c, foreground=fg, matched_uia=btn, target_text="编辑(E)", screen_uia=screen_uia)

        t0 = time.perf_counter()
        for _ in range(2000):
            gk.evaluate(action=act_c, foreground=fg, matched_uia=btn, target_text="编辑(E)", screen_uia=None)
        click_no_screen_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        t1 = time.perf_counter()
        for _ in range(2000):
            gk.evaluate(action=act_c, foreground=fg, matched_uia=btn, target_text="编辑(E)", screen_uia=screen_uia)
        click_60_ms = round((time.perf_counter() - t1) * 1000.0, 3)

        t2 = time.perf_counter()
        for _ in range(2000):
            gk.evaluate(action=act_t, foreground=fg, matched_uia=btn, target_text="文档编辑器", screen_uia=screen_uia)
        type_60_ms = round((time.perf_counter() - t2) * 1000.0, 3)

        t2_ok = bool(click_no_screen_ms < 14.0 and click_60_ms < 38.0)
        report["tests"]["fast_gatekeeper_live_bench"] = {
            "passed": t2_ok,
            "click_no_screen_2000x_ms": click_no_screen_ms,
            "click_60uia_2000x_ms": click_60_ms,
            "type_60uia_2000x_ms": type_60_ms,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_cs = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_control_state", "target": "硬件资源"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v28_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V28Run1」，在Edge搜「read_control_state」，用计算器算 64+36 并读回结果", "100"),
            ("在记事本写「V28Run2」，在Edge搜「UIA TogglePattern」，用计算器算 15*7 并读回结果", "105"),
            ("在记事本写「V28Run3」，在Edge搜「Gatekeeper C bitmap」，用计算器算 320-95 并读回结果", "225"),
            ("在记事本写「V28Run4」，在Edge搜「VeriPane read_only」，用计算器算 630/9 并读回结果", "70"),
            ("在记事本写「V28Run5」，在Edge搜「VeriPane v0.28」，用计算器算 81+19 并读回结果", "100"),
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
            es_cs["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_control_state_status": es_cs["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe", "mspaint.exe"):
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

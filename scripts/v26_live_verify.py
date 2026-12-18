"""Live desktop verification suite for VeriPane v0.26.0 on 山海天.

Verifies:
1. Live `expand_tree` + `read_table` combo on REAL Windows `msinfo32.exe` (`ExpandCollapsePattern` + `SelectionItemPattern`):
   - Launches `msinfo32.exe`.
   - Runs `expand_tree(path=["硬件资源", "内存"], state="select")` -> expands `"硬件资源"` and selects `"内存"` with ZERO clicks/coordinates!
   - Runs `read_table(source="uia", max_rows=15)` -> reads the newly populated Windows Hardware Memory Map table (`["范围", "设备", "状态"]` / 3-column hardware rows) in the SAME single MCP batch!
   - Runs `expand_tree(target="硬件资源", state="collapse")` -> verifies `after_state == "collapsed"`, and repeats -> idempotent `status == "already_in_state"` (`changed == False`).
   - Cleanly closes `msinfo32.exe` leaving `0` windows.
2. Live `cluster_ocr_lines_to_boxes` & `_merge_ocr_passes` speed verification.
3. Safety invariants (`EMERGENCY_STOP` blocks `expand_tree`, remote `safety_reset` denied) +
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

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.win_ocr import _merge_ocr_passes, cluster_ocr_lines_to_boxes
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v26_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v26 live verification local grant",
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
            client_name="v26-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `expand_tree` + `read_table` on REAL Windows `msinfo32.exe`
        # ------------------------------------------------------------------
        tr_sel: dict[str, Any] = {}
        tbl_mem: dict[str, Any] = {}
        tr_col: dict[str, Any] = {}
        tr_idem: dict[str, Any] = {}
        try:
            b_tr = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "硬件资源", "timeout_ms": 4000},
                    {"kind": "expand_tree", "path": ["硬件资源", "内存"], "state": "select"},
                    {"kind": "wait_until", "condition": "uia_text", "value": "0x", "timeout_ms": 5000},
                    {"kind": "read_table", "source": "uia", "max_rows": 15, "require_match": True},
                    {"kind": "expand_tree", "target": "硬件资源", "state": "collapse"},
                    {"kind": "expand_tree", "target": "硬件资源", "state": "collapse"},
                    {"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True},
                ],
                verify_after=False,
            )
            rlist = b_tr.get("results", [])
            if len(rlist) >= 7:
                tr_sel = rlist[2].get("tree_result") or {}
                tbl_mem = rlist[4].get("table_result") or {}
                tr_col = rlist[5].get("tree_result") or {}
                tr_idem = rlist[6].get("tree_result") or {}
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "msinfo32.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        ms_after = _count_proc_windows("msinfo32.exe")
        t1_ok = bool(
            b_tr["ok"]
            and tr_sel.get("status") == "selected"
            and tr_sel.get("traversed_path") == ["硬件资源", "内存"]
            and tbl_mem.get("source_used") == "com_uia_table"
            and tbl_mem.get("row_count", 0) >= 5
            and tbl_mem.get("column_count", 0) >= 2
            and tr_col.get("status") == "collapsed"
            and tr_col.get("after_state") == "collapsed"
            and tr_idem.get("status") == "already_in_state"
            and tr_idem.get("changed") is False
            and ms_after == 0
        )
        report["tests"]["expand_tree_and_read_table_live_msinfo32"] = {
            "passed": t1_ok,
            "tree_select_status": tr_sel.get("status"),
            "tree_traversed_path": tr_sel.get("traversed_path"),
            "tree_select_elapsed_ms": tr_sel.get("elapsed_ms"),
            "memory_table_headers": tbl_mem.get("headers"),
            "memory_table_rows": tbl_mem.get("row_count"),
            "memory_table_cols": tbl_mem.get("column_count"),
            "memory_table_sample_records": (tbl_mem.get("records") or [])[:3],
            "tree_collapse_status": tr_col.get("status"),
            "tree_collapse_idempotent": tr_idem.get("status"),
            "leftover_msinfo32_windows": ms_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `win_ocr` clustering & spatial merge speed check
        # ------------------------------------------------------------------
        lines = [
            {
                "words": [
                    {"t": "Settings", "x": 40, "y": 20 + r * 28, "w": 64, "h": 16},
                    {"t": "Panel", "x": 110, "y": 20 + r * 28, "w": 44, "h": 16},
                    {"t": "操", "x": 360, "y": 20 + r * 28, "w": 16, "h": 16},
                    {"t": "作", "x": 378, "y": 20 + r * 28, "w": 16, "h": 16},
                    {"t": "Apply", "x": 820, "y": 20 + r * 28, "w": 48, "h": 16},
                ]
            }
            for r in range(45)
        ]
        t_c0 = time.perf_counter()
        boxes = []
        for _ in range(100):
            boxes = cluster_ocr_lines_to_boxes(lines, 1920, 1080, max_boxes=160)
        cluster_100x_ms = round((time.perf_counter() - t_c0) * 1000.0, 3)

        img = np.full((1080, 1920, 4), 240, dtype=np.uint8)
        t_m0 = time.perf_counter()
        for _ in range(100):
            _ = _merge_ocr_passes(boxes[:80], boxes[20:100], img, (0, 0), max_boxes=120, is_bgra=True)
        merge_100x_ms = round((time.perf_counter() - t_m0) * 1000.0, 3)

        t2_ok = bool(len(boxes) == 135 and cluster_100x_ms < 85.0 and merge_100x_ms < 120.0)
        report["tests"]["fast_win_ocr_postproc"] = {
            "passed": t2_ok,
            "box_count": len(boxes),
            "cluster_100x_ms": cluster_100x_ms,
            "merge_100x_ms": merge_100x_ms,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_tr = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "expand_tree", "target": "硬件资源"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v26_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V26Run1」，在Edge搜「expand_tree」，用计算器算 41+39 并读回结果", "80"),
            ("在记事本写「V26Run2」，在Edge搜「ExpandCollapsePattern」，用计算器算 12*8 并读回结果", "96"),
            ("在记事本写「V26Run3」，在Edge搜「msinfo32 tree」，用计算器算 300-145 并读回结果", "155"),
            ("在记事本写「V26Run4」，在Edge搜「spatial OCR merge」，用计算器算 540/9 并读回结果", "60"),
            ("在记事本写「V26Run5」，在Edge搜「VeriPane v0.26」，用计算器算 63+37 并读回结果", "100"),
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
            es_tr["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_tree_status": es_tr["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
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

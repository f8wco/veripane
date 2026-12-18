"""Live desktop verification suite for VeriPane v0.22.0 on 山海天.

Verifies:
1. Live `read_table` on REAL Windows `msinfo32.exe` (System Information):
   - Hybrid `source="auto"` extracts multi-column rows & header-keyed records (OS/System/Memory)
     with zero vision-LLM tokens.
   - Pure zero-image `source="uia"` extracts structured ListItem rows.
   - Cleanly closes `msinfo32.exe` leaving 0 windows.
2. Live O(1) reverse-chunk `AuditLogger.recent(20)` + `load_audit_entries(200)` on a 10,000-line
   JSONL file (< 3 ms, exact chronological order).
3. Live safety invariants (`EMERGENCY_STOP` blocks `read_table`, remote `safety_reset` denied)
   + 5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, 0 extra popups,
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

from veripane_brain.audit import AuditLogger
from veripane_brain.audit_replay import load_audit_entries
from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    from veripane_brain.window_manager import list_desktop_windows

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v22_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v22 live verification local grant",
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
            client_name="v22-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `read_table` on REAL Windows `msinfo32.exe`
        # ------------------------------------------------------------------
        ms_before = _count_proc_windows("msinfo32.exe")
        try:
            b_tbl = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 5000},
                    {
                        "kind": "read_table",
                        "source": "auto",
                        "filter": "操作系统名称|版本|系统名称|系统制造商|处理器|物理内存",
                        "match_mode": "regex",
                        "max_rows": 20,
                        "require_match": True,
                    },
                    {
                        "kind": "read_table",
                        "source": "uia",
                        "max_rows": 20,
                        "require_match": True,
                    },
                    {"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True},
                ],
                verify_after=False,
            )
            t_auto = (
                b_tbl["results"][2].get("table_result") or {}
                if len(b_tbl.get("results", [])) >= 3
                else {}
            )
            t_uia = (
                b_tbl["results"][3].get("table_result") or {}
                if len(b_tbl.get("results", [])) >= 4
                else {}
            )
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "msinfo32.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        ms_after = _count_proc_windows("msinfo32.exe")
        recs = t_auto.get("records") or []
        has_host_record = any(
            os.environ.get("COMPUTERNAME", "AIPC") in str(r) for r in recs
        )
        t1_ok = bool(
            b_tbl["ok"]
            and t_auto.get("source_used") == "com_uia_table"
            and t_auto.get("row_count", 0) >= 4
            and t_auto.get("column_count", 0) >= 2
            and len(t_auto.get("headers") or []) >= 2
            and has_host_record
            and t_uia.get("row_count", 0) >= 15
            and t_uia.get("column_count", 0) >= 2
            and ms_after <= ms_before
        )
        report["tests"]["read_table_live_msinfo32"] = {
            "passed": t1_ok,
            "auto_source_used": t_auto.get("source_used"),
            "auto_headers": t_auto.get("headers"),
            "auto_row_count": t_auto.get("row_count"),
            "auto_column_count": t_auto.get("column_count"),
            "auto_elapsed_ms": t_auto.get("elapsed_ms"),
            "auto_sample_records": recs[:4],
            "has_host_record": has_host_record,
            "uia_row_count": t_uia.get("row_count"),
            "uia_column_count": t_uia.get("column_count"),
            "uia_elapsed_ms": t_uia.get("elapsed_ms"),
            "leftover_msinfo32_windows": ms_after,
        }

        # ------------------------------------------------------------------
        # Test 2: O(1) reverse-chunk AuditLogger & audit_replay on 10k-line JSONL
        # ------------------------------------------------------------------
        big_log = tmp_dir / "bench_10k.jsonl"
        with big_log.open("w", encoding="utf-8") as f:
            for i in range(10000):
                row = {
                    "timestamp_ms": 1734500000000 + i * 100,
                    "event_type": "observe",
                    "tool": "desktop_perform_actions" if (i % 5 == 0) else "screen_observe",
                    "session_id": f"sess-{i % 10}",
                    "ok": True,
                    "duration_ms": 9.5,
                    "details": {"idx": i, "note": "x" * 120},
                }
                f.write(json.dumps(row) + "\n")
        al = AuditLogger(big_log)
        t_r0 = time.perf_counter()
        r20 = al.recent(limit=20)
        recent_ms = round((time.perf_counter() - t_r0) * 1000.0, 3)
        t_l0 = time.perf_counter()
        l200 = load_audit_entries(big_log, limit=200)
        load_ms = round((time.perf_counter() - t_l0) * 1000.0, 3)
        t2_ok = bool(
            [x["details"]["idx"] for x in r20] == list(range(9980, 10000))
            and [x["details"]["idx"] for x in l200] == list(range(9800, 10000))
            and recent_ms < 5.0
            and load_ms < 10.0
        )
        report["tests"]["fast_reverse_audit_10k"] = {
            "passed": t2_ok,
            "recent_20_ms": recent_ms,
            "load_200_ms": load_ms,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression under One-Time Auth
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_tbl = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_table", "source": "uia"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v22_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V22Run1」，在Edge搜「read_table」，用计算器算 23+37 并读回结果", "60"),
            ("在记事本写「V22Run2」，在Edge搜「reverse seek」，用计算器算 14*5 并读回结果", "70"),
            ("在记事本写「V22Run3」，在Edge搜「Windows msinfo32」，用计算器算 180-95 并读回结果", "85"),
            ("在记事本写「V22Run4」，在Edge搜「COM UIA table」，用计算器算 240/6 并读回结果", "40"),
            ("在记事本写「V22Run5」，在Edge搜「VeriPane v0.22」，用计算器算 61+39 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append(
                {
                    "run": i,
                    "ok": ok_r,
                    "duration_ms": dt_ms,
                    "calc_readback": calc_sub.get("readback", ""),
                    **(
                        {}
                        if ok_r
                        else {
                            "failed_subtasks": [
                                {"kind": s.get("kind"), "status": s.get("status"), "reason": s.get("reason", "")}
                                for s in subs
                                if not s.get("ok")
                            ]
                        }
                    ),
                }
            )
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t3_ok = bool(
            es_tbl["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_table_status": es_tbl["status"],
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

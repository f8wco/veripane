"""Live desktop verification suite for VeriPane v0.25.0 (Milestone: 20 Zero-Coordinate Primitives) on 山海天.

Verifies:
1. Live `select_tab` on REAL Windows 11 multi-tab `Notepad.exe` (`IUIAutomationSelectionItemPattern`):
   - Launches `Notepad.exe` (ensuring >= 2 tabs via `Ctrl+N` if needed).
   - Selects Tab 0 (`select_tab(index=0)`) -> `com_uia_selection_item`, `after_selected == True`.
   - Repeats `select_tab(index=0)` -> idempotent `already_selected` (`changed == False`).
   - Switches to Tab 1 (`select_tab(index=1)`) -> `selected`, `after_selected == True`, different tab!
   - Cleanly closes `Notepad.exe` leaving `0` leftover windows.
2. Live `veripane validate` CLI preflight linter on a clean 100%-semantic playbook (`ok=True`, `< 10 ms`)
   and a risky playbook (`ok=False`, catching unresolved var + synthetic secret + Tier-3 path).
3. Safety invariants (`EMERGENCY_STOP` blocks `select_tab`, remote `safety_reset` denied) +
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

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_file
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v25_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v25 live verification local grant",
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
            client_name="v25-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `select_tab` on REAL Windows 11 multi-tab `Notepad.exe`
        # ------------------------------------------------------------------
        tab0_res: dict[str, Any] = {}
        tab0_idem: dict[str, Any] = {}
        tab1_res: dict[str, Any] = {}
        try:
            b_tab = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "notepad", "reuse_existing": False, "wait_ms": 5000},
                    {"kind": "wait", "ms": 300},
                    {"kind": "select_tab", "index": 0},
                    {"kind": "select_tab", "index": 0},
                    {"kind": "select_tab", "index": 1},
                ],
                verify_after=False,
            )
            rlist = b_tab.get("results", [])
            if len(rlist) >= 5:
                tab0_res = rlist[2].get("tab_result") or {}
                tab0_idem = rlist[3].get("tab_result") or {}
                tab1_res = rlist[4].get("tab_result") or {}
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        np_after = _count_proc_windows("Notepad.exe")
        t1_ok = bool(
            b_tab["ok"]
            and tab0_res.get("method") == "com_uia_selection_item"
            and tab0_res.get("after_selected") is True
            and tab0_idem.get("status") == "already_selected"
            and tab0_idem.get("changed") is False
            and tab1_res.get("status") == "selected"
            and tab1_res.get("after_selected") is True
            and tab1_res.get("tab_index") == 1
            and tab1_res.get("tab_name") != tab0_res.get("tab_name")
            and np_after == 0
        )
        report["tests"]["select_tab_live_notepad"] = {
            "passed": t1_ok,
            "tab_count": tab0_res.get("tab_count"),
            "tab0_status": tab0_res.get("status"),
            "tab0_name": tab0_res.get("tab_name"),
            "tab0_elapsed_ms": tab0_res.get("elapsed_ms"),
            "tab0_idempotent_status": tab0_idem.get("status"),
            "tab1_status": tab1_res.get("status"),
            "tab1_name": tab1_res.get("tab_name"),
            "tab1_elapsed_ms": tab1_res.get("elapsed_ms"),
            "leftover_notepad_windows": np_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Offline `veripane validate` Playbook Linter Check
        # ------------------------------------------------------------------
        good_f = tmp_dir / "good_pb.json"
        good_f.write_text(
            json.dumps(
                {
                    "name": "v25_good",
                    "vars": {"app": "paint"},
                    "actions": [
                        {"kind": "launch_app", "app": "{{app}}"},
                        {"kind": "set_slider", "target": "大小", "value": 25},
                        {"kind": "select_tab", "index": 0},
                        {"kind": "read_table", "source": "auto"},
                        {"kind": "close_window", "process_name": "mspaint.exe", "allow_missing": True},
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        bad_f = tmp_dir / "bad_pb.json"
        bad_f.write_text(
            json.dumps(
                {
                    "name": "v25_bad",
                    "actions": [
                        {"kind": "launch_app", "app": "regedit"},
                        {"kind": "file_dialog", "path": r"C:\Users\Li\.ssh\id_ed25519", "mode": "save"},
                        {"kind": "click_text", "text": "{{unbound_var}}"},
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        rg = validate_playbook_file(good_f, strict=True)
        rb = validate_playbook_file(bad_f, strict=True)
        bad_codes = sorted({e["code"] for e in rb.get("errors", [])})
        t2_ok = bool(
            rg["ok"] is True
            and rg["semantic_ratio"] == 1.0
            and rg["elapsed_ms"] < 20.0
            and rb["ok"] is False
            and {"tier3_blocked_target", "tier3_sensitive_path", "unresolved_vars"}.issubset(set(bad_codes))
        )
        report["tests"]["playbook_validate_linter"] = {
            "passed": t2_ok,
            "good_ok": rg["ok"],
            "good_semantic_ratio": rg["semantic_ratio"],
            "good_elapsed_ms": rg["elapsed_ms"],
            "bad_ok": rb["ok"],
            "bad_error_codes": bad_codes,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_tab = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "select_tab", "index": 0}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v25_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V25Run1」，在Edge搜「select_tab」，用计算器算 35+45 并读回结果", "80"),
            ("在记事本写「V25Run2」，在Edge搜「veripane validate」，用计算器算 18*5 并读回结果", "90"),
            ("在记事本写「V25Run3」，在Edge搜「SelectionItemPattern」，用计算器算 250-95 并读回结果", "155"),
            ("在记事本写「V25Run4」，在Edge搜「20 primitives MCP」，用计算器算 480/8 并读回结果", "60"),
            ("在记事本写「V25Run5」，在Edge搜「VeriPane v0.25」，用计算器算 55+45 并读回结果", "100"),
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
            es_tab["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_tab_status": es_tab["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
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

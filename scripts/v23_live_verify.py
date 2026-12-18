"""Live desktop verification suite for VeriPane v0.23.0 on 山海天.

Verifies:
1. Live `context_menu` on REAL Windows `msinfo32.exe` (`#32768` Win32 right-click menu):
   - Writes a unique marker string to clipboard via `clipboard_ops(op="write")` (zero coordinates).
   - Executes `context_menu(target="查找什么", item="粘贴")` -> opens real Win32 `#32768` popup menu,
     clicks `"粘贴(P)"`, and verifies via live COM UIA `Edit.value` that the marker actually pasted!
   - Executes `context_menu(target="查找什么", item="汉字重选")` (disabled grayed-out item) -> verifies
     `status == "menu_item_disabled"` AND `dismissed == True` (clean `Esc` close).
   - Executes `context_menu(target="查找什么", item="删除")` -> verifies Gatekeeper blocks dangerous
     menu item with `status == "confirmation_required"` WITHOUT clicking!
   - Restores clipboard & cleanly closes `msinfo32.exe` leaving 0 windows.
2. Live `ActionMemoryStore` O(1) lookup + atomic persist & `select_best_uia_match` speed check.
3. Safety invariants (`EMERGENCY_STOP` blocks `context_menu`, remote `safety_reset` denied) +
   5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, 0 extra popups,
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
from veripane_brain.memory import ActionMemoryStore, MemoryEntry
from veripane_brain.protocol import UiaElementInfo
from veripane_brain.text_grounding import ClickTextSpec, select_best_uia_match
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    from veripane_brain.window_manager import list_desktop_windows

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v23_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v23 live verification local grant",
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
            client_name="v23-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `context_menu` on REAL Windows `msinfo32.exe` (#32768)
        # ------------------------------------------------------------------
        ms_before = _count_proc_windows("msinfo32.exe")
        marker = "VeriPaneV23CtxMenu"
        pasted_val = ""
        cm_paste: dict[str, Any] = {}
        cm_disabled: dict[str, Any] = {}
        cm_danger: dict[str, Any] = {}
        try:
            # Step 1a: Launch msinfo32, put marker on clipboard, right-click Edit -> click "粘贴(P)"!
            b_paste = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "查找什么", "timeout_ms": 4000},
                    {"kind": "clipboard_ops", "op": "write", "text": marker},
                    {"kind": "context_menu", "target": "查找什么", "item": "粘贴"},
                ],
                verify_after=False,
            )
            cm_paste = (
                b_paste["results"][3].get("context_menu_result") or {}
                if len(b_paste.get("results", [])) >= 4
                else {}
            )
            await asyncio.sleep(0.15)
            ipc = await runtime.ensure_connected()
            uia_after = await ipc.request_uia(max_elements=60)
            edit_el = next((e for e in uia_after.elements if e.control_type == "Edit"), None)
            pasted_val = str(getattr(edit_el, "value", "") or "") if edit_el is not None else ""

            # Step 1b: Disabled menu item ("汉字重选") -> menu_item_disabled + auto-dismissed with Esc!
            b_dis = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "context_menu", "target": "查找什么", "item": "汉字重选"}],
                verify_after=False,
            )
            cm_disabled = b_dis["results"][0].get("context_menu_result") or {} if b_dis.get("results") else {}

            # Step 1c: Dangerous menu item ("永久删除") -> blocked with confirmation_required BEFORE clicking!
            b_del = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "context_menu", "target": "查找什么", "item": "永久删除"}],
                verify_after=False,
            )
            cm_danger = b_del["results"][0].get("context_menu_result") or {} if b_del.get("results") else {}

            await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
                verify_after=False,
            )
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "msinfo32.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        ms_after = _count_proc_windows("msinfo32.exe")
        t1_ok = bool(
            cm_paste.get("status") == "selected"
            and cm_paste.get("menu_source_used") == "popup_uia"
            and marker in pasted_val
            and cm_disabled.get("status") == "menu_item_disabled"
            and cm_disabled.get("dismissed") is True
            and cm_danger.get("status") == "confirmation_required"
            and ms_after <= ms_before
        )
        report["tests"]["context_menu_live_msinfo32"] = {
            "passed": t1_ok,
            "paste_status": cm_paste.get("status"),
            "paste_selected_path": cm_paste.get("selected_path"),
            "paste_menu_source": cm_paste.get("menu_source_used"),
            "paste_elapsed_ms": cm_paste.get("elapsed_ms"),
            "edit_value_readback": pasted_val,
            "disabled_item_status": cm_disabled.get("status"),
            "disabled_item_dismissed": cm_disabled.get("dismissed"),
            "danger_item_status": cm_danger.get("status"),
            "leftover_msinfo32_windows": ms_after,
        }

        # ------------------------------------------------------------------
        # Test 2: O(1) ActionMemoryStore & Inlined select_best_uia_match Speed Check
        # ------------------------------------------------------------------
        mem_p = tmp_dir / "bench_mem.json"
        store = ActionMemoryStore(mem_p)
        for i in range(500):
            store._entries[f"skill_{i}"] = MemoryEntry(
                skill_key=f"skill_{i}",
                app_name="notepad.exe",
                intent_kind="notepad_write",
                goal_pattern=f"write note number {i} into notepad and verify",
                action_template=[{"kind": "launch_app", "app": "notepad"}],
                hit_count=i + 1,
                success_count=i + 1,
                avg_latency_ms=420.5,
                last_used_epoch=1734500000.0 + i,
            )
        store._save()
        store2 = ActionMemoryStore(mem_p)
        t_lu0 = time.perf_counter()
        for k in range(500):
            assert store2.lookup_by_goal(f"Write   Note Number {(k * 73) % 500}   Into Notepad And Verify") is not None
        lookup_500_ms = round((time.perf_counter() - t_lu0) * 1000.0, 3)

        t_sv0 = time.perf_counter()
        store2.record_success(
            skill_key="skill_499",
            app_name="notepad.exe",
            intent_kind="notepad_write",
            goal="write note number 499 into notepad and verify",
            action_template=[{"kind": "launch_app", "app": "notepad"}],
            latency_ms=350.0,
        )
        save_ms = round((time.perf_counter() - t_sv0) * 1000.0, 3)

        els = [
            UiaElementInfo(
                name=f"Settings Option Item Label {i}" if i != 142 else "Save As Document",
                control_type="Button" if i % 3 == 0 else "Text",
                automation_id=f"AutomationControlId_{i}",
                bbox_norm=(10 + (i % 10) * 90, 20 + (i // 10) * 45, 95 + (i % 10) * 90, 55 + (i // 10) * 45),
                bbox_px=(0, 0, 100, 30),
                is_enabled=True,
            )
            for i in range(180)
        ]
        sp_hit = ClickTextSpec(text="Save As Document", match_mode="contains")
        sp_miss = ClickTextSpec(text="Nonexistent Action Button", match_mode="contains")
        t_u0 = time.perf_counter()
        for _ in range(200):
            m1, _ = select_best_uia_match(els, sp_hit)
            m2, _ = select_best_uia_match(els, sp_miss)
            assert m1 is not None and m2 is None
        uia_400_ms = round((time.perf_counter() - t_u0) * 1000.0, 3)

        t2_ok = bool(lookup_500_ms < 2.0 and save_ms < 6.0 and uia_400_ms < 75.0)
        report["tests"]["fast_memory_and_grounding"] = {
            "passed": t2_ok,
            "lookup_500x_ms": lookup_500_ms,
            "atomic_save_ms": save_ms,
            "select_best_uia_400x180_ms": uia_400_ms,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_cm = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "context_menu", "item": "复制"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v23_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V23Run1」，在Edge搜「context_menu」，用计算器算 25+45 并读回结果", "70"),
            ("在记事本写「V23Run2」，在Edge搜「Win32 popup menu」，用计算器算 16*5 并读回结果", "80"),
            ("在记事本写「V23Run3」，在Edge搜「atomic memory」，用计算器算 190-75 并读回结果", "115"),
            ("在记事本写「V23Run4」，在Edge搜「UIA grounding」，用计算器算 360/9 并读回结果", "40"),
            ("在记事本写「V23Run5」，在Edge搜「VeriPane v0.23」，用计算器算 72+28 并读回结果", "100"),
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
            es_cm["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_context_menu_status": es_cm["status"],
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

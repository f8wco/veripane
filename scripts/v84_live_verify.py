"""Live desktop verification suite for VeriPane v0.84.0 (Round 82 — 79 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 79th Zero-Coordinate Primitive `read_scheduled_maintenance_and_update_state`:
   - Queries live Windows Update Active Hours, whether the current local hour is inside Active Hours,
     paused-updates status, pending reboot flags (WU / CBS / PendingFileRename presence), Auto-Update
     reboot policy, and `safe_from_imminent_update_reboot` via non-elevated HKLM `winreg` with zero
     screenshots, zero cursor movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_scheduled_maintenance_and_update_state` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for ALL 11 C `member_descriptor.__set__` fast slot factory
   parsers in `window_manager.py` (6) & `control_invoke.py` (5) vs measured v0.83.0 BEFORE baselines
   + warm raw `read_win32_scheduled_maintenance_and_update_state()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_scheduled_maintenance_and_update_state`, remote
   `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import statistics
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.control_invoke import (  # noqa: E402
    parse_focus_control_spec,
    parse_invoke_control_spec,
    parse_scroll_control_spec,
    parse_select_list_item_spec,
    parse_set_value_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import (  # noqa: E402
    list_desktop_windows,
    parse_close_window_spec,
    parse_focus_window_spec,
    parse_launch_app_spec,
    parse_read_monitors_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
)
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_scheduled_maintenance_and_update_state  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_cslot_11_wm_ci_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(300):
            fn()
        ts = []
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[2]

    cases = [
        ("launch_app", lambda: parse_launch_app_spec({"kind": "launch_app", "app": "notepad"}), 9.281, 9.0),
        ("focus_window", lambda: parse_focus_window_spec({"kind": "focus_window", "process_name": "notepad.exe"}), 9.887, 9.5),
        ("window_arrange", lambda: parse_window_arrange_spec({"kind": "window_arrange", "process_name": "notepad.exe", "layout": "maximize"}), 11.889, 11.2),
        ("close_window", lambda: parse_close_window_spec({"kind": "close_window", "process_name": "notepad.exe"}), 9.802, 9.5),
        ("read_window_list", lambda: parse_read_window_list_spec({"kind": "read_window_list", "max_windows": 30}), 11.628, 10.5),
        ("read_monitors", lambda: parse_read_monitors_spec({"kind": "read_monitors"}), 5.883, 5.6),
        ("invoke_control", lambda: parse_invoke_control_spec({"kind": "invoke_control", "target": "OK"}), 14.468, 12.0),
        ("focus_control", lambda: parse_focus_control_spec({"kind": "focus_control", "target": "Search"}), 14.279, 12.0),
        ("set_value", lambda: parse_set_value_spec({"kind": "set_value", "target": "Name", "value": "VeriPane"}), 15.745, 13.5),
        ("scroll_control", lambda: parse_scroll_control_spec({"kind": "scroll_control", "target": "List", "direction": "down"}), 21.014, 16.5),
        ("select_list_item", lambda: parse_select_list_item_spec({"kind": "select_list_item", "target": "Item 1"}), 16.537, 13.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_scheduled_maintenance_and_update_state()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_scheduled_maintenance_and_update_state()
        assert isinstance(res_raw, dict)
    out["raw_maintenance_update_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v84_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v84 live verification local grant",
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
        "version": "0.84.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v84-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 79th Primitive `read_scheduled_maintenance_and_update_state`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scheduled_maintenance_and_update_state"}],
            verify_after=False,
        )
        mu1 = ((r1.get("results") or [{}])[0]).get("maintenance_update_result") or {}

        runtime.auth.revoke_one_time(reason="v84_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scheduled_maintenance_and_update_state"}],
            verify_after=False,
        )
        ro_mu = ((ro_r.get("results") or [{}])[0]).get("maintenance_update_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v84-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(mu1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("wsus", "kb50", "c:\\", "rename_path", "username", "hostname")
        )
        t1_ok = bool(
            r1.get("ok")
            and mu1.get("ok")
            and ro_r.get("ok")
            and ro_mu.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and 0 <= int(mu1.get("active_hours_start_hour", -1)) <= 23
            and 0 <= int(mu1.get("active_hours_end_hour", -1)) <= 23
            and isinstance(mu1.get("reboot_pending"), bool)
            and isinstance(mu1.get("safe_from_imminent_update_reboot"), bool)
        )
        report["tests"]["read_scheduled_maintenance_and_update_state_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(mu1.get("elapsed_ms") or 0.0), 2),
            "active_hours_start_hour": mu1.get("active_hours_start_hour"),
            "active_hours_end_hour": mu1.get("active_hours_end_hour"),
            "current_local_hour": mu1.get("current_local_hour"),
            "in_active_hours": mu1.get("in_active_hours"),
            "hours_until_active_hours_end": mu1.get("hours_until_active_hours_end"),
            "updates_paused": mu1.get("updates_paused"),
            "reboot_pending": mu1.get("reboot_pending"),
            "windows_update_reboot_required": mu1.get("windows_update_reboot_required"),
            "cbs_reboot_pending": mu1.get("cbs_reboot_pending"),
            "pending_file_rename_ops_present": mu1.get("pending_file_rename_ops_present"),
            "au_policy_mode": mu1.get("au_policy_mode"),
            "safe_from_imminent_update_reboot": mu1.get("safe_from_imminent_update_reboot"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_mu.get("ok")),
            "readonly_ms": round(float(ro_mu.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 11 C-Slot Window-Manager & Control-Invoke Parsers
        # ------------------------------------------------------------------
        report["tests"]["fast_cslot_11_wm_ci_parsers"] = _bench_cslot_11_wm_ci_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scheduled_maintenance_and_update_state"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v84_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V84Run1」，在Edge搜「VeriPane v0.84 Round 82」，用计算器算 84*5 并读回结果", "420"),
            ("在记事本写「V84Run2」，在Edge搜「VeriPane read_scheduled_maintenance_and_update_state」，用计算器算 840+160 并读回结果", "1000"),
            ("在记事本写「V84Run3」，在Edge搜「VeriPane ActiveHours」，用计算器算 960-120 并读回结果", "840"),
            ("在记事本写「V84Run4」，在Edge搜「VeriPane 79 primitives」，用计算器算 1260/15 并读回结果", "84"),
            ("在记事本写「V84Run5」，在Edge搜「VeriPane C-slot factories」，用计算器算 79+21 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for idx, (g, exp_calc) in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            subs = res.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            rb = str(calc_sub.get("readback", ""))
            ok_r = bool(res.get("ok")) and bool(res.get("all_passed")) and (exp_calc in rb)
            runs.append({"run": idx, "ok": ok_r, "duration_ms": dur, "calc_readback": rb})
        prompts_after = runtime._one_time_prompt_count + runtime._danger_prompt_count
        pass_cnt = sum(1 for r in runs if r["ok"])
        warm_durs = [r["duration_ms"] for r in runs[1:]]

        await runtime.shutdown()
        await asyncio.sleep(0.35)
        edge_after = _count_proc_windows("msedge.exe")
        warm_edge_closed = edge_after <= edge_before

        t3_ok = bool(
            es_status == "blocked_by_emergency_stop"
            and rem_status == "denied_remote_reset"
            and pass_cnt == 5
            and (prompts_after - prompts_before) == 0
            and warm_edge_closed
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_status": es_status,
            "remote_safety_reset_status": rem_status,
            "local_safety_reset_ok": bool(loc_reset.get("ok")),
            "three_app_pass_count": pass_cnt,
            "three_app_total": len(runs),
            "prompt_delta": prompts_after - prompts_before,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_min_ms": min(warm_durs),
            "warm_max_ms": max(warm_durs),
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass

    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
    return report


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    sys.exit(0 if rep["all_passed"] else 1)

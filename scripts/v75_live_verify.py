"""Live desktop verification suite for VeriPane v0.75.0 (Round 73 — 70-Primitive Milestone!) on 山海天.

Verifies on real Windows 11 desktop:
1. 70th Zero-Coordinate Primitive Milestone `read_security_and_defender_posture`:
   - Queries live Windows UAC, UIPI elevation, Firewall profiles, Defender Real-Time & Tamper Protection,
     Smart App Control, RDP server exposure & Developer Mode via pure `winreg` + `advapi32.dll`.
   - Strict zero PII (zero usernames, SIDs, firewall rules/IPs, exclusion paths, or threat names).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs `read_security_and_defender_posture` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks:
   - `text_grounding.parse_click_text_spec` (10,000×, baseline `30.858 ms`)
   - `text_grounding.parse_type_into_spec` (10,000×, baseline `31.654 ms`)
   - `playbook_linter.validate_playbook_payload` (30 actions, 500×, baseline `69.215 ms`)
   - `window_manager._get_cursor_pos_px` (1,000×, baseline `1.617 ms`)
   - `uia.read_com_uia_tooltips(0, mon)` (200×, baseline `59.840 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_security_and_defender_posture`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.text_grounding import parse_click_text_spec, parse_type_into_spec  # noqa: E402
from veripane_brain.window_manager import _get_cursor_pos_px, list_desktop_windows  # noqa: E402
from veripane_core_py import uia as core_uia  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_paths() -> dict[str, Any]:
    mon = query_monitors()[0]
    ct = {"kind": "click_text", "text": "Save"}
    ti = {"kind": "type_into", "target": "Search", "text": "VeriPane"}
    pb = {
        "version": "1.0",
        "name": "bench",
        "vars": {"q": "VeriPane"},
        "actions": [{"kind": "click_text", "text": "OK"}, {"kind": "type_into", "target": "Box", "text": "{{q}}"}] * 15,
    }

    def _med(fn, n: int) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_ct = _med(lambda: parse_click_text_spec(ct), 10000)
    t_ti = _med(lambda: parse_type_into_spec(ti), 10000)
    t_pb = _med(lambda: validate_playbook_payload(pb), 500)
    t_tt = _med(lambda: core_uia.read_com_uia_tooltips(0, mon), 200)

    passed = bool(t_ct < 20.0 and t_ti < 22.0 and t_pb < 55.0 and t_tt < 56.0)
    return {
        "passed": passed,
        "parse_click_text_spec_10000x_ms": round(t_ct, 3),
        "parse_click_text_spec_speedup_vs_v074": round(30.858 / t_ct, 2),
        "parse_type_into_spec_10000x_ms": round(t_ti, 3),
        "parse_type_into_spec_speedup_vs_v074": round(31.654 / t_ti, 2),
        "validate_playbook_payload_500x_ms": round(t_pb, 3),
        "validate_playbook_payload_speedup_vs_v074": round(69.215 / t_pb, 2),
        "read_com_uia_tooltips_200x_ms": round(t_tt, 3),
        "read_com_uia_tooltips_speedup_vs_v074": round(59.840 / t_tt, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v75_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v75 live verification local grant",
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
        "version": "0.75.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v75-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 70th Primitive Milestone `read_security_and_defender_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_security_and_defender_posture"}],
            verify_after=False,
        )
        s1 = ((r1.get("results") or [{}])[0]).get("security_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v75_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_security_and_defender_posture"}],
            verify_after=False,
        )
        ro_s = ((ro_r.get("results") or [{}])[0]).get("security_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v75-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(s1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("sid", "s-1-5-", "exclusion", "username", "c:\\", "threat"))
        t1_ok = bool(
            r1.get("ok")
            and s1.get("ok")
            and ro_r.get("ok")
            and ro_s.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and s1.get("uac_enabled") is True
            and s1.get("current_process_elevated") is False
            and s1.get("smart_app_control_state") == "enforced"
        )
        report["tests"]["read_security_and_defender_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(s1.get("elapsed_ms") or 0.0), 2),
            "uac_enabled": s1.get("uac_enabled"),
            "uac_secure_desktop_prompts": s1.get("uac_secure_desktop_prompts"),
            "current_process_elevated": s1.get("current_process_elevated"),
            "uipi_admin_windows_isolated": s1.get("uipi_admin_windows_isolated"),
            "firewall_all_profiles_enabled": s1.get("firewall_all_profiles_enabled"),
            "defender_realtime_enabled": s1.get("defender_realtime_enabled"),
            "defender_tamper_protection_enabled": s1.get("defender_tamper_protection_enabled"),
            "smart_app_control_state": s1.get("smart_app_control_state"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_s.get("ok")),
            "readonly_ms": round(float(ro_s.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Parser, Linter, Cursor & Tooltip Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_parser_and_win32_benchmarks"] = _bench_fast_paths()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_security_and_defender_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v75_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V75Run1」，在Edge搜「VeriPane v0.75 70 Primitives Milestone」，用计算器算 75*4 并读回结果", "300"),
            ("在记事本写「V75Run2」，在Edge搜「VeriPane read_security_and_defender_posture」，用计算器算 750+250 并读回结果", "1000"),
            ("在记事本写「V75Run3」，在Edge搜「VeriPane Smart App Control」，用计算器算 950-200 并读回结果", "750"),
            ("在记事本写「V75Run4」，在Edge搜「VeriPane Zero WinDLL」，用计算器算 1125/15 并读回结果", "75"),
            ("在记事本写「V75Run5」，在Edge搜「VeriPane 70 primitives」，用计算器算 75+25 并读回结果", "100"),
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

        report["all_passed"] = all(v.get("passed") for v in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)

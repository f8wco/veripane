"""Live desktop verification suite for VeriPane v0.88.0 (Round 86 — 83 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 83rd Zero-Coordinate Primitive `read_windows_clipboard_and_shell_history_policy`:
   - Queries live Windows Clipboard History, Cloud Clipboard Sync, Activity Feed/Upload,
     Windows Recall AI Data Analysis policy, Explorer Recent Docs/Apps tracking & `cbdhsvc`
     start type via pure non-elevated HKCU/HKLM `winreg` with zero screenshots, zero cursor
     movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_clipboard_and_shell_history_policy` -> proves `read_only_mode` succeeds
     with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for ALL 12 lower `control_state.py` parsers
   (`read_input_devices` -> `read_default_apps`) upgraded to C `member_descriptor.__set__`
   fast slot factories + 1-key fast-exit vs measured v0.87.0 BEFORE baselines + warm raw
   `read_win32_windows_clipboard_and_shell_history_policy()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_clipboard_and_shell_history_policy`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.control_state import (  # noqa: E402
    parse_read_accessibility_settings_spec,
    parse_read_default_apps_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_input_devices_spec,
    parse_read_notification_dnd_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_power_profile_spec,
    parse_read_printer_status_spec,
    parse_read_screen_orientation_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_zorder_spec,
    parse_read_windows_services_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_clipboard_and_shell_history_policy  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_cslot_12_lower_cs_parsers() -> dict[str, Any]:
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
        ("read_input_devices", lambda: parse_read_input_devices_spec({"kind": "read_input_devices"}), 8.245, 6.8),
        ("read_screen_orientation", lambda: parse_read_screen_orientation_spec({"kind": "read_screen_orientation"}), 12.802, 9.5),
        ("read_window_zorder", lambda: parse_read_window_zorder_spec({"kind": "read_window_zorder"}), 12.839, 9.5),
        ("read_power_profile", lambda: parse_read_power_profile_spec({"kind": "read_power_profile"}), 9.778, 7.8),
        ("read_virtual_desktop", lambda: parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop"}), 12.442, 9.5),
        ("read_notification_dnd", lambda: parse_read_notification_dnd_spec({"kind": "read_notification_dnd"}), 10.433, 8.2),
        ("read_printer_status", lambda: parse_read_printer_status_spec({"kind": "read_printer_status"}), 11.826, 9.0),
        ("read_accessibility_settings", lambda: parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings"}), 11.815, 9.0),
        ("read_display_hdr_and_nightlight", lambda: parse_read_display_hdr_and_nightlight_spec({"kind": "read_display_hdr_and_nightlight"}), 9.138, 7.5),
        ("read_windows_services", lambda: parse_read_windows_services_spec({"kind": "read_windows_services"}), 8.774, 7.2),
        ("read_os_and_hardware_profile", lambda: parse_read_os_and_hardware_profile_spec({"kind": "read_os_and_hardware_profile"}), 10.888, 8.5),
        ("read_default_apps", lambda: parse_read_default_apps_spec({"kind": "read_default_apps"}), 7.781, 6.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_windows_clipboard_and_shell_history_policy()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_clipboard_and_shell_history_policy()
        assert isinstance(res_raw, dict)
    out["raw_clipboard_shell_policy_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v88_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v88 live verification local grant",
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
        "version": "0.88.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v88-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 83rd Primitive `read_windows_clipboard_and_shell_history_policy`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_clipboard_and_shell_history_policy",
                    "expect_clipboard_cloud_isolated": True,
                }
            ],
            verify_after=False,
        )
        cs1 = ((r1.get("results") or [{}])[0]).get("clipboard_shell_policy_result") or {}

        runtime.auth.revoke_one_time(reason="v88_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_clipboard_and_shell_history_policy"}],
            verify_after=False,
        )
        ro_cs = ((ro_r.get("results") or [{}])[0]).get("clipboard_shell_policy_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v88-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(cs1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("c:\\users", "username", "accountid", "recentdocs", "clipboard_text", "password")
        )
        t1_ok = bool(
            r1.get("ok")
            and cs1.get("ok")
            and ro_r.get("ok")
            and ro_cs.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and cs1.get("clipboard_cloud_isolated") is True
            and len(_SEMANTIC_PARSERS) >= 83
        )
        report["tests"]["read_windows_clipboard_and_shell_history_policy_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(cs1.get("elapsed_ms") or 0.0), 2),
            "clipboard_history_enabled": cs1.get("clipboard_history_enabled"),
            "cloud_clipboard_enabled": cs1.get("cloud_clipboard_enabled"),
            "clipboard_cloud_isolated": cs1.get("clipboard_cloud_isolated"),
            "clipboard_local_ephemeral": cs1.get("clipboard_local_ephemeral"),
            "clipboard_service_start_type": cs1.get("clipboard_service_start_type"),
            "recall_ai_analysis_disabled_by_policy": cs1.get("recall_ai_analysis_disabled_by_policy"),
            "recent_docs_tracking_enabled": cs1.get("recent_docs_tracking_enabled"),
            "recent_apps_tracking_enabled": cs1.get("recent_apps_tracking_enabled"),
            "activity_upload_policy_enabled": cs1.get("activity_upload_policy_enabled"),
            "snipping_tool_disabled_by_policy": cs1.get("snipping_tool_disabled_by_policy"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_cs.get("ok")),
            "readonly_ms": round(float(ro_cs.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Lower 12 control_state.py C-Slot Parsers
        # ------------------------------------------------------------------
        report["tests"]["fast_cslot_12_lower_cs_parsers"] = _bench_cslot_12_lower_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_clipboard_and_shell_history_policy"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v88_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V88Run1」，在Edge搜「VeriPane v0.88 Round 86」，用计算器算 88*5 并读回结果", "440"),
            ("在记事本写「V88Run2」，在Edge搜「VeriPane read_windows_clipboard_and_shell_history_policy」，用计算器算 880+120 并读回结果", "1000"),
            ("在记事本写「V88Run3」，在Edge搜「VeriPane 83 primitives」，用计算器算 980-100 并读回结果", "880"),
            ("在记事本写「V88Run4」，在Edge搜「VeriPane Clipboard DLP」，用计算器算 1320/15 并读回结果", "88"),
            ("在记事本写「V88Run5」，在Edge搜「VeriPane 12/12 lower C-slot」，用计算器算 83+17 并读回结果", "100"),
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
            "warm_min_ms": min(warm_durs),
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_max_ms": max(warm_durs),
            "runs": runs,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
        }

        report["all_passed"] = all(bool(v.get("passed")) for v in report["tests"].values())
        report["total_duration_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    raise SystemExit(0 if rep.get("all_passed") else 1)

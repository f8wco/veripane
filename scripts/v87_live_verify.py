"""Live desktop verification suite for VeriPane v0.87.0 (Round 85 — 82 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 82nd Zero-Coordinate Primitive `read_windows_time_sync_and_clock_health`:
   - Queries live Windows Time (W32Time) service & sync configuration, clock drift / tick increment
     (`kernel32.dll` `GetSystemTimeAdjustment`), auto-DST, RTC UTC flag, signed UTC offset &
     `clock_healthy` via pre-bound Microsoft-signed `kernel32.dll` + `advapi32.dll` + non-elevated
     HKLM `winreg` with zero screenshots, zero cursor movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_time_sync_and_clock_health` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for ALL 12 mid `control_state.py` parsers (`read_keyboard_state`
   -> `read_system_locale`) upgraded to C `member_descriptor.__set__` fast slot factories + 1-key
   fast-exit vs measured v0.86.0 BEFORE baselines + warm raw `read_win32_windows_time_sync_and_clock_health()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_time_sync_and_clock_health`, remote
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
from veripane_brain.control_state import (  # noqa: E402
    parse_read_active_menu_spec,
    parse_read_audio_state_spec,
    parse_read_clipboard_meta_spec,
    parse_read_disk_space_spec,
    parse_read_display_theme_spec,
    parse_read_keyboard_state_spec,
    parse_read_network_state_spec,
    parse_read_process_list_spec,
    parse_read_system_locale_spec,
    parse_read_system_metrics_spec,
    parse_read_tray_icons_spec,
    parse_read_window_state_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_time_sync_and_clock_health  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_cslot_12_mid_cs_parsers() -> dict[str, Any]:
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
        ("read_keyboard_state", lambda: parse_read_keyboard_state_spec({"kind": "read_keyboard_state"}), 9.119, 7.5),
        ("read_system_metrics", lambda: parse_read_system_metrics_spec({"kind": "read_system_metrics"}), 8.121, 7.0),
        ("read_active_menu", lambda: parse_read_active_menu_spec({"kind": "read_active_menu"}), 8.032, 7.0),
        ("read_window_state", lambda: parse_read_window_state_spec({"kind": "read_window_state"}), 12.126, 9.5),
        ("read_clipboard_meta", lambda: parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta"}), 9.085, 7.5),
        ("read_audio_state", lambda: parse_read_audio_state_spec({"kind": "read_audio_state"}), 11.201, 9.0),
        ("read_tray_icons", lambda: parse_read_tray_icons_spec({"kind": "read_tray_icons"}), 12.141, 9.5),
        ("read_network_state", lambda: parse_read_network_state_spec({"kind": "read_network_state"}), 7.183, 6.2),
        ("read_process_list", lambda: parse_read_process_list_spec({"kind": "read_process_list"}), 12.945, 10.0),
        ("read_disk_space", lambda: parse_read_disk_space_spec({"kind": "read_disk_space"}), 9.822, 8.0),
        ("read_display_theme", lambda: parse_read_display_theme_spec({"kind": "read_display_theme"}), 9.000, 7.5),
        ("read_system_locale", lambda: parse_read_system_locale_spec({"kind": "read_system_locale"}), 8.032, 6.8),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_windows_time_sync_and_clock_health()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_time_sync_and_clock_health()
        assert isinstance(res_raw, dict)
    out["raw_time_sync_clock_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v87_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v87 live verification local grant",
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
        "version": "0.87.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v87-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 82nd Primitive `read_windows_time_sync_and_clock_health`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_time_sync_and_clock_health",
                    "expect_clock_healthy": True,
                }
            ],
            verify_after=False,
        )
        ts1 = ((r1.get("results") or [{}])[0]).get("time_sync_clock_result") or {}

        runtime.auth.revoke_one_time(reason="v87_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_time_sync_and_clock_health"}],
            verify_after=False,
        )
        ro_ts = ((ro_r.get("results") or [{}])[0]).get("time_sync_clock_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v87-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ts1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("time.windows.com", "ntpserver", "pool.ntp", "domain_controller", "username")
        )
        t1_ok = bool(
            r1.get("ok")
            and ts1.get("ok")
            and ro_r.get("ok")
            and ro_ts.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and ts1.get("time_sync_configured") is True
            and ts1.get("clock_healthy") is True
            and len(_SEMANTIC_PARSERS) >= 82
        )
        report["tests"]["read_windows_time_sync_and_clock_health_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ts1.get("elapsed_ms") or 0.0), 2),
            "w32time_service_state": ts1.get("w32time_service_state"),
            "w32time_start_type": ts1.get("w32time_start_type"),
            "time_sync_type": ts1.get("time_sync_type"),
            "ntp_client_enabled": ts1.get("ntp_client_enabled"),
            "time_increment_ms": ts1.get("time_increment_ms"),
            "clock_drift_ppm": ts1.get("clock_drift_ppm"),
            "auto_dst_enabled": ts1.get("auto_dst_enabled"),
            "rtc_is_utc": ts1.get("rtc_is_utc"),
            "utc_offset_minutes": ts1.get("utc_offset_minutes"),
            "time_sync_configured": ts1.get("time_sync_configured"),
            "clock_healthy": ts1.get("clock_healthy"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ts.get("ok")),
            "readonly_ms": round(float(ro_ts.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Mid 12 control_state.py C-Slot Parsers
        # ------------------------------------------------------------------
        report["tests"]["fast_cslot_12_mid_cs_parsers"] = _bench_cslot_12_mid_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_time_sync_and_clock_health"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v87_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V87Run1」，在Edge搜「VeriPane v0.87 Round 85」，用计算器算 87*5 并读回结果", "435"),
            ("在记事本写「V87Run2」，在Edge搜「VeriPane read_windows_time_sync_and_clock_health」，用计算器算 870+130 并读回结果", "1000"),
            ("在记事本写「V87Run3」，在Edge搜「VeriPane 82 primitives」，用计算器算 970-100 并读回结果", "870"),
            ("在记事本写「V87Run4」，在Edge搜「VeriPane W32Time ClockHealth」，用计算器算 1305/15 并读回结果", "87"),
            ("在记事本写「V87Run5」，在Edge搜「VeriPane 12/12 sub-us C-slot」，用计算器算 82+18 并读回结果", "100"),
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

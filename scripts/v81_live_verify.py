"""Live desktop verification suite for VeriPane v0.81.0 (Round 79 — 76 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 76th Zero-Coordinate Primitive `read_startup_and_boot_performance`:
   - Queries live Windows boot mode (`normal`/`safe_mode`), UEFI/BIOS firmware, Secure Boot,
     uptime/active/sleep hours, Fast Startup (`HiberbootEnabled`), hibernation/S4 & Modern Standby
     capabilities, and sleep/wake history via pure Microsoft-signed `kernel32.dll` + `user32.dll` +
     `powrprof.dll` + `winreg` with zero screenshots and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_startup_and_boot_performance` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for the lower 10 parsers in `control_state.py`
   (`read_process_list` through `read_notification_dnd`) vs pre-Round-79 baselines on `山海天`
   using the exact same 10 payloads + warm raw `read_win32_startup_and_boot_performance()` timing.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_startup_and_boot_performance`, remote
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
    parse_read_disk_space_spec,
    parse_read_display_theme_spec,
    parse_read_input_devices_spec,
    parse_read_notification_dnd_spec,
    parse_read_power_profile_spec,
    parse_read_process_list_spec,
    parse_read_screen_orientation_spec,
    parse_read_system_locale_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_zorder_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_startup_and_boot_performance  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_10_lower_cs_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(200):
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
        ("read_process_list", lambda: parse_read_process_list_spec({"kind": "read_process_list", "name": "notepad", "max_items": 40}), 26.355, 22.0),
        ("read_disk_space", lambda: parse_read_disk_space_spec({"kind": "read_disk_space", "drive": "C", "expect_min_free_gb": 5}), 24.188, 19.5),
        ("read_display_theme", lambda: parse_read_display_theme_spec({"kind": "read_display_theme", "expect_high_contrast": False}), 20.815, 16.0),
        ("read_system_locale", lambda: parse_read_system_locale_spec({"kind": "read_system_locale", "expect_is_24h_clock": True}), 17.690, 14.0),
        ("read_input_devices", lambda: parse_read_input_devices_spec({"kind": "read_input_devices", "expect_mouse_present": True}), 16.483, 13.5),
        ("read_screen_orientation", lambda: parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_orientation": "landscape"}), 28.886, 21.0),
        ("read_window_zorder", lambda: parse_read_window_zorder_spec({"kind": "read_window_zorder", "target_process": "notepad.exe", "max_windows": 40}), 29.423, 22.0),
        ("read_power_profile", lambda: parse_read_power_profile_spec({"kind": "read_power_profile", "expect_ac_online": True}), 23.010, 17.5),
        ("read_virtual_desktop", lambda: parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", "target_process": "notepad.exe"}), 27.282, 22.5),
        ("read_notification_dnd", lambda: parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "expect_dnd_active": False}), 21.020, 16.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_startup_and_boot_performance()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_startup_and_boot_performance()
        assert isinstance(res_raw, dict)
    out["raw_startup_boot_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v81_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v81 live verification local grant",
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
        "version": "0.81.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v81-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 76th Primitive `read_startup_and_boot_performance`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_startup_and_boot_performance",
                    "expect_boot_mode": "normal",
                    "expect_ready_for_normal_automation": True,
                }
            ],
            verify_after=False,
        )
        sb1 = ((r1.get("results") or [{}])[0]).get("startup_boot_result") or {}

        runtime.auth.revoke_one_time(reason="v81_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_startup_and_boot_performance"}],
            verify_after=False,
        )
        ro_sb = ((ro_r.get("results") or [{}])[0]).get("startup_boot_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v81-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(sb1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("startup_apps", "runonce", "scheduled_task", "username", "c:\\users")
        )
        t1_ok = bool(
            r1.get("ok")
            and sb1.get("ok")
            and ro_r.get("ok")
            and ro_sb.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and sb1.get("boot_mode") == "normal"
            and int(sb1.get("uptime_seconds") or 0) > 15
            and sb1.get("ready_for_normal_automation") is True
        )
        report["tests"]["read_startup_and_boot_performance_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(sb1.get("elapsed_ms") or 0.0), 2),
            "boot_mode": sb1.get("boot_mode"),
            "firmware_type": sb1.get("firmware_type"),
            "secure_boot_enabled": sb1.get("secure_boot_enabled"),
            "uptime_seconds": sb1.get("uptime_seconds"),
            "uptime_hours": sb1.get("uptime_hours"),
            "unbiased_active_seconds": sb1.get("unbiased_active_seconds"),
            "total_sleep_seconds": sb1.get("total_sleep_seconds"),
            "last_boot_utc_iso": sb1.get("last_boot_utc_iso"),
            "has_slept_since_boot": sb1.get("has_slept_since_boot"),
            "seconds_since_last_wake": sb1.get("seconds_since_last_wake"),
            "fast_startup_enabled": sb1.get("fast_startup_enabled"),
            "hibernation_enabled": sb1.get("hibernation_enabled"),
            "modern_standby_supported": sb1.get("modern_standby_supported"),
            "sleep_states_supported": sb1.get("sleep_states_supported"),
            "ready_for_normal_automation": sb1.get("ready_for_normal_automation"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_sb.get("ok")),
            "readonly_ms": round(float(ro_sb.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Lower 10 Control-State Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_10_lower_cs_parsers_benchmarks"] = _bench_fast_10_lower_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_startup_and_boot_performance"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v81_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V81Run1」，在Edge搜「VeriPane v0.81 Round 79」，用计算器算 81*5 并读回结果", "405"),
            ("在记事本写「V81Run2」，在Edge搜「VeriPane read_startup_and_boot_performance」，用计算器算 810+190 并读回结果", "1000"),
            ("在记事本写「V81Run3」，在Edge搜「VeriPane GetPwrCapabilities」，用计算器算 960-150 并读回结果", "810"),
            ("在记事本写「V81Run4」，在Edge搜「VeriPane 76 primitives」，用计算器算 1215/15 并读回结果", "81"),
            ("在记事本写「V81Run5」，在Edge搜「VeriPane fast lower cs parsers」，用计算器算 76+24 并读回结果", "100"),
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

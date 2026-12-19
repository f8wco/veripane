"""Live desktop verification suite for VeriPane v0.73.0 (Round 71 — 68 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 68th Zero-Coordinate Primitive `read_sleep_and_display_timeouts`:
   - Queries live Windows power plan display-off, sleep, hibernate, wake-timer, lid-close, and
     screensaver timeouts via pure Microsoft-signed `powrprof.dll` + `kernel32.dll` + `user32.dll`.
   - Zero raw power-scheme GUIDs, custom plan names, or serial PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs `read_sleep_and_display_timeouts` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks:
   - `read_win32_printer_status` (20×, baseline `165.874 ms`, >15× faster!)
   - `read_win32_default_apps` (20×, baseline `195.582 ms`, TLS COM `IQueryAssociations`)
   - `read_win32_audio_state` (30×, baseline `82.801 ms`, TLS COM MTA `IMMDeviceEnumerator`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_sleep_and_display_timeouts`, remote `safety_reset` denied) +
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
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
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


def _bench_fast_telemetry() -> dict[str, Any]:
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

    t_prn = _med(core_uia.read_win32_printer_status, 20)
    t_def = _med(core_uia.read_win32_default_apps, 20)
    t_aud = _med(core_uia.read_win32_audio_state, 30)

    passed = bool(t_prn < 20.0 and t_def < 185.0 and t_aud < 78.0)
    return {
        "passed": passed,
        "read_win32_printer_status_20x_ms": round(t_prn, 3),
        "read_win32_printer_status_speedup_vs_v072": round(165.874 / t_prn, 2),
        "read_win32_default_apps_20x_ms": round(t_def, 3),
        "read_win32_default_apps_speedup_vs_v072": round(195.582 / t_def, 2),
        "read_win32_audio_state_30x_ms": round(t_aud, 3),
        "read_win32_audio_state_speedup_vs_v072": round(82.801 / t_aud, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v73_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v73 live verification local grant",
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
        "version": "0.73.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v73-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 68th Primitive `read_sleep_and_display_timeouts`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_sleep_and_display_timeouts"}],
            verify_after=False,
        )
        st1 = ((r1.get("results") or [{}])[0]).get("sleep_display_timeouts_result") or {}

        runtime.auth.revoke_one_time(reason="v73_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_sleep_and_display_timeouts"}],
            verify_after=False,
        )
        ro_st = ((ro_r.get("results") or [{}])[0]).get("sleep_display_timeouts_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v73-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(st1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("guid", "381b4222", "8c5e7fda", "scheme_name", "serial", "c:\\"))
        t1_ok = bool(
            r1.get("ok")
            and st1.get("ok")
            and ro_r.get("ok")
            and ro_st.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and isinstance(st1.get("safe_for_unattended_run"), bool)
        )
        report["tests"]["read_sleep_and_display_timeouts_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(st1.get("elapsed_ms") or 0.0), 2),
            "on_ac_power": st1.get("on_ac_power"),
            "active_display_off_sec": st1.get("active_display_off_sec"),
            "active_sleep_sec": st1.get("active_sleep_sec"),
            "active_hibernate_sec": st1.get("active_hibernate_sec"),
            "screensaver_active": st1.get("screensaver_active"),
            "safe_for_unattended_run": st1.get("safe_for_unattended_run"),
            "privacy_zero_guid_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_st.get("ok")),
            "readonly_ms": round(float(ro_st.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Printer (20x), Default Apps, and Audio Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_telemetry_benchmarks"] = _bench_fast_telemetry()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_sleep_and_display_timeouts"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v73_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V73Run1」，在Edge搜「VeriPane v0.73 Round 71」，用计算器算 73*5 并读回结果", "365"),
            ("在记事本写「V73Run2」，在Edge搜「VeriPane read_sleep_and_display_timeouts」，用计算器算 730+270 并读回结果", "1000"),
            ("在记事本写「V73Run3」，在Edge搜「VeriPane Print Spooler 20x」，用计算器算 930-200 并读回结果", "730"),
            ("在记事本写「V73Run4」，在Edge搜「VeriPane Core Audio COM」，用计算器算 1095/15 并读回结果", "73"),
            ("在记事本写「V73Run5」，在Edge搜「VeriPane 68 primitives」，用计算器算 73+27 并读回结果", "100"),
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

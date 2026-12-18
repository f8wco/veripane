"""Live desktop verification suite for VeriPane v0.59.0 (Round 57 — 54 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 54th Zero-Coordinate Primitive `read_system_locale` (read-only safe, zero username/computer/GPS exposure):
   - Queries live Windows UI language, user regional locale, date/time format, decimal separator,
     timezone name, UTC offset & local clock via pure `kernel32.dll`, asserting ZERO PII keys leaked!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_system_locale` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `trace_report.py` & `audit_replay.py` benchmarks vs `v0.58.0` baselines
   (`174.017 ms` for 200× 60-step `render_trace_html`, `178.996 ms` for 200× 120-entry `render_audit_replay_html`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_system_locale`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import statistics
import subprocess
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

from veripane_brain.audit_replay import render_audit_replay_html  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.trace_report import render_trace_html  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_reports() -> dict[str, Any]:
    steps = [
        {
            "step": i + 1,
            "action": {"kind": "read_disk_space", "drive": "C:", "require_drive": True},
            "ok": True,
            "executed": True,
            "dry_run": False,
            "tier": "tier0_default_open",
            "message": f"read_disk_space: 1 drive(s), 277.27/464.63 GiB free in 1.2 ms (step {i+1})",
            "disk_space_result": {
                "ok": True,
                "status": "ok",
                "elapsed_ms": 1.2,
                "drives": [{"drive": "C:", "total_gb": 464.63, "free_gb": 277.27}],
            },
            "verification": {"applicable": False, "status": "skipped", "metrics": {}},
        }
        for i in range(60)
    ]
    res_payload = {
        "ok": True,
        "status": "completed",
        "version": "0.59.0",
        "duration_ms": 95.0,
        "requested_count": 60,
        "executed_count": 60,
        "blocked_count": 0,
        "skipped_count": 0,
        "results": steps,
    }
    entries = [
        {
            "timestamp": "2026-12-19T06:30:00+09:00",
            "event_type": "perform_actions",
            "tool": "desktop_perform_actions",
            "verdict": "allow",
            "auth_tier": "tier0_default_open",
            "ok": True,
            "duration_ms": 12.4,
            "details": {"requested_count": 3, "executed_count": 3, "reason": f"ok run {i}"},
        }
        for i in range(120)
    ]

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_tr = _med(lambda: [render_trace_html("bench", res_payload) for _ in range(200)])
    t_ar = _med(lambda: [render_audit_replay_html(entries) for _ in range(200)])

    passed = bool(t_tr < 120.0 and t_ar < 135.0)
    return {
        "passed": passed,
        "trace_report_200x60_ms": round(t_tr, 3),
        "trace_report_speedup_vs_v058": round(174.017 / t_tr, 2),
        "audit_replay_200x120_ms": round(t_ar, 3),
        "audit_replay_speedup_vs_v058": round(178.996 / t_ar, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v59_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v59 live verification local grant",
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
        "version": "0.59.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v59-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 54th Primitive `read_system_locale` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_locale"}],
            verify_after=False,
        )
        sl1 = ((r1.get("results") or [{}])[0]).get("system_locale_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v59_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_system_locale",
                    "expect_ui_language_prefix": (sl1.get("ui_language") or "")[:2],
                    "expect_decimal_separator": sl1.get("decimal_separator") or ".",
                }
            ],
            verify_after=False,
        )
        ro_sl = ((ro_r.get("results") or [{}])[0]).get("system_locale_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v59-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        privacy_ok = all(k not in sl1 for k in ("username", "computer_name", "ip_address", "home_dir"))
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 54
            and r1.get("ok") is True
            and sl1.get("status") == "ok"
            and len(str(sl1.get("ui_language") or "")) >= 2
            and len(str(sl1.get("local_date") or "")) == 10
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_sl.get("ui_language") == sl1.get("ui_language")
            and cursor_moved_px == 0
        )
        report["tests"]["read_system_locale_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": sl1.get("elapsed_ms"),
            "ui_language": sl1.get("ui_language"),
            "user_locale": sl1.get("user_locale"),
            "short_date_format": sl1.get("short_date_format"),
            "short_time_format": sl1.get("short_time_format"),
            "is_24h_clock": sl1.get("is_24h_clock"),
            "decimal_separator": sl1.get("decimal_separator"),
            "utc_offset_minutes": sl1.get("utc_offset_minutes"),
            "local_date": sl1.get("local_date"),
            "weekday": sl1.get("weekday"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_sl.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated trace_report & audit_replay benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_reports_benchmark"] = _bench_fast_reports()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_locale"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v59_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V59Run1」，在Edge搜「VeriPane v0.59 read_system_locale」，用计算器算 59*5 并读回结果", "295"),
            ("在记事本写「V59Run2」，在Edge搜「VeriPane 54 primitives」，用计算器算 620+280 并读回结果", "900"),
            ("在记事本写「V59Run3」，在Edge搜「VeriPane fast trace report」，用计算器算 870-370 并读回结果", "500"),
            ("在记事本写「V59Run4」，在Edge搜「VeriPane locale sentinel」，用计算器算 960/12 并读回结果", "80"),
            ("在记事本写「V59Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 59+41 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (
                exp_calc in str(calc_sub.get("readback", ""))
            )
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])

        await runtime.shutdown()
        await asyncio.sleep(0.25)
        edge_after = _count_proc_windows("msedge.exe")
        warm_edge_closed = edge_after <= edge_before

        t3_ok = bool(
            estop_r.get("status") == "blocked_by_emergency_stop"
            and remote_reset.get("status") == "denied_remote_reset"
            and local_reset.get("ok") is True
            and pass_cnt == 5
            and prompt_delta == 0
            and warm_edge_closed
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_system_locale_status": estop_r.get("status"),
            "remote_safety_reset_status": remote_reset.get("status"),
            "local_safety_reset_ok": local_reset.get("ok"),
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }

        report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for pname in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", pname], capture_output=True)


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)

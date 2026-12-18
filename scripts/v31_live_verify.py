"""Live desktop verification suite for VeriPane v0.31.0 (Round 29) on 山海天.

Verifies on real Windows 11 desktop:
1. 26th Zero-Coordinate Primitive `invoke_control` on real Windows 11 Calculator (`CalculatorApp.exe`):
   - Drives 7 × 8 = 56 purely via COM UIA `IUIAutomationInvokePattern` (`num7Button` -> `multiplyButton`
     -> `num8Button` -> `equalButton`) while asserting physical Win32 `GetCursorPos` moved **0 px**!
   - Verifies live readback equals `56` via `read_control_state(automation_id="CalculatorResults")`.
   - Verifies live Tier-2 Gatekeeper block on `invoke_control(target="永久删除")` (`confirmation_required`).
   - Verifies live `read_only_mode` block when One-Time Auth is revoked (`status == "read_only_mode"`).
   - Verifies live `EMERGENCY_STOP` block + remote `safety_reset` permanent deny.
2. Reproducible benchmark of optimized `render_audit_replay_html` (400×10), `render_trace_html` (120×30),
   and copy-on-write `_sanitize_for_trace` (400×10) vs v0.30.0 BEFORE baselines.
3. 5-run warm 3-app readback regression (`notepad.exe` + `msedge.exe` + `CalculatorApp.exe`) under One-Time Auth
   with `0` extra popups and `warm_edge_closed_after_shutdown: true`.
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
from veripane_brain.trace_report import _sanitize_for_trace, render_trace_html  # noqa: E402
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


def _bench_reports() -> dict[str, Any]:
    audit_entries = [
        {
            "timestamp": f"2026-12-19T00:00:{i%60:02d}Z",
            "event_type": "perform_actions" if i % 5 else "one_time_auth",
            "tool": "desktop_perform_actions" if i % 5 else "local_grant_one_time_auth",
            "session_id": f"ota-{i%10}",
            "auth_tier": "tier0_default_open",
            "verdict": "allow" if i % 7 else "denied",
            "ok": bool(i % 7),
            "duration_ms": float((i % 25) * 4.2 + 1.5),
            "details": {
                "step": i,
                "action": {"kind": "click_text", "target": f"Button {i}", "timeout_ms": 1500},
                "meta": {"window": "Untitled - Notepad", "process": "notepad.exe", "coords": [100, 200, 300, 240]},
                "notes": ["ok", "verified", f"tag_{i}"],
            },
        }
        for i in range(400)
    ]
    trace_res = {
        "ok": True,
        "status": "completed",
        "version": "0.31.0",
        "duration_ms": 2450.5,
        "requested_count": 120,
        "executed_count": 120,
        "blocked_count": 0,
        "skipped_count": 0,
        "results": [
            {
                "step": i + 1,
                "action": {"kind": "read_control_state", "target": f"Field {i}", "timeout_ms": 1000},
                "ok": True,
                "dry_run": False,
                "tier": "tier0_default_open",
                "message": f"Read control Field {i} successfully",
                "control_state_result": {
                    "ok": True,
                    "status": "read",
                    "matched_name": f"Field {i}",
                    "control_type": "Edit",
                    "value": f"value_{i}",
                    "elapsed_ms": float((i % 15) * 1.3 + 2.0),
                },
            }
            for i in range(120)
        ],
    }

    render_audit_replay_html(audit_entries[:10])
    render_trace_html("Warmup", trace_res, live=True)

    a_times, t_times, s_times = [], [], []
    html_a = ""
    html_t = ""
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(10):
            html_a = render_audit_replay_html(audit_entries)
        a_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(30):
            html_t = render_trace_html("Benchmark Playbook", trace_res, live=True)
        t_times.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(10):
            for e in audit_entries:
                _sanitize_for_trace(e)
        s_times.append((time.perf_counter() - t0) * 1000.0)

    a_times.sort()
    t_times.sort()
    s_times.sort()
    passed = bool(a_times[1] < 85.0 and t_times[1] < 60.0 and len(html_a) < 460000)
    return {
        "passed": passed,
        "audit_replay_400x10_ms": round(a_times[1], 3),
        "audit_replay_bytes": len(html_a),
        "audit_replay_speedup_vs_v030": round(160.758 / a_times[1], 2),
        "audit_replay_bytes_saved_pct": round((1.0 - len(html_a) / 603470.0) * 100.0, 1),
        "trace_report_120x30_ms": round(t_times[1], 3),
        "trace_report_bytes": len(html_t),
        "trace_report_speedup_vs_v030": round(99.625 / t_times[1], 2),
        "trace_report_bytes_saved_pct": round((1.0 - len(html_t) / 146906.0) * 100.0, 1),
        "sanitize_400x10_ms": round(s_times[1], 3),
        "sanitize_speedup_vs_v030": round(19.684 / s_times[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v31_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    consent_allow = {"val": True}

    async def _local_consent(_req: Any) -> ConsentResult:
        if consent_allow["val"]:
            return ConsentResult(
                approved=True,
                status="approved",
                reason="v31 live verification local grant",
                selected_scope="all",
                selected_duration="session",
                dialog_shown=False,
            )
        return ConsentResult(
            approved=False,
            status="denied",
            reason="v31 read_only_mode probe",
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
        consent_handler=_local_consent,
    )

    report: dict[str, Any] = {
        "host": os.environ.get("COMPUTERNAME", "unknown"),
        "version": "0.31.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v31-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Cursor `invoke_control` on Windows 11 Calculator
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "calculator", "reuse_existing": True, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "等于", "timeout_ms": 5000},
                {"kind": "hotkey", "keys": ["escape"]},
                {"kind": "wait", "ms": 150},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"Calculator launch failed: {launch_r}"

        pos_before = _get_cursor_pos()
        t_calc0 = time.perf_counter()
        calc_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "invoke_control", "automation_id": "num7Button", "control_type": "Button"},
                {"kind": "invoke_control", "automation_id": "multiplyButton", "control_type": "Button"},
                {"kind": "invoke_control", "automation_id": "num8Button", "control_type": "Button"},
                {"kind": "invoke_control", "automation_id": "equalButton", "control_type": "Button"},
                {"kind": "wait", "ms": 80},
                {"kind": "read_control_state", "automation_id": "CalculatorResults"},
            ],
            verify_after=False,
        )
        calc_ms = round((time.perf_counter() - t_calc0) * 1000.0, 2)
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        step_res = calc_r.get("results") or []
        invoke_steps = [s.get("invoke_result") or {} for s in step_res[:4]]
        all_invoked = (
            calc_r.get("ok") is True
            and len(invoke_steps) == 4
            and all(
                ir.get("status") == "invoked"
                and ir.get("pattern_used") == "InvokePattern"
                and ir.get("cursor_moved") is False
                for ir in invoke_steps
            )
        )
        read_state = (
            (step_res[5].get("control_state_result") or {}).get("control_state") or {}
            if len(step_res) >= 6
            else {}
        )
        calc_display = str(read_state.get("name") or read_state.get("value") or "")
        calc_correct = "56" in calc_display

        # Also test visible-label `target` matching (Clear button)
        clr_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "invoke_control", "target": "clearButton", "control_type": "Button"}],
            verify_after=False,
        )

        # Tier-2 Gatekeeper live danger block on `invoke_control(target="永久删除")`
        # Use local danger denial so no interactive popup blocks unattended verification
        consent_allow["val"] = False
        danger_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "invoke_control", "target": "永久删除"}],
            verify_after=False,
        )
        danger_blocked = (danger_r.get("ok") is False) and (
            danger_r.get("status") in ("confirmation_required", "denied")
        )

        # Revoke One-Time Auth -> `invoke_control` MUST be blocked under `read_only_mode`!
        runtime.auth.revoke_one_time(reason="v31_readonly_probe")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "invoke_control", "automation_id": "num1Button"}],
            verify_after=False,
        )
        ro_blocked = (ro_r.get("ok") is False) and (ro_r.get("status") == "read_only_mode")

        # Re-grant write auth for cleanup & Test 3
        consent_allow["val"] = True
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v31-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            all_invoked
            and cursor_moved_px == 0
            and calc_correct
            and bool(clr_r.get("ok"))
            and danger_blocked
            and ro_blocked
        )
        report["tests"]["invoke_control_zero_cursor_live"] = {
            "passed": t1_ok,
            "calc_4_invokes_plus_read_ms": calc_ms,
            "cursor_before": list(pos_before),
            "cursor_after": list(pos_after),
            "cursor_moved_px": cursor_moved_px,
            "calc_display": calc_display,
            "calc_correct_56": calc_correct,
            "patterns_used": [ir.get("pattern_used") for ir in invoke_steps],
            "matched_names": [ir.get("matched_name") for ir in invoke_steps],
            "clear_ok": bool(clr_r.get("ok")),
            "danger_blocked_status": danger_r.get("status"),
            "read_only_blocked_status": ro_r.get("status"),
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized HTML Report Renderer Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_trace_and_audit_html_reports"] = _bench_reports()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_ic = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "invoke_control", "automation_id": "num1Button"}],
            verify_after=False,
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v31_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V31Run1」，在Edge搜「VeriPane v0.31 invoke_control」，用计算器算 7*8 并读回结果", "56"),
            ("在记事本写「V31Run2」，在Edge搜「zero cursor hijack UIA」，用计算器算 19*5 并读回结果", "95"),
            ("在记事本写「V31Run3」，在Edge搜「VeriPane 26 primitives」，用计算器算 450-125 并读回结果", "325"),
            ("在记事本写「V31Run4」，在Edge搜「VeriPane fast HTML trace」，用计算器算 720/8 并读回结果", "90"),
            ("在记事本写「V31Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 64+36 并读回结果", "100"),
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
        t3_ok = bool(
            es_ic["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_invoke_status": es_ic["status"],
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

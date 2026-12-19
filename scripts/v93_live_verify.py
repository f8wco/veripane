"""Live desktop verification suite for VeriPane v0.93.0 (Round 91 — 88 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 88th Zero-Coordinate Primitive `read_windows_event_log_and_reliability_posture`:
   - Queries live Windows Event Log (`EventLog`) & WER (`WerSvc`) service states via pre-bound
     Microsoft-signed `advapi32.dll` SCM plus non-elevated HKLM/HKCU `winreg` WER modal crash-dialog
     suppression (`DontShowUI`), kernel CrashControl dump mode & `AutoReboot`, Application/System
     log channel size quotas (MiB), and unexpected dirty-shutdown telemetry — zero elevation,
     zero screenshots, zero cursor movement, strictly zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_event_log_and_reliability_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Lossless `PreActionGatekeeper` unrolled `PyUnicode_Find` + `isascii()` prefilter benchmark
   vs exact measured `v0.92.0` BEFORE baselines (`1.07×–4.42×`) + warm raw
   `read_win32_windows_event_log_and_reliability_posture()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_event_log_and_reliability_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import gc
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

from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.protocol import (  # noqa: E402
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    TypeTextAction,
)
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_event_log_and_reliability_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_gatekeeper_prefilters() -> dict[str, Any]:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_np = ForegroundWindowInfo(hwnd=100, pid=200, process_name="notepad.exe", window_title="Untitled - Notepad")
    fg_vp = ForegroundWindowInfo(hwnd=101, pid=201, process_name="msedge.exe", window_title="VeriPane - GitHub - Microsoft Edge")
    fg_gh = ForegroundWindowInfo(hwnd=102, pid=202, process_name="msedge.exe", window_title="GitHub - Repositories - Microsoft Edge")
    act_click = ClickAction(x=500, y=500)
    act_type = TypeTextAction(text="Hello VeriPane automation test string 12345")
    act_hk = HotkeyAction(keys=["ctrl", "s"])

    # Exact measured v0.92.0 BEFORE baselines on 山海天 (5,000 calls median)
    cases = [
        ("never_touch_notepad_ro", 6.286, 5.6, lambda: gk._check_never_touch(action=act_click, foreground=fg_np, matched_uia=None, target_text="", screen_uia=None)),
        ("never_touch_edge_veripane", 26.428, 8.0, lambda: gk._check_never_touch(action=act_click, foreground=fg_vp, matched_uia=None, target_text="Search", screen_uia=None)),
        ("never_touch_edge_github", 7.795, 7.2, lambda: gk._check_never_touch(action=act_click, foreground=fg_gh, matched_uia=None, target_text="Search", screen_uia=None)),
        ("eval_click_notepad", 11.236, 10.5, lambda: gk.evaluate(action=act_click, foreground=fg_np, target_text="File")),
        ("eval_click_edge_pay", 49.036, 25.0, lambda: gk.evaluate(action=act_click, foreground=fg_vp, target_text="确认支付")),
        ("eval_type_notepad", 14.065, 12.0, lambda: gk.evaluate(action=act_type, foreground=fg_np, target_text="Editor")),
        ("eval_hotkey_ctrl_s", 12.444, 8.2, lambda: gk.evaluate(action=act_hk, foreground=fg_np)),
    ]
    out: dict[str, Any] = {}
    all_ok = True
    for name, before_ms, cap_ms, fn in cases:
        for _ in range(100):
            fn()
        ts = []
        for _ in range(7):
            gc.collect()
            t0 = time.perf_counter()
            for _ in range(5000):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        after_ms = ts[3]
        out[f"{name}_5k_ms"] = round(after_ms, 3)
        out[f"{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_ok = False

    sample_raw = read_win32_windows_event_log_and_reliability_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_event_log_and_reliability_posture()
        assert isinstance(res_raw, dict)
    out["raw_event_log_reliability_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = bool(all_ok)
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v93_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v93 live verification local grant",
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
        "version": "0.93.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v93-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 88th Primitive `read_windows_event_log_and_reliability_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_event_log_and_reliability_posture",
                    "expect_eventlog_running": True,
                    "expect_event_logging_healthy": True,
                }
            ],
            verify_after=False,
        )
        ev1 = ((r1.get("results") or [{}])[0]).get("event_log_reliability_result") or {}

        runtime.auth.revoke_one_time(reason="v93_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_event_log_and_reliability_posture"}],
            verify_after=False,
        )
        ro_ev = ((ro_r.get("results") or [{}])[0]).get("event_log_reliability_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v93-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ev1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("dumpfile", "minidumpdir", "c:\\", "eventdata", "username", "password")
        )
        t1_ok = bool(
            r1.get("ok")
            and ev1.get("ok")
            and ro_r.get("ok")
            and ro_ev.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and ev1.get("eventlog_service_state") == "running"
            and ev1.get("event_logging_healthy") is True
            and len(_SEMANTIC_PARSERS) >= 88
        )
        report["tests"]["read_windows_event_log_and_reliability_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ev1.get("elapsed_ms") or 0.0), 2),
            "eventlog_service_state": ev1.get("eventlog_service_state"),
            "eventlog_start_type": ev1.get("eventlog_start_type"),
            "wer_service_state": ev1.get("wer_service_state"),
            "wer_start_type": ev1.get("wer_start_type"),
            "wer_disabled": ev1.get("wer_disabled"),
            "wer_dont_show_ui": ev1.get("wer_dont_show_ui"),
            "wer_local_dumps_configured": ev1.get("wer_local_dumps_configured"),
            "crash_dump_mode": ev1.get("crash_dump_mode"),
            "crash_auto_reboot_enabled": ev1.get("crash_auto_reboot_enabled"),
            "application_log_max_mb": ev1.get("application_log_max_mb"),
            "system_log_max_mb": ev1.get("system_log_max_mb"),
            "dirty_shutdown_flag": ev1.get("dirty_shutdown_flag"),
            "event_logging_healthy": ev1.get("event_logging_healthy"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ev.get("ok")),
            "readonly_ms": round(float(ro_ev.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized PreActionGatekeeper Prefilters Benchmark
        # ------------------------------------------------------------------
        report["tests"]["gatekeeper_unrolled_prefilters_speed"] = _bench_gatekeeper_prefilters()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_event_log_and_reliability_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v93_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V93Run1」，在Edge搜「VeriPane v0.93 Round 91」，用计算器算 93*5 并读回结果", "465"),
            ("在记事本写「V93Run2」，在Edge搜「VeriPane read_windows_event_log_and_reliability_posture」，用计算器算 500+5 并读回结果", "505"),
            ("在记事本写「V93Run3」，在Edge搜「VeriPane 88 primitives gatekeeper 4.4x」，用计算器算 910+20 并读回结果", "930"),
            ("在记事本写「V93Run4」，在Edge搜「VeriPane EventLog WER CrashControl」，用计算器算 1395/15 并读回结果", "93"),
            ("在记事本写「V93Run5」，在Edge搜「VeriPane zero false negatives」，用计算器算 88+12 并读回结果", "100"),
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
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


def main() -> int:
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

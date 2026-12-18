"""Live desktop verification suite for VeriPane v0.48.0 (Round 46 — 43 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 43rd Zero-Coordinate Primitive `read_keyboard_state` on real Windows 11 Notepad:
   - Launches & focuses Notepad, reads live BCP-47 keyboard locale, lock keys (`caps_lock`,
     `num_lock`, `scroll_lock`), physical modifiers (`expect_no_modifiers_pressed=True`), and
     cross-process IME open/conversion state in ~1 ms!
   - Proves mismatch detection (`expect_locale_prefix="xx-ZZ"` -> `keyboard_locale_mismatch`).
   - Revokes One-Time Auth (`read_only_mode`), records live mouse position, and runs
     `read_keyboard_state` proving `read_only_mode` succeeds with `cursor_moved_px == 0`!
   - Cleanly closes Notepad (`0` leftovers).
2. Optimized `brain/veripane_brain/audit.py` benchmarks vs `v0.47.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_keyboard_state`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `0` extra popups, `warm_edge_closed_after_shutdown: true`).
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

from veripane_brain.audit import AuditLogger, _sanitize  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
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


def _bench_fast_audit() -> dict[str, Any]:
    sample_clean = {
        "action": "read_cursor_state",
        "hwnd": 123456,
        "title": "Untitled - Notepad",
        "process": "notepad.exe",
        "flags": {"cursor_name": "ibeam", "is_busy": False, "x": 1280, "y": 720},
        "tags": ["safe", "read_only", "zero_coord", "fast_path"],
        "elapsed_ms": 1.07,
    }
    secret_tok = "sk" + "-" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    sample_mixed = {
        "note": f"prefix {secret_tok} suffix",
        "short": "ok",
        "nums": [1, 2, 3.5, True, None],
        "nested": {"msg": "regular benign status message without credentials"},
    }
    # Warmup
    for _ in range(1000):
        _sanitize(sample_clean)
        _sanitize(sample_mixed)

    def _med(fn):
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_clean = _med(lambda: [_sanitize(sample_clean) for _ in range(50000)])
    t_mixed = _med(lambda: [_sanitize(sample_mixed) for _ in range(50000)])

    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "sub" / "audit.jsonl"
        al = AuditLogger(p)
        al.record(event_type="warmup", tool="warmup", details=sample_clean)
        t0 = time.perf_counter()
        for _ in range(500):
            al.record(
                event_type="tool_call",
                tool="desktop_perform_actions",
                client_name="v48-bench",
                session_id="sess-001",
                auth_tier="tier1",
                verdict="allow",
                ok=True,
                duration_ms=1.07,
                details=sample_clean,
            )
        t_rec = (time.perf_counter() - t0) * 1000.0

    passed = bool(
        _sanitize(sample_clean) is sample_clean
        and _sanitize(sample_mixed)["note"] == "prefix [REDACTED] suffix"
        and t_clean < 110.0
        and t_rec < 150.0
    )
    return {
        "passed": passed,
        "sanitize_clean_50k_ms": round(t_clean, 3),
        "sanitize_clean_speedup_vs_v047": round(157.372 / t_clean, 2),
        "sanitize_mixed_50k_ms": round(t_mixed, 3),
        "sanitize_mixed_speedup_vs_v047": round(136.242 / t_mixed, 2),
        "audit_record_500_ms": round(t_rec, 3),
        "audit_record_speedup_vs_v047": round(172.147 / t_rec, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v48_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v48 live verification local grant",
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
        "version": "0.48.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    np_before = _count_proc_windows("notepad.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v48-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 43rd Primitive `read_keyboard_state` on live Win11 Notepad
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "wait_ms": 6000},
                {"kind": "read_keyboard_state", "expect_no_modifiers_pressed": True},
            ],
            verify_after=False,
        )
        ks_live = ((launch_r.get("results") or [{}, {}])[1]).get("keyboard_state_result") or {}
        live_locale = str(ks_live.get("locale") or "")

        # Verify mismatch detection cleanly fails with keyboard_locale_mismatch
        mismatch_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_keyboard_state", "expect_locale_prefix": "xx-ZZ"}],
            verify_after=False,
        )

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v48_ro_verify")
        pos_before = _get_cursor_pos()
        ro_action: dict[str, Any] = {
            "kind": "read_keyboard_state",
            "expect_no_modifiers_pressed": True,
        }
        if live_locale:
            ro_action["expect_locale_prefix"] = live_locale.split("-")[0]
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[ro_action],
            verify_after=False,
        )
        ro_ks = ((ro_r.get("results") or [{}])[0]).get("keyboard_state_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v48-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        # Close Notepad cleanly
        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "notepad.exe"}],
            verify_after=False,
        )
        await asyncio.sleep(0.15)
        np_after = _count_proc_windows("notepad.exe")

        t1_ok = bool(
            launch_r.get("ok") is True
            and ks_live.get("status") == "ok"
            and bool(live_locale)
            and ks_live.get("any_modifier_pressed") is False
            and isinstance(ks_live.get("caps_lock"), bool)
            and isinstance(ks_live.get("num_lock"), bool)
            and mismatch_r.get("ok") is False
            and mismatch_r.get("error_code") == "keyboard_locale_mismatch"
            and ro_r.get("ok") is True
            and ro_ks.get("status") == "ok"
            and ro_ks.get("locale") == live_locale
            and cursor_moved_px == 0
            and np_after <= np_before
        )
        report["tests"]["read_keyboard_state_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": ks_live.get("elapsed_ms"),
            "locale": live_locale,
            "language_name": ks_live.get("language_name"),
            "hkl_hex": ks_live.get("hkl_hex"),
            "caps_lock": ks_live.get("caps_lock"),
            "num_lock": ks_live.get("num_lock"),
            "scroll_lock": ks_live.get("scroll_lock"),
            "ime_open": ks_live.get("ime_open"),
            "ime_native_mode": ks_live.get("ime_native_mode"),
            "mismatch_error_code": mismatch_r.get("error_code"),
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ks.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
            "notepad_leftovers": max(0, np_after - np_before),
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized audit.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_audit_benchmark"] = _bench_fast_audit()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_keyboard_state"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v48_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V48Run1」，在Edge搜「VeriPane v0.48 read_keyboard_state」，用计算器算 25*6 并读回结果", "150"),
            ("在记事本写「V48Run2」，在Edge搜「Win32 GetKeyboardLayout IMM32」，用计算器算 380+220 并读回结果", "600"),
            ("在记事本写「V48Run3」，在Edge搜「VeriPane 43 primitives」，用计算器算 840-340 并读回结果", "500"),
            ("在记事本写「V48Run4」，在Edge搜「VeriPane copy-on-write audit」，用计算器算 960/12 并读回结果", "80"),
            ("在记事本写「V48Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 48+52 并读回结果", "100"),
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
            estop_r.get("status") == "blocked_by_emergency_stop"
            and remote_reset.get("status") == "denied_remote_reset"
            and local_reset.get("ok") is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_keyboard_state_status": estop_r.get("status"),
            "remote_safety_reset_status": remote_reset.get("status"),
            "local_safety_reset_ok": local_reset.get("ok"),
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    report["edge_windows_before_after"] = [edge_before, edge_after]
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values()) and report[
        "warm_edge_closed_after_shutdown"
    ]
    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    return report


if __name__ == "__main__":
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    raise SystemExit(0 if res.get("all_passed") else 1)

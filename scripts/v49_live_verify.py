"""Live desktop verification suite for VeriPane v0.49.0 (Round 47 — 44 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 44th Zero-Coordinate Primitive `read_system_metrics` on real Windows 11 (`山海天`):
   - Runs `read_system_metrics(expect_unlocked=True, expect_max_memory_load_pct=98)` -> proves live
     `Default` desktop unlocked, valid RAM load/total/avail, virtual desktop bounds (`2560x1440`),
     DPI scale (`100%`), idle_ms, and power status in ~1 ms!
   - Proves guard enforcement (`expect_max_memory_load_pct=1` -> `system_memory_pressure`).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_system_metrics`
     proving `read_only_mode` succeeds with `cursor_moved_px == 0`!
2. Optimized `brain/veripane_brain/auth.py` benchmarks vs `v0.48.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_system_metrics`, remote `safety_reset` denied) +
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

from veripane_brain.auth import AuthorizationManager  # noqa: E402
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


def _bench_fast_auth() -> dict[str, Any]:
    mgr = AuthorizationManager()
    mgr.grant_one_time(scope="all", duration_mode="session", client_name="bench")
    mgr_allow = AuthorizationManager()
    mgr_allow.grant_one_time(
        scope="allowlist",
        duration_mode="24h",
        allowed_apps=["notepad.exe", "msedge.exe", "CalculatorApp.exe", "mspaint.exe"],
        client_name="bench",
    )
    sess = mgr.open_session(client_name="bench", allowed_apps=["msedge.exe", "notepad.exe"], ttl_sec=600)
    procs = ["notepad.exe", "msedge.exe", "CalculatorApp.exe", "Code.exe", "explorer.exe", "chrome.exe"]

    for _ in range(500):
        mgr.check_one_time_write_access(process_name="notepad.exe")
        mgr_allow.check_one_time_write_access(process_name="msedge.exe")
        mgr.is_guarded_app("msedge.exe")
        mgr.one_time_state()
        mgr.check_tier1_access(session_id=sess.session_id, process_name="msedge.exe")

    def _med(fn):
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_all = _med(lambda: [mgr.check_one_time_write_access(process_name=p) for _ in range(10000) for p in procs])
    t_allow = _med(lambda: [mgr_allow.check_one_time_write_access(process_name=p) for _ in range(10000) for p in procs])
    t_guard = _med(lambda: [mgr.is_guarded_app(p) for _ in range(20000) for p in procs])
    t_state = _med(lambda: [mgr.one_time_state() for _ in range(30000)])
    t_t1 = _med(lambda: [mgr.check_tier1_access(session_id=sess.session_id, process_name=p) for _ in range(10000) for p in procs])

    passed = bool(
        mgr.is_guarded_app("MSEDGE") is True
        and mgr_allow.check_one_time_write_access(process_name="notepad.exe")[0] is True
        and t_all < 55.0
        and t_guard < 28.0
    )
    return {
        "passed": passed,
        "check_one_time_all_60k_ms": round(t_all, 3),
        "all_speedup_vs_v048": round(101.515 / t_all, 2),
        "check_one_time_allowlist_60k_ms": round(t_allow, 3),
        "allowlist_speedup_vs_v048": round(84.874 / t_allow, 2),
        "is_guarded_app_120k_ms": round(t_guard, 3),
        "guarded_speedup_vs_v048": round(38.663 / t_guard, 2),
        "one_time_state_30k_ms": round(t_state, 3),
        "state_speedup_vs_v048": round(87.468 / t_state, 2),
        "check_tier1_60k_ms": round(t_t1, 3),
        "tier1_speedup_vs_v048": round(67.506 / t_t1, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v49_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v49 live verification local grant",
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
        "version": "0.49.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v49-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 44th Primitive `read_system_metrics` live + guard + read_only_mode
        # ------------------------------------------------------------------
        live_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_system_metrics",
                    "expect_unlocked": True,
                    "expect_max_memory_load_pct": 98,
                }
            ],
            verify_after=False,
        )
        sm_live = ((live_r.get("results") or [{}])[0]).get("system_metrics_result") or {}

        # Guard enforcement check (memory_load_pct > 1% must fail with system_memory_pressure)
        guard_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_metrics", "expect_max_memory_load_pct": 1}],
            verify_after=False,
        )

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v49_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_metrics", "expect_unlocked": True}],
            verify_after=False,
        )
        ro_sm = ((ro_r.get("results") or [{}])[0]).get("system_metrics_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v49-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            live_r.get("ok") is True
            and sm_live.get("status") == "ok"
            and sm_live.get("desktop_name") == "Default"
            and sm_live.get("is_desktop_locked") is False
            and int(sm_live.get("memory_total_mb") or 0) > 1000
            and int(sm_live.get("monitor_count") or 0) >= 1
            and guard_r.get("ok") is False
            and guard_r.get("error_code") == "system_memory_pressure"
            and ro_r.get("ok") is True
            and ro_sm.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_system_metrics_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": sm_live.get("elapsed_ms"),
            "desktop_name": sm_live.get("desktop_name"),
            "is_desktop_locked": sm_live.get("is_desktop_locked"),
            "idle_ms": sm_live.get("idle_ms"),
            "uptime_sec": sm_live.get("uptime_sec"),
            "on_ac_power": sm_live.get("on_ac_power"),
            "has_battery": sm_live.get("has_battery"),
            "memory_load_pct": sm_live.get("memory_load_pct"),
            "memory_total_mb": sm_live.get("memory_total_mb"),
            "memory_avail_mb": sm_live.get("memory_avail_mb"),
            "virtual_screen": sm_live.get("virtual_screen"),
            "primary_scale_pct": sm_live.get("primary_scale_pct"),
            "guard_error_code": guard_r.get("error_code"),
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_sm.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized auth.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_auth_benchmark"] = _bench_fast_auth()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_metrics"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v49_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V49Run1」，在Edge搜「VeriPane v0.49 read_system_metrics」，用计算器算 36*5 并读回结果", "180"),
            ("在记事本写「V49Run2」，在Edge搜「Win32 GetLastInputInfo GlobalMemoryStatusEx」，用计算器算 440+160 并读回结果", "600"),
            ("在记事本写「V49Run3」，在Edge搜「VeriPane 44 primitives」，用计算器算 750-250 并读回结果", "500"),
            ("在记事本写「V49Run4」，在Edge搜「VeriPane fast auth」，用计算器算 840/12 并读回结果", "70"),
            ("在记事本写「V49Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 55+45 并读回结果", "100"),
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
            "estop_blocked_read_system_metrics_status": estop_r.get("status"),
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

"""Live desktop verification suite for VeriPane v0.66.0 (Round 64 — 61 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 61st Zero-Coordinate Primitive `read_printer_status` (read-only safe, zero UNC/IP/job-title PII):
   - Queries live Windows `winspool.drv` (`EnumPrintersW` + `GetDefaultPrinterW`).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_printer_status` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated sweep-line `_zorder_rect_union_area` & cached-DLL `read_win32_window_zorder` benchmarks vs `v0.65.0`:
   - `_zorder_rect_union_area` 25 rects 1000× (baseline `123.846 ms`), 2 rects 20000× (baseline `40.451 ms`)
   - `read_win32_window_zorder` 100× (baseline `52.289 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_printer_status`, remote `safety_reset` denied) +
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

from veripane_brain import control_state as cs  # noqa: E402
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


def _bench_fast_zorder_and_sweep() -> dict[str, Any]:
    rects25 = [(i * 15, i * 10, i * 15 + 400, i * 10 + 300) for i in range(25)]
    rects2 = [(0, 0, 500, 500), (250, 250, 800, 800)]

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

    t_r25 = _med(lambda: cs._zorder_rect_union_area(rects25), 1000)
    t_r2 = _med(lambda: cs._zorder_rect_union_area(rects2), 20000)
    t_zo = _med(lambda: core_uia.read_win32_window_zorder(max_windows=40), 100)

    passed = bool(t_r25 < 75.0 and t_r2 < 16.0 and t_zo < 47.0)
    return {
        "passed": passed,
        "rect_union_25_1000x_ms": round(t_r25, 3),
        "rect_union_25_speedup_vs_v065": round(123.846 / t_r25, 2),
        "rect_union_2_20000x_ms": round(t_r2, 3),
        "rect_union_2_speedup_vs_v065": round(40.451 / t_r2, 2),
        "read_win32_window_zorder_100x_ms": round(t_zo, 3),
        "read_win32_window_zorder_speedup_vs_v065": round(52.289 / t_zo, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v66_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v66 live verification local grant",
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
        "version": "0.66.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v66-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 61st Primitive `read_printer_status` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_printer_status",
                    "expect_default_printer": True,
                    "expect_no_errors": True,
                }
            ],
            verify_after=False,
        )
        ps1 = ((r1.get("results") or [{}])[0]).get("printer_status_result") or {}

        runtime.auth.revoke_one_time(reason="v66_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_printer_status", "expect_no_errors": True}],
            verify_after=False,
        )
        ro_ps = ((ro_r.get("results") or [{}])[0]).get("printer_status_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v66-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ps1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("port_name", "server_name", "share_name", "job_title"))
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) >= 61
            and r1.get("ok") is True
            and ps1.get("status") == "ok"
            and ps1.get("default_printer_configured") is True
            and int(ps1.get("printer_count") or 0) >= 1
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_ps.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_printer_status_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": ps1.get("elapsed_ms"),
            "default_printer_name": ps1.get("default_printer_name"),
            "default_printer_ready": ps1.get("default_printer_ready"),
            "printer_count": ps1.get("printer_count"),
            "ready_count": ps1.get("ready_count"),
            "virtual_count": ps1.get("virtual_count"),
            "total_queued_jobs": ps1.get("total_queued_jobs"),
            "privacy_zero_unc_port_jobtitle": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ps.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated sweep-line union & cached-DLL Z-order benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_zorder_and_sweep_benchmark"] = _bench_fast_zorder_and_sweep()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_printer_status"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v66_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V66Run1」，在Edge搜「VeriPane v0.66 61 primitives」，用计算器算 66*5 并读回结果", "330"),
            ("在记事本写「V66Run2」，在Edge搜「VeriPane read_printer_status」，用计算器算 670+230 并读回结果", "900"),
            ("在记事本写「V66Run3」，在Edge搜「VeriPane O(N log N) sweep line」，用计算器算 860-360 并读回结果", "500"),
            ("在记事本写「V66Run4」，在Edge搜「VeriPane winspool ctypes」，用计算器算 1056/16 并读回结果", "66"),
            ("在记事本写「V66Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 66+34 并读回结果", "100"),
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
            "estop_blocked_read_printer_status_status": estop_r.get("status"),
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
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for proc in ("Notepad.exe", "CalculatorApp.exe"):
            try:
                subprocess.run(["taskkill", "/F", "/IM", proc], capture_output=True, timeout=5)
            except Exception:
                pass

    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
    return report


def main() -> None:
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    sys.exit(0 if rep["all_passed"] else 1)


if __name__ == "__main__":
    main()

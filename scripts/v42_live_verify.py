"""Live desktop verification suite for VeriPane v0.42.0 (Round 40 — 37 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 37th Zero-Coordinate Primitive `read_status_bar` on real Windows 11 `Notepad.exe`:
   - Step 1: Launch `Notepad.exe`, clear & type `"VeriPane V42 StatusBar"`, call
     `read_status_bar(require_non_empty=True, expect_contains="UTF-8")` -> asserts `status == "ok"`,
     `segment_count >= 4`, extracts real live status segments (`行 1，列 ...`, `... 个字符`, `Windows (CRLF)`, `UTF-8`)!
   - Step 2: Revoke One-Time Auth (`read_only_mode`) and call `read_status_bar(require_non_empty=True)` ->
     proves read-only mode succeeds (`allowed_in_read_only_mode == True`) with **`cursor_moved_px == 0`**!
   - Cleanly closes `Notepad.exe` (`0` leftovers).
2. Optimized `core_py/veripane_core_py/dpi.py` coordinate transform benchmarks vs `v0.41.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_status_bar`, remote `safety_reset` denied) +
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

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import (  # noqa: E402
    norm_box_to_monitor_local_px,
    norm_to_physical,
    physical_to_norm,
    physical_to_virtual_absolute,
    query_monitors,
)
from veripane_core_py.protocol import MonitorInfo, VirtualDesktopInfo  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_dpi() -> dict[str, Any]:
    mon = MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96, is_primary=True)
    vdesk = VirtualDesktopInfo(left=-1920, top=0, width=4480, height=1440)

    t_p2n, t_n2p, t_va, t_box = [], [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for i in range(100000):
            physical_to_norm(i % 2600 - 20, i % 1500 - 20, mon)
        t_p2n.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for i in range(100000):
            norm_to_physical(i % 1020 - 10, i % 1020 - 10, mon)
        t_n2p.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for i in range(100000):
            physical_to_virtual_absolute(i % 4500 - 1920, i % 1460, vdesk)
        t_va.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(50000):
            norm_box_to_monitor_local_px((100, 120, 820, 740), mon)
        t_box.append((time.perf_counter() - t0) * 1000.0)

    t_p2n.sort()
    t_n2p.sort()
    t_va.sort()
    t_box.sort()

    passed = bool(
        physical_to_norm(1280, 720, mon) == (500, 500)
        and norm_to_physical(500, 500, mon) == (1280, 720)
        and t_p2n[1] < 95.0
        and t_n2p[1] < 75.0
        and t_va[1] < 95.0
        and t_box[1] < 70.0
    )
    return {
        "passed": passed,
        "physical_to_norm_100k_ms": round(t_p2n[1], 3),
        "p2n_speedup_vs_v041": round(159.785 / t_p2n[1], 2),
        "norm_to_physical_100k_ms": round(t_n2p[1], 3),
        "n2p_speedup_vs_v041": round(112.630 / t_n2p[1], 2),
        "physical_to_virtual_abs_100k_ms": round(t_va[1], 3),
        "va_speedup_vs_v041": round(164.752 / t_va[1], 2),
        "norm_box_local_px_50k_ms": round(t_box[1], 3),
        "box_speedup_vs_v041": round(117.987 / t_box[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v42_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v42 live verification local grant",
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
        "version": "0.42.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v42-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_status_bar` on Windows 11 `Notepad.exe`
        # ------------------------------------------------------------------
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "reuse_existing": False, "wait_ms": 5000},
                {"kind": "focus_control", "control_type": "Document"},
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "hotkey", "keys": ["backspace"]},
                {"kind": "type_text", "text": "VeriPane V42 StatusBar"},
                {"kind": "wait", "ms": 80},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"Notepad setup failed: {launch_r}"

        pos_before = _get_cursor_pos()

        sb_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_status_bar", "require_non_empty": True, "expect_contains": "UTF-8"}],
            verify_after=False,
        )
        sb = ((sb_r.get("results") or [{}])[0]).get("status_bar_result") or {}

        # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_status_bar!
        runtime.auth.revoke_one_time(reason="v42_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_status_bar", "require_non_empty": True}],
            verify_after=False,
        )
        ro_sb = ((ro_r.get("results") or [{}])[0]).get("status_bar_result") or {}

        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v42-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        np_left = _count_proc_windows("Notepad.exe")

        t1_ok = bool(
            sb_r.get("ok") is True
            and sb.get("status") == "ok"
            and sb.get("found") is True
            and int(sb.get("segment_count") or 0) >= 4
            and "utf-8" in str(sb.get("joined_text") or "").lower()
            and ro_r.get("ok") is True
            and ro_sb.get("status") == "ok"
            and cursor_moved_px == 0
            and np_left == 0
        )
        report["tests"]["read_status_bar_live_and_readonly"] = {
            "passed": t1_ok,
            "status_bar_ms": sb.get("elapsed_ms"),
            "source_used": sb.get("source_used"),
            "segment_count": sb.get("segment_count"),
            "texts": sb.get("texts"),
            "joined_text": sb.get("joined_text"),
            "readonly_status_bar_ms": ro_sb.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_sb.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
            "notepad_leftover_windows": np_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `dpi.py` Coordinate Transform Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_dpi_coordinate_transforms"] = _bench_fast_dpi()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sb = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_status_bar"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v42_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V42Run1」，在Edge搜「VeriPane v0.42 read_status_bar」，用计算器算 14*5 并读回结果", "70"),
            ("在记事本写「V42Run2」，在Edge搜「COM UIA StatusBar 50017」，用计算器算 360+240 并读回结果", "600"),
            ("在记事本写「V42Run3」，在Edge搜「VeriPane 37 primitives」，用计算器算 820-320 并读回结果", "500"),
            ("在记事本写「V42Run4」，在Edge搜「VeriPane fast dpi.py」，用计算器算 540/6 并读回结果", "90"),
            ("在记事本写「V42Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 37+63 并读回结果", "100"),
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
            es_sb["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_status_bar_status": es_sb["status"],
            "remote_safety_reset_status": rem_rst["status"],
            "local_safety_reset_ok": loc_rst["ok"],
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


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

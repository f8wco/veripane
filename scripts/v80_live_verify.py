"""Live desktop verification suite for VeriPane v0.80.0 (Round 78 — 75-Primitive Milestone) on 山海天.

Verifies on real Windows 11 desktop:
1. 75th Zero-Coordinate Primitive Milestone `read_cpu_and_memory_load`:
   - Queries live Windows aggregate CPU %, physical RAM load & available GiB, commit charge,
     kernel paged/non-paged pools, handle/process/thread counts, and pressure_level via pure
     Microsoft-signed `kernel32.dll` (`GetSystemTimes` + `GlobalMemoryStatusEx` +
     `K32GetPerformanceInfo`) with zero screenshots and strict zero PII (no process names,
     command lines, file paths, or usernames).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_cpu_and_memory_load` -> proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for the mid 10 parsers in `control_state.py`
   (`read_scroll_position` through `read_network_state`) vs pre-Round-78 baselines on `山海天`
   using the exact same 10 payloads + warm raw `read_win32_cpu_and_memory_load()` timing.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_cpu_and_memory_load`, remote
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
    parse_read_cursor_state_spec,
    parse_read_keyboard_state_spec,
    parse_read_network_state_spec,
    parse_read_scroll_position_spec,
    parse_read_system_metrics_spec,
    parse_read_tray_icons_spec,
    parse_read_window_state_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_cpu_and_memory_load  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_10_mid_cs_parsers() -> dict[str, Any]:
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
        ("read_scroll_position", lambda: parse_read_scroll_position_spec({"kind": "read_scroll_position", "target": "Document", "require_scrollable": True}), 31.760, 23.0),
        ("read_cursor_state", lambda: parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_not_busy": True}), 12.632, 10.5),
        ("read_keyboard_state", lambda: parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_no_modifiers_pressed": True}), 19.004, 15.0),
        ("read_system_metrics", lambda: parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_unlocked": True, "expect_max_memory_load_pct": 90}), 15.083, 13.5),
        ("read_active_menu", lambda: parse_read_active_menu_spec({"kind": "read_active_menu", "require_open": False, "max_items": 40}), 16.058, 13.5),
        ("read_window_state", lambda: parse_read_window_state_spec({"kind": "read_window_state", "process_name": "notepad.exe", "expect_not_hung": True}), 24.647, 19.5),
        ("read_clipboard_meta", lambda: parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_has_format": "text"}), 18.540, 15.0),
        ("read_audio_state", lambda: parse_read_audio_state_spec({"kind": "read_audio_state", "include_capture": True}), 21.811, 17.5),
        ("read_tray_icons", lambda: parse_read_tray_icons_spec({"kind": "read_tray_icons", "category": "system_tray", "max_items": 30}), 25.691, 20.5),
        ("read_network_state", lambda: parse_read_network_state_spec({"kind": "read_network_state", "expect_online": True}), 14.631, 11.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_cpu_and_memory_load(sample_window_ms=0)
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_cpu_and_memory_load(sample_window_ms=0)
        assert isinstance(res_raw, dict)
    out["raw_cpu_memory_load_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v80_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v80 live verification local grant",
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
        "version": "0.80.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v80-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 75th Primitive Milestone `read_cpu_and_memory_load`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_cpu_and_memory_load",
                    "expect_max_memory_load_percent": 98,
                    "expect_min_available_ram_gib": 0.5,
                }
            ],
            verify_after=False,
        )
        cm1 = ((r1.get("results") or [{}])[0]).get("cpu_memory_load_result") or {}

        runtime.auth.revoke_one_time(reason="v80_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_cpu_and_memory_load"}],
            verify_after=False,
        )
        ro_cm = ((ro_r.get("results") or [{}])[0]).get("cpu_memory_load_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v80-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(cm1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("process_name", "cmdline", "command_line", "username", "c:\\users")
        )
        t1_ok = bool(
            r1.get("ok")
            and cm1.get("ok")
            and ro_r.get("ok")
            and ro_cm.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and float(cm1.get("total_ram_gib") or 0.0) > 1.0
            and int(cm1.get("system_process_count") or 0) > 10
            and str(cm1.get("pressure_level") or "") in ("normal", "elevated", "high")
        )
        report["tests"]["read_cpu_and_memory_load_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(cm1.get("elapsed_ms") or 0.0), 2),
            "cpu_usage_percent": cm1.get("cpu_usage_percent"),
            "memory_load_percent": cm1.get("memory_load_percent"),
            "total_ram_gib": cm1.get("total_ram_gib"),
            "available_ram_gib": cm1.get("available_ram_gib"),
            "commit_used_gib": cm1.get("commit_used_gib"),
            "commit_limit_gib": cm1.get("commit_limit_gib"),
            "commit_load_percent": cm1.get("commit_load_percent"),
            "kernel_paged_mb": cm1.get("kernel_paged_mb"),
            "kernel_nonpaged_mb": cm1.get("kernel_nonpaged_mb"),
            "system_handle_count": cm1.get("system_handle_count"),
            "system_process_count": cm1.get("system_process_count"),
            "system_thread_count": cm1.get("system_thread_count"),
            "pressure_level": cm1.get("pressure_level"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_cm.get("ok")),
            "readonly_ms": round(float(ro_cm.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Mid 10 Control-State Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_10_mid_cs_parsers_benchmarks"] = _bench_fast_10_mid_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_cpu_and_memory_load"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v80_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V80Run1」，在Edge搜「VeriPane v0.80 Milestone」，用计算器算 80*5 并读回结果", "400"),
            ("在记事本写「V80Run2」，在Edge搜「VeriPane read_cpu_and_memory_load」，用计算器算 800+200 并读回结果", "1000"),
            ("在记事本写「V80Run3」，在Edge搜「VeriPane GetSystemTimes」，用计算器算 950-150 并读回结果", "800"),
            ("在记事本写「V80Run4」，在Edge搜「VeriPane 75 primitives」，用计算器算 1200/15 并读回结果", "80"),
            ("在记事本写「V80Run5」，在Edge搜「VeriPane fast mid cs parsers」，用计算器算 75+25 并读回结果", "100"),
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

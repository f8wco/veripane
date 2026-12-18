"""Live desktop verification suite for VeriPane v0.67.0 (Round 65 — 62 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 62nd Zero-Coordinate Primitive `read_accessibility_settings` (sub-1ms, read-only safe, zero PII):
   - Queries live Windows `user32.dll` (`SystemParametersInfoW`) + `winreg`.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_accessibility_settings` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated single-call TLS `read_win32_network_state` & pre-bound lowest-set-bit `read_win32_disk_space` vs `v0.66.0`:
   - `read_win32_network_state` 100× (baseline `114.892 ms`)
   - `read_win32_disk_space` 200× (baseline `25.898 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_accessibility_settings`, remote `safety_reset` denied) +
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


def _bench_fast_net_disk() -> dict[str, Any]:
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

    t_net = _med(core_uia.read_win32_network_state, 100)
    t_dsk = _med(core_uia.read_win32_disk_space, 200)

    passed = bool(t_net < 82.0 and t_dsk < 20.0)
    return {
        "passed": passed,
        "read_win32_network_state_100x_ms": round(t_net, 3),
        "read_win32_network_state_speedup_vs_v066": round(114.892 / t_net, 2),
        "read_win32_disk_space_200x_ms": round(t_dsk, 3),
        "read_win32_disk_space_speedup_vs_v066": round(25.898 / t_dsk, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v67_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v67 live verification local grant",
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
        "version": "0.67.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v67-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 62nd Primitive `read_accessibility_settings` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_accessibility_settings",
                    "expect_min_text_scale_percent": 100,
                }
            ],
            verify_after=False,
        )
        ac1 = ((r1.get("results") or [{}])[0]).get("accessibility_settings_result") or {}

        runtime.auth.revoke_one_time(reason="v67_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_accessibility_settings"}],
            verify_after=False,
        )
        ro_ac = ((ro_r.get("results") or [{}])[0]).get("accessibility_settings_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v67-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ac1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("username", "scheme_path", "screen_text"))
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) >= 62
            and r1.get("ok") is True
            and ac1.get("status") == "ok"
            and 100 <= int(ac1.get("text_scale_percent") or 0) <= 225
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_ac.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_accessibility_settings_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": ac1.get("elapsed_ms"),
            "text_scale_percent": ac1.get("text_scale_percent"),
            "high_contrast_active": ac1.get("high_contrast_active"),
            "screen_reader_active": ac1.get("screen_reader_active"),
            "sticky_keys_enabled": ac1.get("sticky_keys_enabled"),
            "filter_keys_enabled": ac1.get("filter_keys_enabled"),
            "keyboard_assist_active": ac1.get("keyboard_assist_active"),
            "cursor_size_level": ac1.get("cursor_size_level"),
            "caret_width_px": ac1.get("caret_width_px"),
            "magnifier_running": ac1.get("magnifier_running"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ac.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated network & disk telemetry benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_net_disk_benchmark"] = _bench_fast_net_disk()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_accessibility_settings"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v67_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V67Run1」，在Edge搜「VeriPane v0.67 62 primitives」，用计算器算 67*5 并读回结果", "335"),
            ("在记事本写「V67Run2」，在Edge搜「VeriPane read_accessibility_settings」，用计算器算 680+220 并读回结果", "900"),
            ("在记事本写「V67Run3」，在Edge搜「VeriPane single-call GetIfTable」，用计算器算 850-350 并读回结果", "500"),
            ("在记事本写「V67Run4」，在Edge搜「VeriPane TextScaleFactor」，用计算器算 1072/16 并读回结果", "67"),
            ("在记事本写「V67Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 67+33 并读回结果", "100"),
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
            "estop_blocked_read_accessibility_status": estop_r.get("status"),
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

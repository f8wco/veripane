"""Live desktop verification suite for VeriPane v0.70.0 (Round 68 — 65 Zero-Coordinate Primitives Milestone!) on 山海天.

Verifies on real Windows 11 desktop:
1. 65th Zero-Coordinate Primitive Milestone `read_os_and_hardware_profile`:
   - Queries live `ntdll.RtlGetVersion`, `kernel32` (`GetNativeSystemInfo`, `GetFirmwareType`,
     `GetPhysicallyInstalledSystemMemory`), `user32` (`SM_CLEANBOOT`), and `winreg` (Smart App Control + RebootPending).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_os_and_hardware_profile` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`** and zero PII!
2. Accelerated pre-bound DLL + TLS telemetry benchmarks vs `v0.69.0` baselines (200× each):
   - `read_win32_system_metrics` (baseline `20.288 ms`)
   - `read_win32_power_profile` (baseline `26.082 ms`)
   - `read_win32_display_theme` (baseline `28.466 ms`)
   - `read_win32_accessibility_settings` (baseline `16.356 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_os_and_hardware_profile`, remote `safety_reset` denied) +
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


def _bench_fast_4_telemetry() -> dict[str, Any]:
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

    t_sm = _med(core_uia.read_win32_system_metrics, 200)
    t_pw = _med(core_uia.read_win32_power_profile, 200)
    t_th = _med(core_uia.read_win32_display_theme, 200)
    t_ac = _med(core_uia.read_win32_accessibility_settings, 200)

    passed = bool(t_sm < 8.0 and t_pw < 19.0 and t_th < 22.0 and t_ac < 13.0)
    return {
        "passed": passed,
        "read_win32_system_metrics_200x_ms": round(t_sm, 3),
        "read_win32_system_metrics_speedup_vs_v069": round(20.288 / t_sm, 2),
        "read_win32_power_profile_200x_ms": round(t_pw, 3),
        "read_win32_power_profile_speedup_vs_v069": round(26.082 / t_pw, 2),
        "read_win32_display_theme_200x_ms": round(t_th, 3),
        "read_win32_display_theme_speedup_vs_v069": round(28.466 / t_th, 2),
        "read_win32_accessibility_settings_200x_ms": round(t_ac, 3),
        "read_win32_accessibility_settings_speedup_vs_v069": round(16.356 / t_ac, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v70_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v70 live verification local grant",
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
        "version": "0.70.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v70-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 65th Primitive Milestone `read_os_and_hardware_profile`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_os_and_hardware_profile",
                    "expect_os_family": "windows_11",
                    "expect_architecture": "x64",
                    "expect_safe_mode_boot": False,
                }
            ],
            verify_after=False,
        )
        hw1 = ((r1.get("results") or [{}])[0]).get("os_hardware_profile_result") or {}

        runtime.auth.revoke_one_time(reason="v70_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_os_and_hardware_profile"}],
            verify_after=False,
        )
        ro_hw = ((ro_r.get("results") or [{}])[0]).get("os_hardware_profile_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v70-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(hw1).lower()
        privacy_ok = all(
            tok not in pub_str for tok in ("hostname", "computername", "username", "serial", "product_key", "mac_address")
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) >= 65
            and r1.get("ok") is True
            and hw1.get("status") == "ok"
            and hw1.get("os_family") == "windows_11"
            and int(hw1.get("logical_cpu_count") or 0) >= 1
            and float(hw1.get("total_ram_gib") or 0.0) > 0.0
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_hw.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_os_and_hardware_profile_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": hw1.get("elapsed_ms"),
            "os_family": hw1.get("os_family"),
            "os_version": hw1.get("os_version"),
            "os_display_version": hw1.get("os_display_version"),
            "architecture": hw1.get("architecture"),
            "logical_cpu_count": hw1.get("logical_cpu_count"),
            "total_ram_gib": hw1.get("total_ram_gib"),
            "firmware_type": hw1.get("firmware_type"),
            "boot_mode": hw1.get("boot_mode"),
            "smart_app_control_state": hw1.get("smart_app_control_state"),
            "reboot_pending": hw1.get("reboot_pending"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_hw.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 4 telemetry benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_4_telemetry_benchmark"] = _bench_fast_4_telemetry()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_os_and_hardware_profile"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v70_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V70Run1」，在Edge搜「VeriPane v0.70 65 primitives」，用计算器算 70*5 并读回结果", "350"),
            ("在记事本写「V70Run2」，在Edge搜「VeriPane read_os_and_hardware_profile」，用计算器算 700+300 并读回结果", "1000"),
            ("在记事本写「V70Run3」，在Edge搜「VeriPane Smart App Control」，用计算器算 970-270 并读回结果", "700"),
            ("在记事本写「V70Run4」，在Edge搜「VeriPane 4.20x system metrics」，用计算器算 1120/16 并读回结果", "70"),
            ("在记事本写「V70Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 70+30 并读回结果", "100"),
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
            "estop_blocked_read_oshw_status": estop_r.get("status"),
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

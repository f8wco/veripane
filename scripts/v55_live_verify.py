"""Live desktop verification suite for VeriPane v0.55.0 (Milestone Round 53 — 50 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. Milestone 50th Zero-Coordinate Primitive `read_network_state` (read-only safe, zero outbound packets):
   - Queries live Windows connectivity & MIB interface table (`iphlpapi.dll` + `wininet.dll`), verifying
     `is_online`, `active_interface_count >= 1`, `interface_types`, `proxy_enabled` bool, and ZERO
     IP/MAC/SSID/proxy-URL keys exposed!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_network_state` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `core_py/veripane_core_py/capture.py:compute_sampled_diff_ratio` benchmarks vs `v0.54.0`
   baselines (`770.423 ms` BGRA dense 2k×, `713.695 ms` RGB dense 2k×, `91.168 ms` BGRA small 2k×).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_network_state`, remote `safety_reset` denied) +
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

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.capture import compute_sampled_diff_ratio  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_capture_diff() -> dict[str, Any]:
    bgra1 = np.full((720, 1280, 4), 240, dtype=np.uint8)
    bgra_small = bgra1.copy()
    bgra_small[100:200, 100:200, :3] = (30, 80, 200)
    bgra_dense = bgra1.copy()
    bgra_dense[100:600, 100:1100, :3] = (30, 80, 200)
    rgb1 = np.full((720, 1280, 3), 240, dtype=np.uint8)
    rgb_dense = rgb1.copy()
    rgb_dense[100:600, 100:1100, :] = (30, 80, 200)

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_bd = _med(lambda: [compute_sampled_diff_ratio(bgra1, bgra_dense) for _ in range(2000)])
    t_rd = _med(lambda: [compute_sampled_diff_ratio(rgb1, rgb_dense) for _ in range(2000)])
    t_bs = _med(lambda: [compute_sampled_diff_ratio(bgra1, bgra_small) for _ in range(2000)])

    passed = bool(t_bd < 260.0 and t_rd < 430.0 and t_bs < 105.0)
    return {
        "passed": passed,
        "bgra_dense_2k_720p_ms": round(t_bd, 3),
        "bgra_dense_speedup_vs_v054": round(770.423 / t_bd, 2),
        "rgb_dense_2k_720p_ms": round(t_rd, 3),
        "rgb_dense_speedup_vs_v054": round(713.695 / t_rd, 2),
        "bgra_small_2k_720p_ms": round(t_bs, 3),
        "bgra_small_speedup_vs_v054": round(91.168 / t_bs, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v55_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v55 live verification local grant",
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
        "version": "0.55.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v55-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Milestone 50th Primitive `read_network_state` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_network_state",
                    "expect_online": True,
                    "expect_min_interfaces": 1,
                }
            ],
            verify_after=False,
        )
        ns1 = ((r1.get("results") or [{}])[0]).get("network_state_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v55_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_network_state", "expect_online": True}],
            verify_after=False,
        )
        ro_ns = ((ro_r.get("results") or [{}])[0]).get("network_state_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v55-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        privacy_ok = all(
            k not in ns1 for k in ("ip", "ip_address", "mac", "mac_address", "ssid", "proxy_server", "proxy_url")
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 50
            and r1.get("ok") is True
            and ns1.get("status") == "ok"
            and ns1.get("is_online") is True
            and int(ns1.get("active_interface_count") or 0) >= 1
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_ns.get("is_online") is True
            and cursor_moved_px == 0
        )
        report["tests"]["read_network_state_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": ns1.get("elapsed_ms"),
            "is_online": ns1.get("is_online"),
            "via_lan": ns1.get("via_lan"),
            "proxy_enabled": ns1.get("proxy_enabled"),
            "active_interface_count": ns1.get("active_interface_count"),
            "interface_types": ns1.get("interface_types"),
            "max_link_speed_mbps": ns1.get("max_link_speed_mbps"),
            "privacy_zero_ip_or_url": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ns.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated capture.py compute_sampled_diff_ratio benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_capture_diff_benchmark"] = _bench_fast_capture_diff()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_network_state"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v55_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V55Run1」，在Edge搜「VeriPane v0.55 50 primitives milestone」，用计算器算 55*4 并读回结果", "220"),
            ("在记事本写「V55Run2」，在Edge搜「VeriPane read_network_state」，用计算器算 650+250 并读回结果", "900"),
            ("在记事本写「V55Run3」，在Edge搜「VeriPane 50 zero-coordinate」，用计算器算 980-480 并读回结果", "500"),
            ("在记事本写「V55Run4」，在Edge搜「VeriPane fast capture diff」，用计算器算 960/12 并读回结果", "80"),
            ("在记事本写「V55Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 55+45 并读回结果", "100"),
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
            "estop_blocked_read_network_state_status": estop_r.get("status"),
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

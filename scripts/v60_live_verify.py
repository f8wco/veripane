"""Live desktop verification suite for VeriPane v0.60.0 (Round 58 — 55 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 55th Zero-Coordinate Primitive `read_input_devices` (read-only safe, zero VID/PID/serial/path exposure):
   - Queries live Windows `user32.dll` (`GetSystemMetrics` + `GetRawInputDeviceList`), verifying
     `mouse_present`, `mouse_swapped_buttons`, `raw_mouse_count`, `raw_keyboard_count`, and ZERO
     device paths / serial numbers / VID/PIDs leaked!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_input_devices` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `table_reader.py` benchmarks vs `v0.59.0` baselines
   (`119.616 ms` `_finalize_table`, `123.708 ms` `cluster_elements_into_table`, `112.682 ms` filtered).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_input_devices`, remote `safety_reset` denied) +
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
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.table_reader import _finalize_table, cluster_elements_into_table  # noqa: E402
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


def _bench_fast_table_reader() -> dict[str, Any]:
    els = [
        UiaElementInfo(
            name=f"Header {c}" if r == 0 else f"Cell_{r}_{c}_val",
            control_type="HeaderItem" if r == 0 else "DataItem",
            automation_id=f"c_{r}_{c}",
            bbox_px=(c * 160, r * 30, c * 160 + 140, r * 30 + 24),
            bbox_norm=(c * 160, r * 20, c * 160 + 140, r * 20 + 16),
            is_enabled=True,
        )
        for r in range(35)
        for c in range(5)
    ]
    raw_hdrs = [f"Col{c}" for c in range(5)]
    raw_rows = [[f"Row_{r}_Col_{c}_text_data" for c in range(5)] for r in range(60)]

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_cl = _med(lambda: [cluster_elements_into_table(els, max_rows=50) for _ in range(1000)])
    t_cf = _med(lambda: [cluster_elements_into_table(els, filter_pattern="Cell_1", max_rows=50) for _ in range(1000)])
    t_fn = _med(lambda: [_finalize_table(raw_hdrs, raw_rows, max_rows=50) for _ in range(1000)])

    passed = bool(t_fn < 85.0 and t_cl < 118.0 and t_cf < 108.0)
    return {
        "passed": passed,
        "finalize_1k_60x5_ms": round(t_fn, 3),
        "finalize_speedup_vs_v059": round(119.616 / t_fn, 2),
        "cluster_1k_175cells_ms": round(t_cl, 3),
        "cluster_speedup_vs_v059": round(123.708 / t_cl, 2),
        "cluster_filtered_1k_ms": round(t_cf, 3),
        "cluster_filtered_speedup_vs_v059": round(112.682 / t_cf, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v60_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v60 live verification local grant",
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
        "version": "0.60.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v60-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 55th Primitive `read_input_devices` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_input_devices", "expect_mouse_present": True}],
            verify_after=False,
        )
        id1 = ((r1.get("results") or [{}])[0]).get("input_devices_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v60_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_input_devices", "expect_mouse_present": True}],
            verify_after=False,
        )
        ro_id = ((ro_r.get("results") or [{}])[0]).get("input_devices_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v60-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        privacy_ok = all(
            k not in id1 for k in ("device_path", "serial_number", "vid", "pid", "hdevice", "device_name")
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 55
            and r1.get("ok") is True
            and id1.get("status") == "ok"
            and id1.get("mouse_present") is True
            and int(id1.get("total_raw_devices") or 0) >= 1
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_id.get("mouse_present") is True
            and cursor_moved_px == 0
        )
        report["tests"]["read_input_devices_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": id1.get("elapsed_ms"),
            "mouse_present": id1.get("mouse_present"),
            "mouse_swapped_buttons": id1.get("mouse_swapped_buttons"),
            "mouse_buttons": id1.get("mouse_buttons"),
            "touch_supported": id1.get("touch_supported"),
            "raw_mouse_count": id1.get("raw_mouse_count"),
            "raw_keyboard_count": id1.get("raw_keyboard_count"),
            "raw_hid_count": id1.get("raw_hid_count"),
            "total_raw_devices": id1.get("total_raw_devices"),
            "privacy_zero_serial_or_path": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_id.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated table_reader.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_table_reader_benchmark"] = _bench_fast_table_reader()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_input_devices"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v60_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V60Run1」，在Edge搜「VeriPane v0.60 55 primitives」，用计算器算 60*5 并读回结果", "300"),
            ("在记事本写「V60Run2」，在Edge搜「VeriPane read_input_devices」，用计算器算 610+290 并读回结果", "900"),
            ("在记事本写「V60Run3」，在Edge搜「VeriPane fast table reader」，用计算器算 880-380 并读回结果", "500"),
            ("在记事本写「V60Run4」，在Edge搜「VeriPane RawInput sentinel」，用计算器算 960/16 并读回结果", "60"),
            ("在记事本写「V60Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 60+40 并读回结果", "100"),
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
            "estop_blocked_read_input_devices_status": estop_r.get("status"),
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

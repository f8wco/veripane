"""Live desktop verification suite for VeriPane v0.74.0 (Round 72 — 69 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 69th Zero-Coordinate Primitive `read_gpu_and_graphics_adapters`:
   - Queries live DXGI GPU adapters, VRAM, WARP software-renderer detection & attached outputs via
     pure Microsoft-signed `dxgi.dll` (`CreateDXGIFactory1` + `EnumAdapters1` + `GetDesc1` + `EnumOutputs`).
   - Zero adapter LUIDs, PCI DeviceId/SubSysId, serials, or driver paths PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs `read_gpu_and_graphics_adapters` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks:
   - `window_manager._default_win32_get_fg_hwnd` (1000×, baseline `14.582 ms`)
   - `uia._enum_win32_progress_bars` (200×, baseline `7.452 ms`)
   - `uia._read_win32_scroll_info` (200×, baseline `12.522 ms`)
   - `uia.query_popup_menu_elements` (200×, baseline `54.213 ms`)
   - `uia.read_win32_sleep_and_display_timeouts` (100×, baseline `149.847 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_gpu_and_graphics_adapters`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import _default_win32_get_fg_hwnd, list_desktop_windows  # noqa: E402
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


def _bench_fast_paths() -> dict[str, Any]:
    mon = query_monitors()[0]
    fg = _default_win32_get_fg_hwnd()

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

    t_fg = _med(_default_win32_get_fg_hwnd, 1000)
    t_prog = _med(lambda: core_uia._enum_win32_progress_bars(fg, mon), 200)
    t_scr = _med(lambda: core_uia._read_win32_scroll_info(fg, mon), 200)
    t_pop = _med(lambda: core_uia.query_popup_menu_elements(mon), 200)
    t_slp = _med(core_uia.read_win32_sleep_and_display_timeouts, 100)

    passed = bool(t_fg < 1.5 and t_prog < 4.0 and t_scr < 10.0 and t_pop < 52.0 and t_slp < 145.0)
    return {
        "passed": passed,
        "default_win32_get_fg_hwnd_1000x_ms": round(t_fg, 3),
        "default_win32_get_fg_hwnd_speedup_vs_v073": round(14.582 / t_fg, 2),
        "enum_win32_progress_bars_200x_ms": round(t_prog, 3),
        "enum_win32_progress_bars_speedup_vs_v073": round(7.452 / t_prog, 2),
        "read_win32_scroll_info_200x_ms": round(t_scr, 3),
        "read_win32_scroll_info_speedup_vs_v073": round(12.522 / t_scr, 2),
        "query_popup_menu_elements_200x_ms": round(t_pop, 3),
        "query_popup_menu_elements_speedup_vs_v073": round(54.213 / t_pop, 2),
        "read_win32_sleep_timeouts_100x_ms": round(t_slp, 3),
        "read_win32_sleep_timeouts_speedup_vs_v073": round(149.847 / t_slp, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v74_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v74 live verification local grant",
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
        "version": "0.74.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v74-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 69th Primitive `read_gpu_and_graphics_adapters`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_gpu_and_graphics_adapters"}],
            verify_after=False,
        )
        g1 = ((r1.get("results") or [{}])[0]).get("gpu_adapters_result") or {}

        runtime.auth.revoke_one_time(reason="v74_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_gpu_and_graphics_adapters"}],
            verify_after=False,
        )
        ro_g = ((ro_r.get("results") or [{}])[0]).get("gpu_adapters_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v74-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(g1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("luid", "subsys", "device_id", "driver_path", "c:\\", "serial"))
        t1_ok = bool(
            r1.get("ok")
            and g1.get("ok")
            and ro_r.get("ok")
            and ro_g.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and g1.get("hardware_gpu_present") is True
            and g1.get("dxgi_capture_ready") is True
        )
        report["tests"]["read_gpu_and_graphics_adapters_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(g1.get("elapsed_ms") or 0.0), 2),
            "adapter_count": g1.get("adapter_count"),
            "hardware_gpu_count": g1.get("hardware_gpu_count"),
            "primary_gpu_name": g1.get("primary_gpu_name"),
            "primary_gpu_vendor": g1.get("primary_gpu_vendor"),
            "primary_gpu_vram_gb": g1.get("primary_gpu_vram_gb"),
            "total_dedicated_vram_gb": g1.get("total_dedicated_vram_gb"),
            "dxgi_capture_ready": g1.get("dxgi_capture_ready"),
            "software_warp_only": g1.get("software_warp_only"),
            "privacy_zero_luid_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_g.get("ok")),
            "readonly_ms": round(float(ro_g.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Win32 Hot-Path Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_win32_benchmarks"] = _bench_fast_paths()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_gpu_and_graphics_adapters"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v74_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V74Run1」，在Edge搜「VeriPane v0.74 Round 72」，用计算器算 74*5 并读回结果", "370"),
            ("在记事本写「V74Run2」，在Edge搜「VeriPane read_gpu_and_graphics_adapters」，用计算器算 740+260 并读回结果", "1000"),
            ("在记事本写「V74Run3」，在Edge搜「VeriPane DXGI Factory1」，用计算器算 940-200 并读回结果", "740"),
            ("在记事本写「V74Run4」，在Edge搜「VeriPane 42x fg_hwnd」，用计算器算 1110/15 并读回结果", "74"),
            ("在记事本写「V74Run5」，在Edge搜「VeriPane 69 primitives」，用计算器算 74+26 并读回结果", "100"),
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

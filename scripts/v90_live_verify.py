"""Live desktop verification suite for VeriPane v0.90.0 (Round 88 Milestone — 85 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 85th Zero-Coordinate Primitive Milestone `read_windows_graphics_capture_and_dwm_composition`:
   - Queries live Windows DWM composition status, refresh/compose rates & frame period
     (`dwmapi.dll` `DwmIsCompositionEnabled` + `DwmGetCompositionTimingInfo`), dropped/missed
     frames, HAGS GPU scheduling, MPO policy, GameDVR/GameMode & `wgc_and_dxgi_compositor_healthy`
     via pure pre-bound Microsoft-signed DLLs + non-elevated `winreg` with zero screenshots,
     zero cursor movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_graphics_capture_and_dwm_composition` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. O(1) `frozenset` exact-type classification (`_READ_ONLY_SPEC_TYPE_SET` / `_SELF_GROUNDING_SPEC_TYPE_SET`),
   55-entry O(1) `_UNIFORM_READ_DISPATCH` lookup, `mcp_server.py` parse/compile speedup (-2,420 net lines)
   vs measured v0.89.0 BEFORE baselines + warm raw `read_win32_windows_graphics_capture_and_dwm_composition()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_graphics_capture_and_dwm_composition`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.control_state import ReadWindowsFilesystemAndCodepagePostureSpec  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import (  # noqa: E402
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.protocol import ClickAction  # noqa: E402
from veripane_brain.text_grounding import ClickTextSpec  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_graphics_capture_and_dwm_composition  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_o1_mcp_dispatch() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(500):
            fn()
        ts = []
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[2]

    ro_set = _READ_ONLY_SPEC_TYPE_SET
    sg_set = _SELF_GROUNDING_SPEC_TYPE_SET
    disp_get = _UNIFORM_READ_DISPATCH.get
    click_act = ClickAction(x=500, y=500)
    last_read = ReadWindowsFilesystemAndCodepagePostureSpec()
    click_text = ClickTextSpec(text="OK")
    batch_10 = [last_read] * 9 + [click_act]

    a_ro_miss = _med(lambda: type(click_act) in ro_set, 50000)
    a_ro_hit = _med(lambda: type(last_read) in ro_set, 50000)
    a_sg_miss = _med(lambda: type(click_act) in sg_set, 50000)
    a_sg_hit = _med(lambda: type(click_text) in sg_set, 50000)
    a_ro_batch = _med(lambda: any(type(a) not in ro_set for a in batch_10), 5000)
    a_disp_hit = _med(lambda: disp_get(type(last_read)), 50000)
    a_disp_miss = _med(lambda: disp_get(type(click_act)), 50000)

    mcp_path = ROOT / "brain" / "veripane_brain" / "mcp_server.py"
    src = mcp_path.read_text(encoding="utf-8")
    for _ in range(2):
        compile(src, "mcp_server.py", "exec")
    ctimes = []
    for _ in range(5):
        t0 = time.perf_counter()
        compile(src, "mcp_server.py", "exec")
        ctimes.append((time.perf_counter() - t0) * 1000.0)
    a_compile = round(statistics.median(ctimes), 2)

    sample_raw = read_win32_windows_graphics_capture_and_dwm_composition()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_graphics_capture_and_dwm_composition()
        assert isinstance(res_raw, dict)
    dwm_raw_ms = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)

    passed = bool(
        a_ro_miss < 6.0
        and a_ro_hit < 6.0
        and a_sg_miss < 6.0
        and a_sg_hit < 6.0
        and a_ro_batch < 10.0
        and a_compile < 70.0
        and len(_UNIFORM_READ_DISPATCH) >= 55
    )
    return {
        "passed": passed,
        "ro_click_miss_50k_ms": round(a_ro_miss, 3),
        "ro_click_miss_speedup": round(59.465 / a_ro_miss, 1),
        "ro_last_read_hit_50k_ms": round(a_ro_hit, 3),
        "ro_last_read_hit_speedup": round(34.186 / a_ro_hit, 1),
        "sg_click_miss_50k_ms": round(a_sg_miss, 3),
        "sg_click_miss_speedup": round(79.727 / a_sg_miss, 1),
        "sg_click_text_hit_50k_ms": round(a_sg_hit, 3),
        "sg_click_text_hit_speedup": round(45.548 / a_sg_hit, 1),
        "ro_batch_10_writes_5k_ms": round(a_ro_batch, 3),
        "ro_batch_10_writes_speedup": round(43.078 / a_ro_batch, 1),
        "o1_read_dispatch_hit_50k_ms": round(a_disp_hit, 3),
        "o1_read_dispatch_miss_50k_ms": round(a_disp_miss, 3),
        "uniform_read_dispatch_entries": len(_UNIFORM_READ_DISPATCH),
        "mcp_server_lines": len(src.splitlines()),
        "mcp_server_compile_ms": a_compile,
        "mcp_server_compile_speedup": round(81.24 / a_compile, 2),
        "raw_dwm_composition_warm_ms": dwm_raw_ms,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v90_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v90 live verification local grant",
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
        "version": "0.90.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v90-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 85th Primitive `read_windows_graphics_capture_and_dwm_composition`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_graphics_capture_and_dwm_composition",
                    "expect_compositor_healthy": True,
                }
            ],
            verify_after=False,
        )
        dc1 = ((r1.get("results") or [{}])[0]).get("dwm_composition_result") or {}

        runtime.auth.revoke_one_time(reason="v90_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_graphics_capture_and_dwm_composition"}],
            verify_after=False,
        )
        ro_dc = ((ro_r.get("results") or [{}])[0]).get("dwm_composition_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v90-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(dc1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("c:\\users", "username", "luid", "serial", "window_title", "process_name")
        )
        t1_ok = bool(
            r1.get("ok")
            and dc1.get("ok")
            and ro_r.get("ok")
            and ro_dc.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and dc1.get("dwm_composition_enabled") is True
            and dc1.get("wgc_and_dxgi_compositor_healthy") is True
            and len(_SEMANTIC_PARSERS) >= 85
        )
        report["tests"]["read_windows_graphics_capture_and_dwm_composition_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(dc1.get("elapsed_ms") or 0.0), 2),
            "dwm_composition_enabled": dc1.get("dwm_composition_enabled"),
            "dwm_timing_available": dc1.get("dwm_timing_available"),
            "dwm_refresh_rate_hz": dc1.get("dwm_refresh_rate_hz"),
            "dwm_compose_rate_hz": dc1.get("dwm_compose_rate_hz"),
            "dwm_frame_period_ms": dc1.get("dwm_frame_period_ms"),
            "dwm_frames_dropped": dc1.get("dwm_frames_dropped"),
            "dwm_frames_missed": dc1.get("dwm_frames_missed"),
            "remote_session": dc1.get("remote_session"),
            "hardware_gpu_scheduling_enabled": dc1.get("hardware_gpu_scheduling_enabled"),
            "mpo_disabled_by_policy": dc1.get("mpo_disabled_by_policy"),
            "game_dvr_enabled": dc1.get("game_dvr_enabled"),
            "wgc_and_dxgi_compositor_healthy": dc1.get("wgc_and_dxgi_compositor_healthy"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_dc.get("ok")),
            "readonly_ms": round(float(ro_dc.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: O(1) MCP Classification & 55-Entry Uniform Dispatch
        # ------------------------------------------------------------------
        report["tests"]["o1_mcp_classification_and_dispatch"] = _bench_o1_mcp_dispatch()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_graphics_capture_and_dwm_composition"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v90_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V90Run1」，在Edge搜「VeriPane v0.90 Milestone」，用计算器算 90*5 并读回结果", "450"),
            ("在记事本写「V90Run2」，在Edge搜「VeriPane read_windows_graphics_capture_and_dwm_composition」，用计算器算 900+100 并读回结果", "1000"),
            ("在记事本写「V90Run3」，在Edge搜「VeriPane 85 primitives O1 dispatch」，用计算器算 1000-100 并读回结果", "900"),
            ("在记事本写「V90Run4」，在Edge搜「VeriPane DWM HAGS WGC」，用计算器算 1350/15 并读回结果", "90"),
            ("在记事本写「V90Run5」，在Edge搜「VeriPane 28x O1 frozenset」，用计算器算 85+15 并读回结果", "100"),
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
            "warm_min_ms": min(warm_durs),
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_max_ms": max(warm_durs),
            "runs": runs,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
        }

        report["all_passed"] = all(bool(v.get("passed")) for v in report["tests"].values())
        report["total_duration_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    raise SystemExit(0 if rep.get("all_passed") else 1)

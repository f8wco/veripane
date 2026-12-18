"""Live desktop verification suite for VeriPane v0.61.0 (Round 59 — 56 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 56th Zero-Coordinate Primitive `read_screen_orientation` (read-only safe, zero EDID/serial/device-path exposure):
   - Queries live Windows `user32.dll` (`EnumDisplayMonitors` + `GetMonitorInfoW` + `EnumDisplaySettingsExW` +
     `GetSystemMetrics`), verifying monitor count, resolution, refresh rate Hz, rotation orientation, color depth,
     RDP session flag, and ZERO hardware serial / EDID / device path exposure!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_screen_orientation` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `vision_brain.py` benchmarks vs `v0.60.0` baselines on `山海天`:
   - `LocalVisualGroundingAdapter.plan_step` 100× real 1280×720 Paint JPEG frames (baseline `1035.994 ms`)
   - `measure_roi_ink_ratio_from_array` 500× 460×1000 BGRA ROI (baseline `279.580 ms`)
   - `is_readonly_intent` 10,000 unique goals (baseline `55.482 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_screen_orientation`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import base64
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
from veripane_brain.image_codec import encode_jpeg_bgra  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo  # noqa: E402
from veripane_brain.vision_brain import (  # noqa: E402
    LocalVisualGroundingAdapter,
    is_readonly_intent,
    measure_roi_ink_ratio_from_array,
)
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


async def _bench_fast_vision_brain() -> dict[str, Any]:
    rng = np.random.default_rng(42)
    bgra = np.full((720, 1280, 4), (40, 40, 40, 255), dtype=np.uint8)
    bgra[180:640, 120:1120, :3] = (255, 255, 255)
    bgra[260:420, 340:560, :3] = (30, 80, 220)
    bgra[:180, :, :3] = rng.integers(20, 200, size=(180, 1280, 3), dtype=np.uint8)
    b64 = base64.b64encode(encode_jpeg_bgra(bgra, quality=82)).decode("ascii")

    fg = ForegroundWindowInfo(hwnd=1, pid=1, process_name="mspaint.exe", window_title="Untitled - Paint")
    els = [
        UiaElementInfo(
            name="Paint Window",
            control_type="Pane",
            automation_id="Main",
            bbox_norm=(0, 0, 1000, 1000),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
    ] + [
        UiaElementInfo(
            name=f"Tool {i}",
            control_type="Button",
            automation_id=f"id{i}",
            bbox_norm=(10 + i * 5, 10, 40 + i * 5, 40),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
        for i in range(60)
    ] + [
        UiaElementInfo(
            name="矩形",
            control_type="Button",
            automation_id="ShapeRect",
            bbox_norm=(300, 80, 340, 120),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
    ]

    adapter = LocalVisualGroundingAdapter()
    adapter.reset_task_state()
    await adapter.plan_step(
        goal="在画图里画一个矩形",
        mode="control",
        image_base64=b64,
        mime_type="image/jpeg",
        foreground=fg,
        uia_elements=els,
        history=[],
    )
    plan_trials: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        for i in range(100):
            adapter.reset_task_state()
            await adapter.plan_step(
                goal=f"在画图里画一个矩形 #{i}",
                mode="control",
                image_base64=b64,
                mime_type="image/jpeg",
                foreground=fg,
                uia_elements=els,
                history=[],
            )
        plan_trials.append((time.perf_counter() - t0) * 1000.0)
    t_plan = sorted(plan_trials)[1]

    measure_roi_ink_ratio_from_array(bgra, (94, 250, 875, 889))
    ink_trials: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(500):
            measure_roi_ink_ratio_from_array(bgra, (94, 250, 875, 889))
        ink_trials.append((time.perf_counter() - t0) * 1000.0)
    t_ink = sorted(ink_trials)[1]

    goals = (
        [f"查看当前窗口画布尺寸和可用空间 #{i}" for i in range(2500)]
        + [f"在画图里画一个蓝色矩形并填充 #{i}" for i in range(2500)]
        + [f"勾选「高级查看(V)」复选框并输入测试文字 #{i}" for i in range(2500)]
        + [f"Inspect current screen resolution and scale without saving #{i}" for i in range(2500)]
    )
    ro_trials: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        for g in goals:
            is_readonly_intent(g)
        ro_trials.append((time.perf_counter() - t0) * 1000.0)
    t_ro = sorted(ro_trials)[1]

    passed = bool(t_plan < 720.0 and t_ink < 245.0 and t_ro < 22.0)
    return {
        "passed": passed,
        "plan_step_draw_100x_ms": round(t_plan, 3),
        "plan_step_speedup_vs_v060": round(1035.994 / t_plan, 2),
        "ink_ratio_array_500x_ms": round(t_ink, 3),
        "ink_ratio_speedup_vs_v060": round(279.580 / t_ink, 2),
        "is_readonly_intent_10k_ms": round(t_ro, 3),
        "is_readonly_speedup_vs_v060": round(55.482 / t_ro, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v61_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v61 live verification local grant",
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
        "version": "0.61.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v61-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 56th Primitive `read_screen_orientation` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_screen_orientation",
                    "expect_orientation": "landscape",
                    "expect_min_monitors": 1,
                    "expect_min_refresh_hz": 30,
                }
            ],
            verify_after=False,
        )
        so1 = ((r1.get("results") or [{}])[0]).get("screen_orientation_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v61_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_screen_orientation", "expect_min_monitors": 1}],
            verify_after=False,
        )
        ro_so = ((ro_r.get("results") or [{}])[0]).get("screen_orientation_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v61-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        bad_keys = ("szDevice", "device_name", "device_id", "edid", "serial_number", "monitor_id")
        privacy_ok = all(k not in so1 for k in bad_keys) and all(
            all(k not in m for k in bad_keys) for m in (so1.get("monitors") or [])
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 56
            and r1.get("ok") is True
            and so1.get("status") == "ok"
            and int(so1.get("monitor_count") or 0) >= 1
            and int(so1.get("primary_width_px") or 0) > 0
            and int(so1.get("primary_refresh_hz") or 0) >= 30
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_so.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_screen_orientation_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": so1.get("elapsed_ms"),
            "monitor_count": so1.get("monitor_count"),
            "primary_orientation": so1.get("primary_orientation"),
            "primary_orientation_degrees": so1.get("primary_orientation_degrees"),
            "primary_resolution": f"{so1.get('primary_width_px')}x{so1.get('primary_height_px')}",
            "primary_refresh_hz": so1.get("primary_refresh_hz"),
            "primary_bits_per_pixel": so1.get("primary_bits_per_pixel"),
            "is_remote_session": so1.get("is_remote_session"),
            "privacy_zero_edid_or_serial": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_so.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated vision_brain.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_vision_brain_benchmark"] = await _bench_fast_vision_brain()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_screen_orientation"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v61_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V61Run1」，在Edge搜「VeriPane v0.61 56 primitives」，用计算器算 61*5 并读回结果", "305"),
            ("在记事本写「V61Run2」，在Edge搜「VeriPane read_screen_orientation」，用计算器算 620+280 并读回结果", "900"),
            ("在记事本写「V61Run3」，在Edge搜「VeriPane fast vision brain」，用计算器算 890-390 并读回结果", "500"),
            ("在记事本写「V61Run4」，在Edge搜「VeriPane display refresh sentinel」，用计算器算 976/16 并读回结果", "61"),
            ("在记事本写「V61Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 61+39 并读回结果", "100"),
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
            "estop_blocked_read_screen_orientation_status": estop_r.get("status"),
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

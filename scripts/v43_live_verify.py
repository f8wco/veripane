"""Live desktop verification suite for VeriPane v0.43.0 (Round 41 — 38 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 38th Zero-Coordinate Primitive `read_pixel_color` on real Windows 11 `Notepad.exe`:
   - Step 1: Launch `Notepad.exe`, sample center pixel of UIA `"文本编辑器"` (`radius_px=0`, `sample_count=1`,
     zero coordinates, zero full-screen screenshot!).
   - Step 2: Sample 5×5 patch average (`radius_px=2`, `sample_count=25`) via single `BitBlt`+`GetDIBits`
     with `expect_hex` assertion against Step 1 (`tolerance=24`).
   - Step 3: Revoke One-Time Auth (`read_only_mode`) and sample `read_pixel_color(x, y, radius_px=1,
     expect_color_name=...)` -> proves read-only mode succeeds (`allowed_in_read_only_mode == True`)
     with **`cursor_moved_px == 0`**!
   - Cleanly closes `Notepad.exe` (`0` leftovers).
2. Optimized `brain/veripane_brain/text_grounding.py` lossless Unicode probe benchmarks vs `v0.42.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_pixel_color`, remote `safety_reset` denied) +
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
from types import SimpleNamespace
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.text_grounding import (  # noqa: E402
    ClickTextSpec,
    TypeIntoSpec,
    select_best_input_uia_match,
    select_best_ocr_match,
    select_best_uia_match,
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


def _bench_fast_text_grounding() -> dict[str, Any]:
    els = []
    for i in range(120):
        ct = "Edit" if i % 15 == 0 else ("Button" if i % 3 == 0 else "Text")
        nm = f"Item Label {i}" if i != 97 else "Save Changes"
        aid = f"ctrl_{i}" if i != 97 else "BtnSaveChanges"
        x1, y1 = (i * 7) % 900, (i * 11) % 900
        els.append(
            UiaElementInfo(
                name=nm,
                control_type=ct,
                automation_id=aid,
                bbox_norm=(x1, y1, x1 + 60, y1 + 25),
                bbox_px=(x1, y1, x1 + 60, y1 + 25),
                is_enabled=True,
                is_offscreen=False,
            )
        )
    boxes = [
        SimpleNamespace(
            text=(f"OCR Line Number {i}" if i != 61 else "Save Changes"),
            bbox_norm=((i * 9) % 900, (i * 13) % 900, ((i * 9) % 900) + 80, ((i * 13) % 900) + 22),
        )
        for i in range(80)
    ]

    spec_c = ClickTextSpec(text="Save Changes", source="auto", match_mode="contains")
    spec_t = TypeIntoSpec(target="Item Label 90", text="hello")

    # Warmup
    r_uia = select_best_uia_match(els, spec_c)
    r_ocr = select_best_ocr_match(boxes, spec_c)
    r_inp = select_best_input_uia_match(els, spec_t)

    t_uia, t_ocr, t_inp = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(5000):
            select_best_uia_match(els, spec_c)
        t_uia.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(5000):
            select_best_ocr_match(boxes, spec_c)
        t_ocr.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(2500):
            select_best_input_uia_match(els, spec_t)
        t_inp.append((time.perf_counter() - t0) * 1000.0)

    t_uia.sort()
    t_ocr.sort()
    t_inp.sort()

    passed = bool(
        r_uia[0] is not None
        and r_uia[0].name == "Save Changes"
        and r_ocr[0] is not None
        and r_ocr[0].text == "Save Changes"
        and r_inp[0] is not None
        and r_inp[0].name == "Item Label 90"
        and t_uia[1] < 130.0
        and t_ocr[1] < 95.0
        and t_inp[1] < 85.0
    )
    return {
        "passed": passed,
        "select_best_uia_match_5k_ms": round(t_uia[1], 3),
        "uia_speedup_vs_v042": round(261.546 / t_uia[1], 2),
        "select_best_ocr_match_5k_ms": round(t_ocr[1], 3),
        "ocr_speedup_vs_v042": round(213.446 / t_ocr[1], 2),
        "select_best_input_uia_match_2500_ms": round(t_inp[1], 3),
        "input_uia_speedup_vs_v042": round(134.964 / t_inp[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v43_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v43 live verification local grant",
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
        "version": "0.43.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v43-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_pixel_color` on Windows 11 `Notepad.exe`
        # ------------------------------------------------------------------
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "reuse_existing": False, "wait_ms": 5000},
                {"kind": "wait", "ms": 120},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"Notepad setup failed: {launch_r}"

        pos_before = _get_cursor_pos()

        # 1a: Zero-coordinate UIA target single pixel (`radius_px=0`)
        px1_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_pixel_color", "target": "文本编辑器", "radius_px": 0}],
            verify_after=False,
        )
        px1 = ((px1_r.get("results") or [{}])[0]).get("pixel_color_result") or {}

        # 1b: 5x5 patch average (`radius_px=2`, 25 pixels) via single BitBlt + GetDIBits with `expect_hex` assertion
        px2_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_pixel_color",
                    "target": "文本编辑器",
                    "radius_px": 2,
                    "expect_hex": str(px1.get("hex") or "#FFFFFF"),
                    "tolerance": 24,
                }
            ],
            verify_after=False,
        )
        px2 = ((px2_r.get("results") or [{}])[0]).get("pixel_color_result") or {}

        # 1c: Revoke One-Time Auth -> `read_only_mode` MUST STILL ALLOW `read_pixel_color`!
        runtime.auth.revoke_one_time(reason="v43_ro_verify")
        pt_n = px1.get("point_norm") or [500, 500]
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_pixel_color",
                    "x": int(pt_n[0]),
                    "y": int(pt_n[1]),
                    "radius_px": 1,
                    "expect_color_name": str(px1.get("color_name") or "white"),
                }
            ],
            verify_after=False,
        )
        ro_px = ((ro_r.get("results") or [{}])[0]).get("pixel_color_result") or {}

        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v43-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        np_left = _count_proc_windows("Notepad.exe")

        t1_ok = bool(
            px1_r.get("ok") is True
            and px1.get("status") == "ok"
            and px1.get("sample_count") == 1
            and str(px1.get("hex") or "").startswith("#")
            and len(str(px1.get("hex") or "")) == 7
            and px2_r.get("ok") is True
            and px2.get("status") == "ok"
            and px2.get("sample_count") == 25
            and ro_r.get("ok") is True
            and ro_px.get("status") == "ok"
            and ro_px.get("sample_count") == 9
            and cursor_moved_px == 0
            and np_left == 0
        )
        report["tests"]["read_pixel_color_live_and_readonly"] = {
            "passed": t1_ok,
            "single_pixel_ms": px1.get("elapsed_ms"),
            "single_pixel_hex": px1.get("hex"),
            "single_pixel_rgb": px1.get("rgb"),
            "single_pixel_hsl": px1.get("hsl"),
            "single_pixel_color_name": px1.get("color_name"),
            "single_pixel_is_dark": px1.get("is_dark"),
            "target_name": px1.get("target_name"),
            "point_norm": px1.get("point_norm"),
            "point_px": px1.get("point_px"),
            "patch_5x5_ms": px2.get("elapsed_ms"),
            "patch_5x5_hex": px2.get("hex"),
            "patch_5x5_sample_count": px2.get("sample_count"),
            "readonly_xy_3x3_ms": ro_px.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_px.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
            "notepad_leftover_windows": np_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `text_grounding.py` Lossless Unicode Probe Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_text_grounding_bench"] = _bench_fast_text_grounding()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_px = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_pixel_color", "x": 500, "y": 500}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v43_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V43Run1」，在Edge搜「VeriPane v0.43 read_pixel_color」，用计算器算 16*5 并读回结果", "80"),
            ("在记事本写「V43Run2」，在Edge搜「VeriPane lossless Unicode probe」，用计算器算 380+220 并读回结果", "600"),
            ("在记事本写「V43Run3」，在Edge搜「VeriPane 38 primitives」，用计算器算 840-340 并读回结果", "500"),
            ("在记事本写「V43Run4」，在Edge搜「VeriPane GDI BitBlt color」，用计算器算 630/7 并读回结果", "90"),
            ("在记事本写「V43Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 38+62 并读回结果", "100"),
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
            es_px["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_pixel_color_status": es_px["status"],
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

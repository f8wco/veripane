"""Live desktop verification suite for VeriPane v0.64.0 (Round 62 — 59 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 59th Zero-Coordinate Primitive `read_virtual_desktop` (read-only safe, zero GUID/custom-name PII):
   - Queries live Windows COM `IVirtualDesktopManager` + `winreg`, verifying desktop_count >= 1,
     com_available == True, foreground_on_current_desktop == True, ZERO raw GUIDs / custom desktop names!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_virtual_desktop` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `image_codec.py` benchmarks vs `v0.63.0` baselines on `山海天`:
   - `decode_image_rgb` 1440p JPEG 30× (baseline `656.511 ms`), 1080p PNG 50× (baseline `471.371 ms`)
   - `brain.encode_png_rgb` 1080p 30× (baseline `742.247 ms`, `17,409 B` -> `15,123 B`)
   - `draw_thick_line` diagonal 100× (baseline `400.673 ms`), horizontal 100× (baseline `504.102 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_virtual_desktop`, remote `safety_reset` denied) +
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

from veripane_brain import image_codec as bic  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py import image_codec as cic  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_image_codec() -> dict[str, Any]:
    def make_ui(h: int, w: int) -> np.ndarray:
        img = np.full((h, w, 3), 245, dtype=np.uint8)
        img[:40, :, :] = (32, 34, 40)
        img[-48:, :, :] = (24, 24, 28)
        for y in range(80, h - 80, 32):
            img[y : y + 14, 60 : w - 60 : 3, :] = (40, 44, 52)
        img[120:420, 120:620, :] = (255, 255, 255)
        img[120:124, 120:620, :] = (0, 120, 215)
        return img

    ui_1440 = make_ui(1440, 2560)
    ui_1080 = make_ui(1080, 1920)
    jpg_1440 = cic.encode_jpeg_rgb(ui_1440, quality=80)
    png_1080 = cic.encode_png_rgb(ui_1080)
    canvas = np.full((1080, 1920, 3), 255, dtype=np.uint8)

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

    t_dec1440 = _med(lambda: bic.decode_image_rgb(jpg_1440), 30)
    t_decpng = _med(lambda: bic.decode_image_rgb(png_1080), 50)
    t_encpng = _med(lambda: bic.encode_png_rgb(ui_1080), 30)
    encpng_bytes = len(bic.encode_png_rgb(ui_1080))
    t_diag = _med(lambda: bic.draw_thick_line(canvas, 50, 50, 1250, 950, (220, 40, 40), width=7), 100)
    t_horiz = _med(lambda: bic.draw_thick_line(canvas, 50, 500, 1550, 500, (220, 40, 40), width=7), 100)

    passed = bool(
        t_dec1440 < 580.0
        and t_decpng < 410.0
        and t_encpng < 650.0
        and encpng_bytes <= 15500
        and t_diag < 95.0
        and t_horiz < 20.0
    )
    return {
        "passed": passed,
        "decode_jpg_1440p_30x_ms": round(t_dec1440, 3),
        "decode_jpg_1440p_speedup_vs_v063": round(656.511 / t_dec1440, 2),
        "decode_png_1080p_50x_ms": round(t_decpng, 3),
        "decode_png_1080p_speedup_vs_v063": round(471.371 / t_decpng, 2),
        "brain_encode_png_1080p_30x_ms": round(t_encpng, 3),
        "brain_encode_png_speedup_vs_v063": round(742.247 / t_encpng, 2),
        "brain_encode_png_bytes": encpng_bytes,
        "brain_encode_png_size_reduction_pct": round((1.0 - encpng_bytes / 17409.0) * 100.0, 1),
        "draw_thick_line_diag_100x_ms": round(t_diag, 3),
        "draw_thick_line_diag_speedup_vs_v063": round(400.673 / t_diag, 2),
        "draw_thick_line_horiz_100x_ms": round(t_horiz, 3),
        "draw_thick_line_horiz_speedup_vs_v063": round(504.102 / t_horiz, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v64_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v64 live verification local grant",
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
        "version": "0.64.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v64-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 59th Primitive `read_virtual_desktop` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_virtual_desktop",
                    "expect_min_desktop_count": 1,
                    "expect_foreground_on_current_desktop": True,
                }
            ],
            verify_after=False,
        )
        vd1 = ((r1.get("results") or [{}])[0]).get("virtual_desktop_result") or {}

        runtime.auth.revoke_one_time(reason="v64_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_virtual_desktop", "expect_min_desktop_count": 1}],
            verify_after=False,
        )
        ro_vd = ((ro_r.get("results") or [{}])[0]).get("virtual_desktop_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v64-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(vd1).lower()
        privacy_ok = ("guid" not in pub_str) and ("desktop_name" not in pub_str)
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) >= 59
            and r1.get("ok") is True
            and vd1.get("status") == "ok"
            and vd1.get("com_available") is True
            and int(vd1.get("desktop_count") or 0) >= 1
            and vd1.get("foreground_on_current_desktop") is True
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_vd.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_virtual_desktop_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": vd1.get("elapsed_ms"),
            "desktop_count": vd1.get("desktop_count"),
            "current_desktop_index": vd1.get("current_desktop_index"),
            "multi_desktop_active": vd1.get("multi_desktop_active"),
            "foreground_on_current_desktop": vd1.get("foreground_on_current_desktop"),
            "visible_windows_on_current_desktop": vd1.get("visible_windows_on_current_desktop"),
            "visible_windows_on_other_desktops": vd1.get("visible_windows_on_other_desktops"),
            "com_available": vd1.get("com_available"),
            "privacy_zero_guid_or_name": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_vd.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated image_codec.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_image_codec_benchmark"] = _bench_fast_image_codec()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_virtual_desktop"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v64_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V64Run1」，在Edge搜「VeriPane v0.64 59 primitives」，用计算器算 64*5 并读回结果", "320"),
            ("在记事本写「V64Run2」，在Edge搜「VeriPane read_virtual_desktop」，用计算器算 650+250 并读回结果", "900"),
            ("在记事本写「V64Run3」，在Edge搜「VeriPane 24bpp GDI decode」，用计算器算 880-380 并读回结果", "500"),
            ("在记事本写「V64Run4」，在Edge搜「VeriPane scanline draw_thick_line」，用计算器算 1024/16 并读回结果", "64"),
            ("在记事本写「V64Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 64+36 并读回结果", "100"),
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
            "estop_blocked_read_virtual_desktop_status": estop_r.get("status"),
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
                subprocess.run(
                    ["taskkill", "/F", "/IM", proc],
                    capture_output=True,
                    timeout=5,
                )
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

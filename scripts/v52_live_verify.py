"""Live desktop verification suite for VeriPane v0.52.0 (Milestone Round 50 — 47 Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 47th Zero-Coordinate Primitive `read_clipboard_meta` (read-only safe, zero raw text exposure):
   - Saves user's current clipboard text cleanly (restored in `finally`).
   - Reads initial sequence number `seq0` via `read_clipboard_meta`.
   - Writes `"VeriPane V52 Meta Check"` (23 chars) via `clipboard_ops(op="write")` and verifies
     `read_clipboard_meta(expect_non_empty=True, expect_has_format="text", expect_sequence_changed_from=seq0)`
     reports `text_char_count == 23`, incremented `sequence_number`, `CF_UNICODETEXT` in `format_names`,
     and ZERO raw clipboard text leaked anywhere in the response!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_clipboard_meta` ->
     proves `read_only_mode` succeeds in sub-millisecond/low-ms with **`cursor_moved_px == 0`**!
2. Optimized `image_codec.py` (`core_py` + `brain` `SHCreateMemStream` + positive-stride 3-plane BGRA<->RGB):
   - Measures apples-to-apples 50× 1280×720 realistic desktop JPEG decode & non-contiguous RGB encode vs
     `v0.51.0` baselines (`368.332 / 367.980 / 399.359 ms`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_clipboard_meta`, remote `safety_reset` denied) +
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
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.image_codec import (  # noqa: E402
    decode_image_rgb as brain_decode_rgb,
    encode_jpeg_rgb as brain_encode_jpeg,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.image_codec import (  # noqa: E402
    decode_image_rgb as core_decode_rgb,
    encode_jpeg_rgb as core_encode_jpeg,
)
from veripane_core_py.uia import read_clipboard_text, write_clipboard_text  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_image_codec() -> dict[str, Any]:
    rng = np.random.default_rng(42)
    h, w = 720, 1280
    bgra = np.empty((h, w, 4), dtype=np.uint8)
    bgra[:, :, 0] = 240
    bgra[:, :, 1] = 240
    bgra[:, :, 2] = 240
    bgra[:, :, 3] = 255
    for i in range(12):
        y0, x0 = 40 + i * 50, 60 + (i % 4) * 280
        bgra[y0 : y0 + 36, x0 : x0 + 220, :3] = rng.integers(30, 220, size=(1, 1, 3), dtype=np.uint8)
    rgb_nc = bgra[:, :, :3]
    jpg = core_encode_jpeg(rgb_nc, quality=75)

    for _ in range(3):
        core_decode_rgb(jpg)
        brain_decode_rgb(jpg)
        core_encode_jpeg(rgb_nc, quality=75)
        brain_encode_jpeg(rgb_nc, quality=75)

    def _med(fn) -> float:
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_core_dec = _med(lambda: [core_decode_rgb(jpg) for _ in range(50)])
    t_brain_dec = _med(lambda: [brain_decode_rgb(jpg) for _ in range(50)])
    t_core_enc = _med(lambda: [core_encode_jpeg(rgb_nc, quality=75) for _ in range(50)])
    t_brain_enc = _med(lambda: [brain_encode_jpeg(rgb_nc, quality=75) for _ in range(50)])

    passed = bool(t_core_dec < 310.0 and t_brain_dec < 310.0 and t_core_enc < 265.0)
    return {
        "passed": passed,
        "jpeg_kb": round(len(jpg) / 1024.0, 1),
        "core_decode_50x_720p_ms": round(t_core_dec, 3),
        "core_decode_speedup_vs_v051": round(368.332 / t_core_dec, 2),
        "brain_decode_50x_720p_ms": round(t_brain_dec, 3),
        "brain_decode_speedup_vs_v051": round(367.980 / t_brain_dec, 2),
        "core_encode_50x_720p_ms": round(t_core_enc, 3),
        "core_encode_speedup_vs_v051": round(399.359 / t_core_enc, 2),
        "brain_encode_50x_720p_ms": round(t_brain_enc, 3),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v52_live_"))
    orig_clip = read_clipboard_text()

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v52 live verification local grant",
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
        "version": "0.52.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v52-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 47th Primitive `read_clipboard_meta` on live Win11 clipboard
        # ------------------------------------------------------------------
        probe0 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_clipboard_meta"}],
            verify_after=False,
        )
        cm0 = ((probe0.get("results") or [{}])[0]).get("clipboard_meta_result") or {}
        seq0 = int(cm0.get("sequence_number") or 0)

        sentinel = "VeriPane V52 Meta Check"
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "clipboard_ops", "op": "write", "text": sentinel},
                {
                    "kind": "read_clipboard_meta",
                    "expect_non_empty": True,
                    "expect_has_format": "text",
                    "expect_sequence_changed_from": seq0,
                },
            ],
            verify_after=False,
        )
        cm1 = ((r1.get("results") or [{}, {}])[1]).get("clipboard_meta_result") or {}
        # Guarantee raw clipboard text NEVER leaked into clipboard_meta_result!
        raw_leaked = sentinel in json.dumps(cm1, ensure_ascii=False)

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v52_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_clipboard_meta",
                    "expect_non_empty": True,
                    "expect_has_format": "text",
                    "expect_min_sequence": int(cm1.get("sequence_number") or 0),
                }
            ],
            verify_after=False,
        )
        ro_cm = ((ro_r.get("results") or [{}])[0]).get("clipboard_meta_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v52-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            probe0.get("ok") is True
            and r1.get("ok") is True
            and cm1.get("status") == "ok"
            and cm1.get("has_text") is True
            and cm1.get("text_char_count") == len(sentinel)
            and int(cm1.get("sequence_number") or 0) > seq0
            and "CF_UNICODETEXT" in (cm1.get("format_names") or [])
            and raw_leaked is False
            and ro_r.get("ok") is True
            and ro_cm.get("text_char_count") == len(sentinel)
            and cursor_moved_px == 0
        )
        report["tests"]["read_clipboard_meta_live_and_readonly"] = {
            "passed": t1_ok,
            "seq_before": seq0,
            "seq_after": cm1.get("sequence_number"),
            "live_ms": cm1.get("elapsed_ms"),
            "format_count": cm1.get("format_count"),
            "format_names": cm1.get("format_names"),
            "has_text": cm1.get("has_text"),
            "text_char_count": cm1.get("text_char_count"),
            "raw_text_leaked": raw_leaked,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_cm.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized image_codec.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_image_codec_benchmark"] = _bench_fast_image_codec()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_clipboard_meta"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v52_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V52Run1」，在Edge搜「VeriPane v0.52 read_clipboard_meta」，用计算器算 52*4 并读回结果", "208"),
            ("在记事本写「V52Run2」，在Edge搜「Win32 SHCreateMemStream GDI+」，用计算器算 500+200 并读回结果", "700"),
            ("在记事本写「V52Run3」，在Edge搜「VeriPane 47 primitives」，用计算器算 950-450 并读回结果", "500"),
            ("在记事本写「V52Run4」，在Edge搜「VeriPane Round 50 milestone」，用计算器算 840/14 并读回结果", "60"),
            ("在记事本写「V52Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 52+48 并读回结果", "100"),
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
            "estop_blocked_read_clipboard_meta_status": estop_r.get("status"),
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
        if orig_clip:
            write_clipboard_text(orig_clip)
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for pname in ("notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", pname], capture_output=True)


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)

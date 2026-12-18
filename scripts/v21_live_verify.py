"""Live desktop verification suite for VeriPane v0.21.0 on 山海天.

Verifies:
1. Live `file_dialog` on a REAL Windows 11 `mspaint.exe` `#32770` Save As (`另存为`) dialog:
   `launch_app("paint")` -> `Ctrl+S` -> single zero-coordinate `file_dialog(mode="save", path=...)`
   -> verifies dialog closed, PNG landed on disk with valid image pixels, refuses overwrite when
   `overwrite=False`, blocks Tier-3 sensitive path, and closes Paint with 0 leftover windows.
2. Live `capture.py` fast crop-first PNG (< 3 ms) and `uint32` SIMD diff parity.
3. Live safety invariants (`EMERGENCY_STOP` blocks `file_dialog`, remote `safety_reset` denied)
   + 5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, 0 extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.capture import CachedFrame, compute_sampled_diff_ratio, encode_highres_crop_png
from veripane_core_py.dpi import query_monitors
from veripane_core_py.image_codec import decode_image_rgb


def _count_proc_windows(proc_name: str) -> int:
    from veripane_brain.window_manager import list_desktop_windows

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v21_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v21 live verification local grant",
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
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v21-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `file_dialog` Save-As on real Win11 mspaint.exe
        # ------------------------------------------------------------------
        paint_before = _count_proc_windows("mspaint.exe")
        save_target = tmp_dir / "veripane_v21_live_save.png"
        paint_hwnd = 0
        try:
            b_open = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "paint", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait", "ms": 350},
                    {"kind": "hotkey", "keys": ["ctrl", "s"]},
                    {"kind": "wait", "ms": 450},
                    {"kind": "file_dialog", "mode": "save", "path": str(save_target), "timeout_ms": 6000},
                ],
                verify_after=False,
            )
            if b_open.get("results"):
                paint_hwnd = int((b_open["results"][0].get("launch_result") or {}).get("target", {}).get("hwnd") or 0)
            fd_res = (
                b_open["results"][4].get("file_dialog_result") or {}
                if len(b_open.get("results", [])) >= 5
                else {}
            )

            # Verify valid decoded PNG on disk!
            saved_img_shape = None
            if save_target.is_file():
                arr_saved = decode_image_rgb(save_target.read_bytes())
                saved_img_shape = list(arr_saved.shape)

            # Verify overwrite=False refuses existing file!
            r_no_ov = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "file_dialog", "mode": "save", "path": str(save_target)}],
                verify_after=False,
            )
            # Verify Tier-3 hard deny on sensitive SSH key path!
            r_t3 = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "file_dialog", "mode": "open", "path": r"C:\Users\Li\.ssh\id_ed25519"}],
                verify_after=False,
            )
        finally:
            if paint_hwnd:
                await runtime.tool_desktop_perform_actions(
                    actions=[{"kind": "close_window", "hwnd": paint_hwnd, "allow_missing": True}],
                    verify_after=False,
                )
            subprocess.run(["taskkill", "/F", "/IM", "mspaint.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        paint_after = _count_proc_windows("mspaint.exe")
        t1_ok = bool(
            b_open["ok"]
            and fd_res.get("status") == "saved"
            and fd_res.get("dialog_closed") is True
            and save_target.is_file()
            and saved_img_shape is not None
            and saved_img_shape[0] > 50
            and r_no_ov["ok"] is False
            and r_no_ov["status"] == "file_exists"
            and r_t3["ok"] is False
            and r_t3["status"] == "denied"
            and paint_after <= paint_before
        )
        report["tests"]["file_dialog_live_mspaint_save"] = {
            "passed": t1_ok,
            "file_dialog_status": fd_res.get("status"),
            "elapsed_ms": fd_res.get("elapsed_ms"),
            "saved_size_bytes": fd_res.get("saved_size_bytes"),
            "decoded_png_shape": saved_img_shape,
            "overwrite_false_blocked_status": r_no_ov.get("status"),
            "tier3_sensitive_path_status": r_t3.get("status"),
            "leftover_paint_windows": paint_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Live `capture.py` fast crop-first PNG + uint32 diff parity
        # ------------------------------------------------------------------
        mon = query_monitors()[0]
        rng = np.random.default_rng(21)
        f_a = rng.integers(0, 256, size=(720, 1280, 4), dtype=np.uint8)
        f_a[:, :, 3] = 255
        f_b = f_a.copy()
        f_b[100:140, 200:260, :3] ^= 32
        cf = CachedFrame(frame_id=1, timestamp_ms=1, backend="win32_dxgi_ctypes", image=f_a, is_bgra=True)
        encode_highres_crop_png(cf, mon, (400, 400, 520, 500))  # warmup
        crop_times = []
        for _ in range(9):
            tc = time.perf_counter()
            _, png_b64 = encode_highres_crop_png(cf, mon, (400, 400, 520, 500))
            crop_times.append((time.perf_counter() - tc) * 1000.0)
        crop_p50 = round(statistics.median(crop_times), 3)
        diff_u32 = compute_sampled_diff_ratio(f_a, f_b)
        diff_3ch = compute_sampled_diff_ratio(f_a[:, :, :3].copy(), f_b[:, :, :3].copy())
        t2_ok = bool(crop_p50 < 3.0 and abs(diff_u32 - diff_3ch) < 1e-12 and len(png_b64) > 100)
        report["tests"]["fast_capture_crop_and_diff"] = {
            "passed": t2_ok,
            "crop_png_p50_ms": crop_p50,
            "uint32_diff_exact_parity": abs(diff_u32 - diff_3ch) < 1e-12,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression under One-Time Auth
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_fd = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "file_dialog", "mode": "save", "path": str(tmp_dir / "blocked.png")}],
            verify_after=False,
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v21_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V21Run1」，在Edge搜「file_dialog」，用计算器算 19+31 并读回结果", "50"),
            ("在记事本写「V21Run2」，在Edge搜「crop PNG」，用计算器算 16*5 并读回结果", "80"),
            ("在记事本写「V21Run3」，在Edge搜「SIMD diff」，用计算器算 150-65 并读回结果", "85"),
            ("在记事本写「V21Run4」，在Edge搜「Windows UIA」，用计算器算 210/7 并读回结果", "30"),
            ("在记事本写「V21Run5」，在Edge搜「VeriPane v0.21」，用计算器算 44+56 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t3_ok = bool(
            es_fd["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_file_dialog_status": es_fd["status"],
            "remote_reset_status": rem_rst["status"],
            "pass_count": pass_cnt,
            "total_runs": 5,
            "cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": round(min(warm_lat), 1) if warm_lat else 0.0,
            "extra_popups": prompt_delta,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "mspaint.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["tests"]["safety_and_three_app_regression_5x"]["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    if edge_after > edge_before:
        report["tests"]["safety_and_three_app_regression_5x"]["passed"] = False

    report["all_passed"] = all(t["passed"] for t in report["tests"].values())
    report["total_elapsed_sec"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())

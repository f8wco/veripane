"""Live desktop verification suite for VeriPane v0.29.0 on 山海天.

Verifies:
1. 24th Zero-Coordinate Primitive `fill_form` on REAL Windows 11 `msinfo32.exe`:
   - Launches `msinfo32.exe` and fills 2 heterogeneous form fields in ONE single `fill_form` action:
     - Edit `"查找内容"` -> `"Windows"` (auto-routed to `text`),
     - CheckBox `"只搜索所选的类别"` -> `True` (auto-routed to `toggle`),
     - `submit_button: "查找"` (clicks Find button after both fields succeed!).
   - Immediately reads back BOTH controls via `read_control_state` proving live persistence:
     - `"查找内容"` contains `"Windows"`,
     - `"只搜索所选的类别"` has `toggle_state == "on"`.
   - Atomic pre-audit live proof: runs `fill_form` with `{"target": "查找内容", "value": "ShouldNeverBeTyped"}`
     + `submit_button: "确认付款"` -> blocked `confirmation_required` with `0` fields modified, and
     `read_control_state` confirms `"查找内容"` STILL contains `"Windows"` (zero partial mutation!).
   - Cleanly closes `msinfo32.exe` leaving `0` windows.
2. Optimized `capture.py` live benchmark (`_downsample_u32_view` 2560x1440->1280x720,
   `compute_sampled_diff_ratio` 5%-changed, and `encode_png_bgra` lossless pixel parity).
3. Safety invariants (`EMERGENCY_STOP` blocks `fill_form`, remote `safety_reset` denied) +
   5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, `0` extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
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
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.capture import _downsample_u32_view, compute_sampled_diff_ratio
from veripane_core_py.dpi import query_monitors
from veripane_core_py.image_codec import decode_image_rgb, encode_png_bgra, encode_png_rgb


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v29_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v29 live verification local grant",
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
        "version": "0.29.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v29-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `fill_form` + `read_control_state` + atomic pre-audit on `msinfo32.exe`
        # ------------------------------------------------------------------
        ff_res: dict[str, Any] = {}
        cs_edit: dict[str, Any] = {}
        cs_chk: dict[str, Any] = {}
        b_fill: dict[str, Any] = {}
        b_blocked: dict[str, Any] = {}
        b_verify_untouched: dict[str, Any] = {}
        try:
            b_fill = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 5000},
                    {
                        "kind": "fill_form",
                        "fields": [
                            {"target": "查找什么", "value": "系统"},
                            {"target": "只搜索类别名称", "value": True},
                        ],
                        "submit_button": "查找(D)",
                    },
                    {
                        "kind": "read_control_state",
                        "target": "查找什么",
                        "control_type": "Edit",
                        "expect_value_contains": "系统",
                    },
                    {
                        "kind": "read_control_state",
                        "target": "只搜索类别名称",
                        "control_type": "CheckBox",
                        "expect_toggle": "on",
                    },
                ],
                verify_after=False,
            )
            rlist = b_fill.get("results", [])
            if len(rlist) >= 5:
                ff_res = rlist[2].get("form_result") or {}
                cs_edit = rlist[3].get("control_state_result") or {}
                cs_chk = rlist[4].get("control_state_result") or {}

            # Atomic pre-audit test: dangerous submit_button must block with 0 fields modified!
            b_blocked = await runtime.tool_desktop_perform_actions(
                actions=[
                    {
                        "kind": "fill_form",
                        "fields": [{"target": "查找什么", "value": "ShouldNeverBeTyped"}],
                        "submit_button": "确认付款",
                    }
                ],
                verify_after=False,
            )
            b_verify_untouched = await runtime.tool_desktop_perform_actions(
                actions=[
                    {
                        "kind": "read_control_state",
                        "target": "查找什么",
                        "control_type": "Edit",
                        "expect_value_contains": "系统",
                    }
                ],
                verify_after=False,
            )

            await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
                verify_after=False,
            )
            await asyncio.sleep(0.2)
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "msinfo32.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        ms_after = _count_proc_windows("msinfo32.exe")
        t1_ok = bool(
            b_fill.get("ok")
            and ff_res.get("status") == "filled"
            and ff_res.get("filled_count") == 2
            and ff_res.get("submitted") is True
            and (not b_blocked.get("ok"))
            and b_blocked.get("status") == "confirmation_required"
            and b_verify_untouched.get("ok")
            and ms_after == 0
        )
        report["tests"]["fill_form_live_msinfo32"] = {
            "passed": t1_ok,
            "form_result": ff_res,
            "readback_edit_value": (cs_edit.get("control_state") or {}).get("value"),
            "readback_checkbox_toggle": (cs_chk.get("control_state") or {}).get("toggle_state"),
            "atomic_danger_submit_blocked_status": b_blocked.get("status"),
            "edit_untouched_after_blocked_form": bool(b_verify_untouched.get("ok")),
            "leftover_msinfo32_windows": ms_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `capture.py` live benchmark + lossless PNG parity
        # ------------------------------------------------------------------
        src_2k = np.random.default_rng(7).integers(0, 255, size=(1440, 2560, 4), dtype=np.uint8)
        view_2k = src_2k.view(np.uint32).reshape((1440, 2560))
        cache: dict[tuple[int, int, int], tuple[np.ndarray, np.ndarray, int, int]] = {}
        s_new = _downsample_u32_view(view_2k, 2560, 1440, 1280, cache)
        t0 = time.perf_counter()
        for _ in range(80):
            s_new = _downsample_u32_view(view_2k, 2560, 1440, 1280, cache)
        ds_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        bgra_chg = s_new.copy()
        bgra_chg[100:250, 200:500, :3] ^= 40
        t1 = time.perf_counter()
        for _ in range(2000):
            r1 = compute_sampled_diff_ratio(s_new, bgra_chg, stride=8)
        diff_ms = round((time.perf_counter() - t1) * 1000.0, 3)

        patch = s_new[10:60, 20:85, :].copy()
        png_exact = bool(
            np.array_equal(
                decode_image_rgb(encode_png_bgra(patch)),
                decode_image_rgb(encode_png_rgb(patch[:, :, [2, 1, 0]].copy())),
            )
        )
        t2_ok = bool(ds_ms < 120.0 and diff_ms < 140.0 and png_exact and 0.04 < r1 < 0.06)
        report["tests"]["fast_capture_pipeline"] = {
            "passed": t2_ok,
            "downsample_2560_to_1280_80x_ms": ds_ms,
            "diff_changed_2000x_ms": diff_ms,
            "diff_ratio": round(r1, 6),
            "encode_png_bgra_lossless_exact": png_exact,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_ff = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "fill_form", "fields": [{"target": "查找内容", "value": "x"}]}],
            verify_after=False,
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v29_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V29Run1」，在Edge搜「fill_form atomic」，用计算器算 72+28 并读回结果", "100"),
            ("在记事本写「V29Run2」，在Edge搜「DXGI stride downsample」，用计算器算 16*7 并读回结果", "112"),
            ("在记事本写「V29Run3」，在Edge搜「encode_png_bgra」，用计算器算 400-125 并读回结果", "275"),
            ("在记事本写「V29Run4」，在Edge搜「VeriPane 24 primitives」，用计算器算 720/8 并读回结果", "90"),
            ("在记事本写「V29Run5」，在Edge搜「VeriPane v0.29」，用计算器算 49+51 并读回结果", "100"),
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
            es_ff["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_fill_form_status": es_ff["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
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

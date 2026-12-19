"""Live desktop verification suite for VeriPane v0.86.0 (Round 84 — 81 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 81st Zero-Coordinate Primitive `read_display_color_and_icm_profile`:
   - Queries live desktop color depth (`BITSPIXEL`/`COLORRES`), ICM profile presence/custom-vs-sRGB
     classification, Windows Color Filters (`Grayscale`/`Inverted`/color-blind modes), Magnifier
     inversion, WCAG window contrast ratio, and `pixel_colors_untransformed` via pre-bound
     Microsoft-signed `user32.dll` + `gdi32.dll` + HKCU `winreg` with zero screenshots, zero cursor
     movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_display_color_and_icm_profile` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for ALL 12 first core `control_state.py` UI-inspection parsers
   (`read_control_state` -> `read_cursor_state`) upgraded to C `member_descriptor.__set__` fast slot
   factories vs measured v0.85.0 BEFORE baselines + warm raw `read_win32_display_color_and_icm_profile()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_display_color_and_icm_profile`, remote
   `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`,
   `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.control_state import (  # noqa: E402
    parse_read_active_dialog_spec,
    parse_read_caret_position_spec,
    parse_read_control_state_spec,
    parse_read_control_tree_spec,
    parse_read_cursor_state_spec,
    parse_read_focused_control_spec,
    parse_read_pixel_color_spec,
    parse_read_progress_bar_spec,
    parse_read_scroll_position_spec,
    parse_read_status_bar_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_display_color_and_icm_profile  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_cslot_12_core_cs_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(300):
            fn()
        ts = []
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[2]

    cases = [
        ("read_control_state", lambda: parse_read_control_state_spec({"kind": "read_control_state", "target": "Save"}), 18.038, 15.5),
        ("read_focused_control", lambda: parse_read_focused_control_spec({"kind": "read_focused_control"}), 8.884, 8.2),
        ("read_text_selection", lambda: parse_read_text_selection_spec({"kind": "read_text_selection"}), 8.030, 7.4),
        ("read_control_tree", lambda: parse_read_control_tree_spec({"kind": "read_control_tree", "max_depth": 3}), 12.680, 10.5),
        ("read_active_dialog", lambda: parse_read_active_dialog_spec({"kind": "read_active_dialog"}), 7.223, 6.8),
        ("read_caret_position", lambda: parse_read_caret_position_spec({"kind": "read_caret_position"}), 5.259, 5.1),
        ("read_status_bar", lambda: parse_read_status_bar_spec({"kind": "read_status_bar"}), 7.209, 6.8),
        ("read_pixel_color", lambda: parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 500, "y": 500}), 14.593, 12.5),
        ("read_progress_bar", lambda: parse_read_progress_bar_spec({"kind": "read_progress_bar"}), 8.986, 8.2),
        ("read_tooltip", lambda: parse_read_tooltip_spec({"kind": "read_tooltip"}), 6.190, 5.9),
        ("read_scroll_position", lambda: parse_read_scroll_position_spec({"kind": "read_scroll_position"}), 12.948, 10.5),
        ("read_cursor_state", lambda: parse_read_cursor_state_spec({"kind": "read_cursor_state"}), 6.040, 5.8),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_display_color_and_icm_profile()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_display_color_and_icm_profile()
        assert isinstance(res_raw, dict)
    out["raw_display_color_icm_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v86_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v86 live verification local grant",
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
        "version": "0.86.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v86-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 81st Primitive `read_display_color_and_icm_profile`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_display_color_and_icm_profile",
                    "expect_pixel_colors_untransformed": True,
                }
            ],
            verify_after=False,
        )
        ci1 = ((r1.get("results") or [{}])[0]).get("display_color_icm_result") or {}

        runtime.auth.revoke_one_time(reason="v86_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_display_color_and_icm_profile"}],
            verify_after=False,
        )
        ro_ci = ((ro_r.get("results") or [{}])[0]).get("display_color_icm_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v86-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ci1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("c:\\", ".icm", ".icc", "edid", "serial", "username")
        )
        t1_ok = bool(
            r1.get("ok")
            and ci1.get("ok")
            and ro_r.get("ok")
            and ro_ci.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and int(ci1.get("bits_per_pixel") or 0) >= 24
            and ci1.get("is_true_color") is True
            and ci1.get("pixel_colors_untransformed") is True
            and len(_SEMANTIC_PARSERS) >= 81
        )
        report["tests"]["read_display_color_and_icm_profile_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ci1.get("elapsed_ms") or 0.0), 2),
            "bits_per_pixel": ci1.get("bits_per_pixel"),
            "color_resolution_bits": ci1.get("color_resolution_bits"),
            "is_true_color": ci1.get("is_true_color"),
            "has_icm_profile": ci1.get("has_icm_profile"),
            "is_custom_non_srgb_icm": ci1.get("is_custom_non_srgb_icm"),
            "color_filter_active": ci1.get("color_filter_active"),
            "color_filter_mode": ci1.get("color_filter_mode"),
            "magnifier_color_inversion_active": ci1.get("magnifier_color_inversion_active"),
            "system_window_contrast_ratio": ci1.get("system_window_contrast_ratio"),
            "pixel_colors_untransformed": ci1.get("pixel_colors_untransformed"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ci.get("ok")),
            "readonly_ms": round(float(ro_ci.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated First 12 Core control_state.py C-Slot Parsers
        # ------------------------------------------------------------------
        report["tests"]["fast_cslot_12_core_cs_parsers"] = _bench_cslot_12_core_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_display_color_and_icm_profile"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v86_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V86Run1」，在Edge搜「VeriPane v0.86 Round 84」，用计算器算 86*5 并读回结果", "430"),
            ("在记事本写「V86Run2」，在Edge搜「VeriPane read_display_color_and_icm_profile」，用计算器算 860+140 并读回结果", "1000"),
            ("在记事本写「V86Run3」，在Edge搜「VeriPane 81 primitives」，用计算器算 960-100 并读回结果", "860"),
            ("在记事本写「V86Run4」，在Edge搜「VeriPane ColorFiltering ICM」，用计算器算 1290/15 并读回结果", "86"),
            ("在记事本写「V86Run5」，在Edge搜「VeriPane sub-us C-slot」，用计算器算 81+19 并读回结果", "100"),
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
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass

    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
    return report


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    sys.exit(0 if rep["all_passed"] else 1)

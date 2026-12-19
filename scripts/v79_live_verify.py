"""Live desktop verification suite for VeriPane v0.79.0 (Round 77 — 74 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 74th Zero-Coordinate Primitive `read_taskbar_and_shell_settings`:
   - Queries live Windows Taskbar dock edge, exact pixel & normalized geometry, auto-hide state,
     center/left alignment, search-box mode, and Explorer file-extension/hidden-file settings via
     pure Microsoft-signed `shell32.dll` + `user32.dll` + `winreg` with zero screenshots and strict
     zero PII (never touches pinned apps, recent files, Jump Lists, or usernames).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_taskbar_and_shell_settings` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for the first 10 UI/control inspection parsers in
   `control_state.py` vs pre-Round-77 baselines on `山海天`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_taskbar_and_shell_settings`, remote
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
    parse_read_focused_control_spec,
    parse_read_pixel_color_spec,
    parse_read_progress_bar_spec,
    parse_read_status_bar_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_taskbar_and_shell_settings  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_10_cs_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(200):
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
        ("read_control_state", lambda: parse_read_control_state_spec({"kind": "read_control_state", "target": "Save", "control_type": "Button"}), 38.117, 27.0),
        ("read_focused_control", lambda: parse_read_focused_control_spec({"kind": "read_focused_control", "include_value": True}), 21.012, 16.0),
        ("read_text_selection", lambda: parse_read_text_selection_spec({"kind": "read_text_selection", "max_chars": 1000}), 18.755, 14.5),
        ("read_control_tree", lambda: parse_read_control_tree_spec({"kind": "read_control_tree", "max_depth": 3, "max_nodes": 60}), 24.680, 18.5),
        ("read_active_dialog", lambda: parse_read_active_dialog_spec({"kind": "read_active_dialog", "require_dialog": False}), 15.494, 12.0),
        ("read_caret_position", lambda: parse_read_caret_position_spec({"kind": "read_caret_position", "require_caret": True}), 10.608, 8.5),
        ("read_status_bar", lambda: parse_read_status_bar_spec({"kind": "read_status_bar", "max_segments": 10}), 15.491, 12.0),
        ("read_pixel_color", lambda: parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 500, "y": 500}), 30.177, 21.0),
        ("read_progress_bar", lambda: parse_read_progress_bar_spec({"kind": "read_progress_bar", "target": "Download"}), 18.877, 14.5),
        ("read_tooltip", lambda: parse_read_tooltip_spec({"kind": "read_tooltip", "require_found": True}), 13.227, 10.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_taskbar_and_shell_settings()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(50):
        res_raw = read_win32_taskbar_and_shell_settings()
        assert isinstance(res_raw, dict)
    out["raw_taskbar_shell_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 50.0, 3)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v79_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v79 live verification local grant",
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
        "version": "0.79.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v79-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 74th Primitive `read_taskbar_and_shell_settings`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_taskbar_and_shell_settings",
                    "expect_taskbar_edge": "bottom",
                    "expect_auto_hide": False,
                }
            ],
            verify_after=False,
        )
        tb1 = ((r1.get("results") or [{}])[0]).get("taskbar_shell_result") or {}

        runtime.auth.revoke_one_time(reason="v79_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_taskbar_and_shell_settings"}],
            verify_after=False,
        )
        ro_tb = ((ro_r.get("results") or [{}])[0]).get("taskbar_shell_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v79-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(tb1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("pinned_apps", "recent_files", "jumplist", "username", "c:\\users")
        )
        t1_ok = bool(
            r1.get("ok")
            and tb1.get("ok")
            and ro_r.get("ok")
            and ro_tb.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and tb1.get("taskbar_edge") == "bottom"
            and int(tb1.get("taskbar_height_px") or 0) > 0
        )
        report["tests"]["read_taskbar_and_shell_settings_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(tb1.get("elapsed_ms") or 0.0), 2),
            "taskbar_edge": tb1.get("taskbar_edge"),
            "taskbar_rect_px": tb1.get("taskbar_rect_px"),
            "taskbar_rect_norm": tb1.get("taskbar_rect_norm"),
            "taskbar_height_px": tb1.get("taskbar_height_px"),
            "taskbar_auto_hide": tb1.get("taskbar_auto_hide"),
            "taskbar_alignment": tb1.get("taskbar_alignment"),
            "search_box_mode": tb1.get("search_box_mode"),
            "show_file_extensions": tb1.get("show_file_extensions"),
            "show_hidden_files": tb1.get("show_hidden_files"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_tb.get("ok")),
            "readonly_ms": round(float(ro_tb.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 10 Control-State Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_10_cs_parsers_benchmarks"] = _bench_fast_10_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_taskbar_and_shell_settings"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v79_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V79Run1」，在Edge搜「VeriPane v0.79 Round 77」，用计算器算 79*5 并读回结果", "395"),
            ("在记事本写「V79Run2」，在Edge搜「VeriPane read_taskbar_and_shell_settings」，用计算器算 790+210 并读回结果", "1000"),
            ("在记事本写「V79Run3」，在Edge搜「VeriPane SHAppBarMessage」，用计算器算 990-200 并读回结果", "790"),
            ("在记事本写「V79Run4」，在Edge搜「VeriPane 74 primitives」，用计算器算 1185/15 并读回结果", "79"),
            ("在记事本写「V79Run5」，在Edge搜「VeriPane fast cs parsers」，用计算器算 79+21 并读回结果", "100"),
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

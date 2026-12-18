"""Live desktop verification suite for VeriPane v0.41.0 (Round 39 — 36 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 36th Zero-Coordinate Primitive `read_caret_position` on real Windows 11 `Notepad.exe` (`RichEditD2DPT`):
   - Step 1: Launch `Notepad.exe`, focus `Document` via `focus_control`, type `"V41Caret "`, call
     `read_caret_position(require_caret=True)` -> asserts `status == "caret_found"`, `has_caret == True`,
     `is_editing_text == True`, valid screen/normalized caret coordinates via COM UIA `TextPattern2`!
   - Step 2: Type `"MOVED_RIGHT_12345"` and call `read_caret_position(require_caret=True)` again ->
     proves the live caret physical X coordinate advances rightward (`caret_x2_px > caret_x1_px`)!
   - Step 3: Revoke One-Time Auth (`read_only_mode`) and call `read_caret_position(require_caret=True)` ->
     proves read-only mode succeeds (`allowed_in_read_only_mode == True`) with **`cursor_moved_px == 0`**!
   - Cleanly closes `Notepad.exe` (`0` leftovers).
2. Optimized `grounding.py` single-pass zero-allocation O(N) UIA matching benchmarks vs `v0.40.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_caret_position`, remote `safety_reset` denied) +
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

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.grounding import find_matching_uia_element, snap_action_with_uia  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import ClickAction, UiaElementInfo  # noqa: E402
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


def _bench_fast_grounding() -> dict[str, Any]:
    ctypes_pool = ["Button", "Text", "Edit", "MenuItem", "Pane", "ListItem", "CheckBox", "Group", "TabItem", "Custom"]
    els = []
    for i in range(120):
        col = i % 10
        row = i // 10
        x1, y1 = col * 95 + 10, row * 75 + 10
        x2, y2 = x1 + 80, y1 + 55
        els.append(
            UiaElementInfo(
                name=f"Control Item {i}" if i != 57 else "Save Document",
                control_type=ctypes_pool[i % len(ctypes_pool)],
                automation_id=f"aid_{i}",
                bbox_norm=(x1, y1, x2, y2),
                bbox_px=(x1 * 2, y1 * 2, x2 * 2, y2 * 2),
                is_enabled=(i % 11 != 0),
            )
        )

    m1 = find_matching_uia_element(680, 400, els, target_text="Save Document")
    m2 = snap_action_with_uia(ClickAction(x=680, y=400), els, target_text="Save Document")

    t_find, t_snap = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(1250):
            find_matching_uia_element(680, 400, els, target_text="Save Document")
            find_matching_uia_element(230, 180, els, target_text="")
            find_matching_uia_element(295, 190, els, target_text="")
            find_matching_uia_element(12, 12, els, target_text="NonExistentLabel")
        t_find.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            snap_action_with_uia(ClickAction(x=680, y=400), els, target_text="Save Document")
            snap_action_with_uia(ClickAction(x=230, y=180), els, target_text="")
        t_snap.append((time.perf_counter() - t0) * 1000.0)

    t_find.sort()
    t_snap.sort()
    passed = bool(
        m1 is not None
        and m1.name == "Save Document"
        and m2.matched_uia is not None
        and m2.matched_uia.name == "Save Document"
        and t_find[1] < 85.0
        and t_snap[1] < 45.0
    )
    return {
        "passed": passed,
        "find_matching_120el_x5000_ms": round(t_find[1], 3),
        "find_speedup_vs_v040": round(158.532 / t_find[1], 2),
        "snap_action_120el_x2000_ms": round(t_snap[1], 3),
        "snap_speedup_vs_v040": round(67.236 / t_snap[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v41_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v41 live verification local grant",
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
        "version": "0.41.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v41-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_caret_position` on Windows 11 `Notepad.exe`
        # ------------------------------------------------------------------
        # Start clean Notepad window
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "reuse_existing": False, "wait_ms": 5000},
                {"kind": "focus_control", "control_type": "Document"},
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "hotkey", "keys": ["backspace"]},
                {"kind": "type_text", "text": "V41Caret "},
                {"kind": "wait", "ms": 80},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"Notepad setup failed: {launch_r}"

        pos_before = _get_cursor_pos()

        c1_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_caret_position", "require_caret": True}],
            verify_after=False,
        )
        c1 = ((c1_r.get("results") or [{}])[0]).get("caret_position_result") or {}

        # Type additional text and prove caret X physically advances rightward!
        type_more = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "type_text", "text": "MOVED_RIGHT_12345"},
                {"kind": "wait", "ms": 80},
                {"kind": "read_caret_position", "require_caret": True},
            ],
            verify_after=False,
        )
        c2 = ((type_more.get("results") or [{}, {}, {}])[2]).get("caret_position_result") or {}

        # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_caret_position!
        runtime.auth.revoke_one_time(reason="v41_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_caret_position", "require_caret": True}],
            verify_after=False,
        )
        ro_c = ((ro_r.get("results") or [{}])[0]).get("caret_position_result") or {}

        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v41-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        np_left = _count_proc_windows("Notepad.exe")

        x1_px = int((c1.get("caret_rect_px") or [0])[0])
        x2_px = int((c2.get("caret_rect_px") or [0])[0])

        t1_ok = bool(
            c1_r.get("ok") is True
            and c1.get("status") == "caret_found"
            and c1.get("has_caret") is True
            and c1.get("is_editing_text") is True
            and x1_px > 0
            and type_more.get("ok") is True
            and c2.get("status") == "caret_found"
            and x2_px > x1_px
            and ro_r.get("ok") is True
            and ro_c.get("status") == "caret_found"
            and cursor_moved_px == 0
            and np_left == 0
        )
        report["tests"]["read_caret_position_live_and_readonly"] = {
            "passed": t1_ok,
            "caret_1_ms": c1.get("elapsed_ms"),
            "caret_1_rect_px": c1.get("caret_rect_px"),
            "caret_1_point_norm": c1.get("caret_point_norm"),
            "caret_1_source": c1.get("source_used"),
            "caret_2_ms": c2.get("elapsed_ms"),
            "caret_2_rect_px": c2.get("caret_rect_px"),
            "caret_2_point_norm": c2.get("caret_point_norm"),
            "caret_advanced_dx_px": x2_px - x1_px,
            "readonly_caret_ms": ro_c.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_c.get("status") == "caret_found"),
            "cursor_moved_px": cursor_moved_px,
            "notepad_leftover_windows": np_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `grounding.py` Single-Pass Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_grounding_single_pass_bench"] = _bench_fast_grounding()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_cp = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_caret_position"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v41_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V41Run1」，在Edge搜「VeriPane v0.41 read_caret_position」，用计算器算 18*5 并读回结果", "90"),
            ("在记事本写「V41Run2」，在Edge搜「COM UIA TextPattern2 GetCaretRange」，用计算器算 510+90 并读回结果", "600"),
            ("在记事本写「V41Run3」，在Edge搜「VeriPane 36 primitives」，用计算器算 740-240 并读回结果", "500"),
            ("在记事本写「V41Run4」，在Edge搜「VeriPane fast grounding」，用计算器算 630/7 并读回结果", "90"),
            ("在记事本写「V41Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 48+52 并读回结果", "100"),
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
            es_cp["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_caret_status": es_cp["status"],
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

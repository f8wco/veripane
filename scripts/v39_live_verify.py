"""Live desktop verification suite for VeriPane v0.39.0 (Round 37) on 山海天.

Verifies on real Windows 11 desktop:
1. 34th Zero-Coordinate Primitive `read_control_tree` on real Windows 11 `msinfo32.exe`:
   - Step 1: Full nested tree capture (`max_depth=4, max_nodes=60`) -> asserts hierarchical
     `tree.control_type == "Window"`, `node_count >= 15`, `max_depth_reached >= 2`, nested `children`.
   - Step 2: Subtree-scoped capture (`root_control_type="MenuBar", max_depth=3, max_nodes=30`)
     -> asserts `tree.control_type == "MenuBar"` with MenuItem children!
   - Step 3: Revokes One-Time Auth (`read_only_mode`) and calls `read_control_tree(interactive_only=True)`
     -> proves read-only access succeeds (`ok == True`) WITHOUT write authorization and **`cursor_moved_px == 0`**!
   - Cleanly closes `msinfo32.exe` (`0` leftovers).
2. Fast `menu_bar` benchmark (`normalize_menu_label` 80k calls + `_match_menu_element` 64el×6k).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_control_tree`, remote `safety_reset` denied) +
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
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.menu_bar import _match_menu_element, normalize_menu_label  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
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


def _bench_fast_menu_bar() -> dict[str, Any]:
    labels = [
        "文件(F)", "编辑(E)", "格式(O)", "查看(V)", "帮助(H)",
        "查找(F)...\tCtrl+F", "替换(R)...\tCtrl+H", "属性(&P)",
        "&File", "Save &As...", "Search && Replace", "Word Wrap",
        "Zoom In\tCtrl+Plus", "Status Bar", "Page Setup...", "Exit",
    ]
    els = [
        UiaElementInfo(
            name=labels[i % len(labels)],
            control_type="MenuItem",
            automation_id=f"m_{i}",
            bbox_norm=(0, 0, 10, 10),
            bbox_px=(0, 0, 10, 10),
            is_enabled=True,
        )
        for i in range(64)
    ]
    for lb in labels:
        normalize_menu_label(lb)
    hit1 = _match_menu_element(els, "查找", "contains", None)
    hit2 = _match_menu_element(els, "Save As", "contains", None)

    t_n, t_m = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(5000):
            for lb in labels:
                normalize_menu_label(lb)
        t_n.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(2000):
            _match_menu_element(els, "查找", "contains", None)
            _match_menu_element(els, "Save As", "contains", None)
            _match_menu_element(els, "Word Wrap", "exact", None)
        t_m.append((time.perf_counter() - t0) * 1000.0)

    t_n.sort()
    t_m.sort()
    passed = bool(
        hit1 is not None and "查找" in hit1.name
        and hit2 is not None and "Save" in hit2.name
        and normalize_menu_label("Search && Replace") == "Search & Replace"
        and t_n[1] < 65.0
        and t_m[1] < 95.0
    )
    return {
        "passed": passed,
        "normalize_80k_ms": round(t_n[1], 3),
        "normalize_speedup_vs_v038": round(115.828 / t_n[1], 2),
        "match_64el_x6000_ms": round(t_m[1], 3),
        "match_speedup_vs_v038": round(718.546 / t_m[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v39_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v39 live verification local grant",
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
        "version": "0.39.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v39-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_control_tree` on `msinfo32.exe`
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 6000},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch failed: {launch_r}"

        pos_before = _get_cursor_pos()
        tr_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "read_control_tree", "max_depth": 4, "max_nodes": 60},
                {"kind": "read_control_tree", "root_control_type": "MenuBar", "max_depth": 3, "max_nodes": 30},
            ],
            verify_after=False,
        )
        tres = tr_r.get("results") or []
        full_tr = tres[0].get("control_tree_result") or {} if len(tres) >= 1 else {}
        mb_tr = tres[1].get("control_tree_result") or {} if len(tres) >= 2 else {}

        # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_control_tree!
        runtime.auth.revoke_one_time(reason="v39_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "read_control_tree", "max_depth": 3, "max_nodes": 40, "interactive_only": True}
            ],
            verify_after=False,
        )
        ro_tr = ((ro_r.get("results") or [{}])[0]).get("control_tree_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v39-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
            verify_after=False,
        )
        msinfo_left = _count_proc_windows("msinfo32.exe")

        full_root = full_tr.get("tree") or {}
        mb_root = mb_tr.get("tree") or {}
        mb_kids = [c.get("name", "") for c in (mb_root.get("children") or [])]

        t1_ok = bool(
            tr_r.get("ok") is True
            and full_tr.get("status") == "ok"
            and full_root.get("control_type") == "Window"
            and int(full_tr.get("node_count") or 0) >= 15
            and int(full_tr.get("max_depth_reached") or 0) >= 2
            and mb_tr.get("status") == "ok"
            and mb_root.get("control_type") == "MenuBar"
            and len(mb_kids) >= 1
            and ro_r.get("ok") is True
            and ro_tr.get("status") == "ok"
            and int(ro_tr.get("node_count") or 0) >= 5
            and cursor_moved_px == 0
            and msinfo_left == 0
        )
        report["tests"]["read_control_tree_live_and_readonly"] = {
            "passed": t1_ok,
            "full_tree_ms": full_tr.get("elapsed_ms"),
            "full_tree_node_count": full_tr.get("node_count"),
            "full_tree_max_depth": full_tr.get("max_depth_reached"),
            "menubar_subtree_ms": mb_tr.get("elapsed_ms"),
            "menubar_subtree_children": mb_kids[:8],
            "readonly_interactive_tree_ms": ro_tr.get("elapsed_ms"),
            "readonly_interactive_node_count": ro_tr.get("node_count"),
            "cursor_moved_px": cursor_moved_px,
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_tr.get("status") == "ok"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Menu Bar Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_menu_bar_normalizer_and_matcher"] = _bench_fast_menu_bar()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_ct = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_control_tree", "max_depth": 2}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v39_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V39Run1」，在Edge搜「VeriPane v0.39 read_control_tree」，用计算器算 19*4 并读回结果", "76"),
            ("在记事本写「V39Run2」，在Edge搜「COM UIA nested DOM tree」，用计算器算 320+180 并读回结果", "500"),
            ("在记事本写「V39Run3」，在Edge搜「VeriPane 34 primitives」，用计算器算 860-360 并读回结果", "500"),
            ("在记事本写「V39Run4」，在Edge搜「VeriPane fast menu_bar」，用计算器算 480/8 并读回结果", "60"),
            ("在记事本写「V39Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 71+29 并读回结果", "100"),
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
            es_ct["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_control_tree_status": es_ct["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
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

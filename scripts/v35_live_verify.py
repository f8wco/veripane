"""Live desktop verification suite for VeriPane v0.35.0 (Milestone Round 33) on 山海天.

Verifies on real Windows 11 desktop:
1. 30th Zero-Coordinate Primitive `scroll_control` on real Windows 11 `msinfo32.exe`:
   - Resizes `msinfo32.exe` cleanly via `window_arrange` so the System Summary `List` is guaranteed
     vertically scrollable on a 2560x1440 display.
   - Records physical Win32 `GetCursorPos` BEFORE and AFTER all 5 `scroll_control` operations!
   - Step 1 (`ScrollPattern::SetScrollPercent`): `vertical_percent=100` -> `status == "scrolled"`,
     `after_vertical_percent > before_vertical_percent`, `cursor_moved == False`.
   - Step 2 (Idempotency): `vertical_percent=100` again -> `status == "already_at_position"`, `changed == False`.
   - Step 3 (`ScrollPattern::Scroll`): `direction="up"`, `amount="large"`, `count=1` -> `status == "scrolled"`,
     `after_vertical_percent < before_vertical_percent`.
   - Step 4 (`ScrollPattern::SetScrollPercent`): `vertical_percent=0` -> `after_vertical_percent <= 1.0`.
   - Step 5 (`ScrollItemPattern::ScrollIntoView`): brings an offscreen bottom `ListItem` (`"页面文件"`) into view
     with zero cursor movement (`status == "scrolled_into_view"`, `before_offscreen == True`, `after_offscreen == False`)!
   - Proves physical `cursor_moved_px == 0` across ALL 5 operations!
   - Verifies `read_only_mode` blocks `scroll_control` cleanly and `msinfo32.exe` closes with `0` leftovers.
2. Fast Recorder benchmark (`compile_events_to_playbook` 312ev×100 + `find_enclosing_uia_element` 120el×5000).
3. Safety invariants (`EMERGENCY_STOP` blocks `scroll_control`, remote `safety_reset` denied) +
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
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo  # noqa: E402
from veripane_brain.recorder import (  # noqa: E402
    RecordedRawEvent,
    compile_events_to_playbook,
    find_enclosing_uia_element,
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


def _bench_fast_recorder() -> dict[str, Any]:
    fg1 = ForegroundWindowInfo(hwnd=1001, pid=400, process_name="notepad.exe", window_title="Untitled - Notepad")
    fg2 = ForegroundWindowInfo(hwnd=1002, pid=401, process_name="msedge.exe", window_title="Docs - Edge")
    fg_t3 = ForegroundWindowInfo(hwnd=1003, pid=402, process_name="keepass.exe", window_title="KeePass")
    el_ed = UiaElementInfo(
        name="Search", control_type="Edit", automation_id="search_box",
        bbox_norm=(100, 100, 400, 140), bbox_px=(256, 144, 1024, 201), is_enabled=True,
    )
    el_btn = UiaElementInfo(
        name="Submit", control_type="Button", automation_id="btn_go",
        bbox_norm=(410, 100, 480, 140), bbox_px=(1050, 144, 1228, 201), is_enabled=True,
    )
    el_pwd = UiaElementInfo(
        name="Password", control_type="PasswordBox", automation_id="pwd",
        bbox_norm=(100, 200, 300, 240), bbox_px=(0, 0, 10, 10), is_enabled=True,
    )

    events: list[RecordedRawEvent] = []
    ts = 1000
    for i in range(10):
        fg = fg1 if i % 2 == 0 else fg2
        events.append(RecordedRawEvent(kind="click", timestamp_ms=ts, x_norm=200, y_norm=120, foreground=fg, target_element=el_ed))
        ts += 500
        for ch in "hello world 1234567890abc":
            events.append(RecordedRawEvent(kind="key_char", timestamp_ms=ts, char=ch, foreground=fg, target_element=el_ed))
            ts += 20
        events.append(RecordedRawEvent(kind="key_enter", timestamp_ms=ts, foreground=fg, target_element=el_ed))
        ts += 100
        events.append(RecordedRawEvent(kind="click", timestamp_ms=ts, x_norm=440, y_norm=120, foreground=fg, target_element=el_btn))
        ts += 600
        events.append(RecordedRawEvent(kind="scroll", timestamp_ms=ts, x_norm=440, y_norm=300, delta_y=-120, foreground=fg))
        ts += 100
        events.append(RecordedRawEvent(kind="scroll", timestamp_ms=ts, x_norm=440, y_norm=300, delta_y=-120, foreground=fg))
        ts += 700
    events.append(RecordedRawEvent(kind="key_char", timestamp_ms=ts, char="x", foreground=fg_t3))
    events.append(RecordedRawEvent(kind="key_char", timestamp_ms=ts + 10, char="y", foreground=fg1, target_element=el_pwd))

    els = [
        UiaElementInfo(
            name=f"w_{i}",
            control_type="Button" if i % 3 == 0 else "Pane",
            automation_id=f"id_{i}",
            bbox_norm=(i * 5, i * 4, i * 5 + 120, i * 4 + 80),
            bbox_px=(0, 0, 10, 10),
            is_enabled=True,
        )
        for i in range(120)
    ]

    # Warmup
    res = compile_events_to_playbook(events)
    hit = find_enclosing_uia_element(els, 200, 150)

    t_c, t_f = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(100):
            res = compile_events_to_playbook(events)
        t_c.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(5000):
            hit = find_enclosing_uia_element(els, 200, 150)
        t_f.append((time.perf_counter() - t0) * 1000.0)

    t_c.sort()
    t_f.sort()
    passed = bool(
        res.ok
        and res.emitted_action_count == 40
        and res.semantic_upgrade_count == 20
        and res.redacted_event_count == 2
        and hit is not None
        and hit.name == "w_18"
        and t_c[1] < 35.0
        and t_f[1] < 65.0
    )
    return {
        "passed": passed,
        "compile_312ev_x100_ms": round(t_c[1], 3),
        "compile_speedup_vs_v034": round(146.889 / t_c[1], 2),
        "find_enclosing_120el_x5000_ms": round(t_f[1], 3),
        "find_enclosing_speedup_vs_v034": round(99.705 / t_f[1], 2),
        "emitted_actions": res.emitted_action_count,
        "redacted_tier3_events": res.redacted_event_count,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v35_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v35 live verification local grant",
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
        "version": "0.35.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v35-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Cursor `scroll_control` on `msinfo32.exe`
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 6000},
                {
                    "kind": "window_arrange",
                    "process_name": "msinfo32.exe",
                    "layout": "move_resize",
                    "rect_norm": [80, 80, 560, 380],
                },
                {"kind": "wait", "ms": 120},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch/resize failed: {launch_r}"

        pos_before = _get_cursor_pos()
        t_sc0 = time.perf_counter()
        sc_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "scroll_control", "control_type": "List", "vertical_percent": 100},
                {"kind": "scroll_control", "control_type": "List", "vertical_percent": 100},
                {"kind": "scroll_control", "control_type": "List", "direction": "up", "amount": "large", "count": 1},
                {"kind": "scroll_control", "control_type": "List", "vertical_percent": 0},
                {"kind": "scroll_control", "control_type": "ListItem", "target": "页面文件", "scroll_into_view": True},
            ],
            verify_after=False,
        )
        sc_total_ms = round((time.perf_counter() - t_sc0) * 1000.0, 2)
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        sres = sc_r.get("results") or []
        sc1 = sres[0].get("scroll_control_result") or {} if len(sres) >= 1 else {}
        sc2 = sres[1].get("scroll_control_result") or {} if len(sres) >= 2 else {}
        sc3 = sres[2].get("scroll_control_result") or {} if len(sres) >= 3 else {}
        sc4 = sres[3].get("scroll_control_result") or {} if len(sres) >= 4 else {}
        sc5 = sres[4].get("scroll_control_result") or {} if len(sres) >= 5 else {}

        # Verify read_only_mode blocks scroll_control cleanly
        runtime.auth.revoke_one_time(reason="v35_ro_probe")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "scroll_control", "control_type": "List", "vertical_percent": 50}],
            verify_after=False,
        )
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v35-live-verify",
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

        t1_ok = bool(
            sc_r.get("ok") is True
            and sc1.get("status") == "scrolled"
            and sc1.get("before_vertical_percent") is not None
            and sc1.get("after_vertical_percent") is not None
            and sc1["after_vertical_percent"] > sc1["before_vertical_percent"]
            and sc1.get("cursor_moved") is False
            and sc2.get("status") == "already_at_position"
            and sc2.get("changed") is False
            and sc3.get("status") == "scrolled"
            and sc3.get("before_vertical_percent") is not None
            and sc3.get("after_vertical_percent") is not None
            and sc3["after_vertical_percent"] < sc3["before_vertical_percent"]
            and sc4.get("status") == "scrolled"
            and sc4.get("after_vertical_percent") is not None
            and sc4["after_vertical_percent"] <= 1.0
            and sc5.get("status") == "scrolled_into_view"
            and sc5.get("before_offscreen") is True
            and sc5.get("after_offscreen") is False
            and sc5.get("cursor_moved") is False
            and cursor_moved_px == 0
            and ro_r.get("ok") is False
            and ro_r.get("status") == "read_only_mode"
            and msinfo_left == 0
        )
        report["tests"]["scroll_control_zero_cursor_live"] = {
            "passed": t1_ok,
            "five_ops_total_ms": sc_total_ms,
            "step1_to_bottom": {
                "status": sc1.get("status"),
                "before_v": sc1.get("before_vertical_percent"),
                "after_v": sc1.get("after_vertical_percent"),
                "elapsed_ms": sc1.get("elapsed_ms"),
            },
            "step2_idempotent": {
                "status": sc2.get("status"),
                "changed": sc2.get("changed"),
                "elapsed_ms": sc2.get("elapsed_ms"),
            },
            "step3_page_up": {
                "status": sc3.get("status"),
                "before_v": sc3.get("before_vertical_percent"),
                "after_v": sc3.get("after_vertical_percent"),
                "elapsed_ms": sc3.get("elapsed_ms"),
            },
            "step4_to_top": {
                "status": sc4.get("status"),
                "before_v": sc4.get("before_vertical_percent"),
                "after_v": sc4.get("after_vertical_percent"),
                "elapsed_ms": sc4.get("elapsed_ms"),
            },
            "step5_scroll_into_view": {
                "status": sc5.get("status"),
                "method": sc5.get("method"),
                "matched_name": sc5.get("matched_name"),
                "before_offscreen": sc5.get("before_offscreen"),
                "after_offscreen": sc5.get("after_offscreen"),
                "elapsed_ms": sc5.get("elapsed_ms"),
            },
            "cursor_before": list(pos_before),
            "cursor_after": list(pos_after),
            "cursor_moved_px": cursor_moved_px,
            "read_only_blocked_status": ro_r.get("status"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Recorder Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_recorder_compile_and_enclosing"] = _bench_fast_recorder()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sc = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "scroll_control", "vertical_percent": 100}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v35_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V35Run1」，在Edge搜「VeriPane v0.35 30 primitives」，用计算器算 15*8 并读回结果", "120"),
            ("在记事本写「V35Run2」，在Edge搜「zero cursor ScrollPattern」，用计算器算 225+175 并读回结果", "400"),
            ("在记事本写「V35Run3」，在Edge搜「VeriPane ScrollIntoView」，用计算器算 900-350 并读回结果", "550"),
            ("在记事本写「V35Run4」，在Edge搜「VeriPane fast recorder」，用计算器算 840/7 并读回结果", "120"),
            ("在记事本写「V35Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 36+64 并读回结果", "100"),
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
            es_sc["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_scroll_control_status": es_sc["status"],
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

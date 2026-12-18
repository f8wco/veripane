"""Live desktop verification suite for VeriPane v0.33.0 (Round 31) on 山海天.

Verifies on real Windows 11 desktop:
1. 28th Zero-Coordinate Primitive `focus_control` on real Windows 11 `msinfo32.exe` Find bar:
   - Records physical Win32 `GetCursorPos` BEFORE and AFTER focusing `"查找什么"` `Edit` via COM UIA `SetFocus()`,
     verifying `status == "focused"`, `after_focused == True`, second call idempotent `status == "already_focused"`,
     typing `"系统"` directly into the focused Edit with ZERO mouse clicks, reading back `"系统"` via
     `read_control_state`, and asserting **`cursor_moved_px == 0`**!
   - Verifies live Tier-3 `PasswordBox` hard-deny + `read_only_mode` block + clean `msinfo32.exe` close (`0` leftovers).
2. Apples-to-apples `text_grounding` UIA matcher benchmark (`select_best_input_uia_match`,
   `select_best_toggle_uia_match`, `select_best_combobox_uia_match`) vs v0.32.0 BEFORE baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `focus_control`, remote `safety_reset` denied) +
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
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.text_grounding import (  # noqa: E402
    SelectOptionSpec,
    SetToggleSpec,
    TypeIntoSpec,
    select_best_combobox_uia_match,
    select_best_input_uia_match,
    select_best_toggle_uia_match,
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


def _bench_grounding() -> dict[str, Any]:
    els = []
    for i in range(120):
        y = 20 + (i % 40) * 22
        x = 20 + (i // 40) * 300
        if i == 85:
            els.append(UiaElementInfo(name="查找内容", control_type="Text", automation_id="lblFind", bbox_norm=(x, y, x+80, y+18), bbox_px=(0,0,0,0), is_enabled=True))
        elif i == 86:
            els.append(UiaElementInfo(name="", control_type="Edit", automation_id="edtFind", bbox_norm=(x+90, y, x+260, y+18), bbox_px=(0,0,0,0), is_enabled=True))
        elif i == 95:
            els.append(UiaElementInfo(name="自动换行", control_type="CheckBox", automation_id="chkWrap", bbox_norm=(x, y, x+120, y+18), bbox_px=(0,0,0,0), is_enabled=True, toggle_state="off"))
        elif i == 105:
            els.append(UiaElementInfo(name="字体大小", control_type="Text", automation_id="lblFont", bbox_norm=(x, y, x+80, y+18), bbox_px=(0,0,0,0), is_enabled=True))
        elif i == 106:
            els.append(UiaElementInfo(name="", control_type="ComboBox", automation_id="cmbFont", bbox_norm=(x+90, y, x+220, y+18), bbox_px=(0,0,0,0), is_enabled=True))
        else:
            ct = ("Button", "Text", "MenuItem", "ListItem", "CheckBox", "Edit")[i % 6]
            els.append(UiaElementInfo(name=f"Control Item Number {i} Label", control_type=ct, automation_id=f"ctl_{i}", bbox_norm=(x, y, x+140, y+18), bbox_px=(0,0,0,0), is_enabled=True))

    s_in = TypeIntoSpec(target="查找内容", text="hello")
    s_tg = SetToggleSpec(target="自动换行", state="on")
    s_cb = SelectOptionSpec(target="字体大小", option="14")

    select_best_input_uia_match(els, s_in)
    select_best_toggle_uia_match(els, s_tg)
    select_best_combobox_uia_match(els, s_cb)

    t_in, t_tg, t_cb = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(1000):
            r_in = select_best_input_uia_match(els, s_in)
        t_in.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            r_tg = select_best_toggle_uia_match(els, s_tg)
        t_tg.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            r_cb = select_best_combobox_uia_match(els, s_cb)
        t_cb.append((time.perf_counter() - t0) * 1000.0)

    t_in.sort()
    t_tg.sort()
    t_cb.sort()
    passed = bool(
        r_in[0] is not None and r_in[0].automation_id == "edtFind"
        and r_tg[0] is not None and r_tg[0].automation_id == "chkWrap"
        and r_cb[0] is not None and r_cb[0].automation_id == "cmbFont"
        and t_in[1] < 95.0 and t_tg[1] < 85.0 and t_cb[1] < 60.0
    )
    return {
        "passed": passed,
        "input_matcher_120el_x1000_ms": round(t_in[1], 3),
        "input_speedup_vs_v032": round(155.610 / t_in[1], 2),
        "toggle_matcher_120el_x1000_ms": round(t_tg[1], 3),
        "toggle_speedup_vs_v032": round(136.281 / t_tg[1], 2),
        "combobox_matcher_120el_x1000_ms": round(t_cb[1], 3),
        "combobox_speedup_vs_v032": round(90.017 / t_cb[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v33_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v33 live verification local grant",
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
        "version": "0.33.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v33-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Cursor `focus_control` on `msinfo32.exe` Find bar
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "process_name", "value": "msinfo32.exe", "timeout_ms": 5000},
                {"kind": "wait", "ms": 200},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch failed: {launch_r}"

        pos_before = _get_cursor_pos()
        t_fc0 = time.perf_counter()
        fc_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_control", "target": "查找什么", "control_type": "Edit"},
                {"kind": "focus_control", "target": "查找什么", "control_type": "Edit"},
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "type_text", "text": "系统"},
                {"kind": "wait", "ms": 80},
                {"kind": "read_control_state", "target": "查找什么", "control_type": "Edit"},
            ],
            verify_after=False,
        )
        fc_total_ms = round((time.perf_counter() - t_fc0) * 1000.0, 2)
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        sres = fc_r.get("results") or []
        fc1 = sres[0].get("focus_control_result") or {} if len(sres) >= 1 else {}
        fc2 = sres[1].get("focus_control_result") or {} if len(sres) >= 2 else {}
        cs_read = (sres[5].get("control_state_result") or {}).get("control_state") or {} if len(sres) >= 6 else {}
        edit_val = str(cs_read.get("value") or "")

        # Live Tier-3 PasswordBox hard-deny
        pwd_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "focus_control", "control_type": "PasswordBox"}],
            verify_after=False,
        )

        # Live read_only_mode block
        runtime.auth.revoke_one_time(reason="v33_ro_probe")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "focus_control", "target": "查找什么", "control_type": "Edit"}],
            verify_after=False,
        )
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v33-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        # Cleanly close msinfo32.exe
        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
            verify_after=False,
        )
        msinfo_left = _count_proc_windows("msinfo32.exe")

        t1_ok = bool(
            fc_r.get("ok") is True
            and fc1.get("status") == "focused"
            and fc1.get("after_focused") is True
            and fc1.get("cursor_moved") is False
            and fc2.get("status") == "already_focused"
            and fc2.get("changed") is False
            and cursor_moved_px == 0
            and "系统" in edit_val
            and pwd_r.get("ok") is False and pwd_r.get("status") == "denied"
            and ro_r.get("ok") is False and ro_r.get("status") == "read_only_mode"
            and msinfo_left == 0
        )
        report["tests"]["focus_control_zero_cursor_live"] = {
            "passed": t1_ok,
            "focus_idempotent_type_read_ms": fc_total_ms,
            "first_focus_status": fc1.get("status"),
            "first_focus_ms": fc1.get("elapsed_ms"),
            "first_after_focused": fc1.get("after_focused"),
            "second_focus_status": fc2.get("status"),
            "second_focus_ms": fc2.get("elapsed_ms"),
            "cursor_before": list(pos_before),
            "cursor_after": list(pos_after),
            "cursor_moved_px": cursor_moved_px,
            "edit_value_readback": edit_val,
            "password_box_blocked_status": pwd_r.get("status"),
            "read_only_blocked_status": ro_r.get("status"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Text Grounding Matchers Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_text_grounding_matchers"] = _bench_grounding()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_fc = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "focus_control", "control_type": "Edit"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v33_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V33Run1」，在Edge搜「VeriPane v0.33 focus_control」，用计算器算 14*6 并读回结果", "84"),
            ("在记事本写「V33Run2」，在Edge搜「zero cursor SetFocus UIA」，用计算器算 230+70 并读回结果", "300"),
            ("在记事本写「V33Run3」，在Edge搜「VeriPane 28 primitives」，用计算器算 900-355 并读回结果", "545"),
            ("在记事本写「V33Run4」，在Edge搜「VeriPane fast grounding」，用计算器算 840/7 并读回结果", "120"),
            ("在记事本写「V33Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 33+67 并读回结果", "100"),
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
            es_fc["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_focus_status": es_fc["status"],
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

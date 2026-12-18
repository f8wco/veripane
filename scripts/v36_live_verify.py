"""Live desktop verification suite for VeriPane v0.36.0 (Round 34) on 山海天.

Verifies on real Windows 11 desktop:
1. 31st Zero-Coordinate Primitive `read_focused_control` on real Windows 11 `msinfo32.exe`:
   - Uses zero-cursor `focus_control` + `set_value` to focus the `"查找什么"` Edit and write `"VeriPaneV36焦点核验"`.
   - Calls `read_focused_control` with inline assertions (`expect_control_type="Edit"`,
     `expect_name_contains="查找什么"`, `expect_value_contains="VeriPaneV36焦点核验"`) -> verifies live
     `GetFocusedElement()` returns exact focused control & value with **`cursor_moved_px == 0`**!
   - Revokes One-Time Auth (`read_only_mode`) and calls `read_focused_control` AGAIN -> verifies
     read-only access succeeds (`ok == True`, `status == "ok"`) without write authorization!
   - Re-grants, clears the Edit box, closes `msinfo32.exe` cleanly (`0` leftovers).
2. Fast NL Planner benchmark (`parse_natural_goal` 3,600 calls + `extract_math_expression` 6,000 calls)
   + verifies English `"and then"` split fix (`"buy milk"`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_focused_control`, remote `safety_reset` denied) +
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
from veripane_brain.nl_planner import extract_math_expression, parse_natural_goal  # noqa: E402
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


def _bench_fast_nl_planner() -> dict[str, Any]:
    goals = [
        "在记事本写「VeriPane v3 实测」，在Edge搜「Windows MCP 2026」，用计算器算 128*64 并读回结果",
        "呃那个帮我记一下明天九点开会然后顺便上网查查上海天气哦对了再算一下二十五加十七等于多少",
        "把「会议纪要」写进记事本，再把「VeriPane」放浏览器里搜索，最后算三百零五乘以十二",
        "打开记事本写入「Hello World」；用Edge搜索「Rust DXGI」；计算器算 (15+25)*4",
        "先在技术本里机一句测试一下，再用流览器搜北京美食，最后记算器算一千分成四份",
        "请帮我算一下负十二加三十八点五是多少",
        "jot down buy milk and then search for python ctypes uia and calculate 99 times 11",
        "打开画图软件画一个红色矩形",
        "查看系统信息里的内存大小",
        "开始三项验收",
        "记事本写「项目进度正常」，浏览器搜「GitHub Trending」，算 720除以9",
        "麻烦你在记事本留一句「收到请回复」，然后帮我查一下今天的汇率，再算下 45+55",
    ]
    math_clauses = [
        "算一下二十五加十七等于多少",
        "三百零五乘以十二点五",
        "一千平均分成四份",
        "用计算器算 128*64 并读回结果",
        "calculate 99 times 11 plus 5",
        "括号十五加二十五括号乘以四",
    ]
    en_specs = parse_natural_goal(goals[6])
    for g in goals:
        parse_natural_goal(g)
    for c in math_clauses:
        extract_math_expression(c)

    t_p, t_m = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(300):
            for g in goals:
                parse_natural_goal(g)
        t_p.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            for c in math_clauses:
                extract_math_expression(c)
        t_m.append((time.perf_counter() - t0) * 1000.0)

    t_p.sort()
    t_m.sort()
    passed = bool(
        en_specs[0].params.get("text") == "buy milk"
        and extract_math_expression(math_clauses[5]) == "(15+25)*4"
        and t_p[1] < 145.0
        and t_m[1] < 70.0
    )
    return {
        "passed": passed,
        "parse_3600_calls_ms": round(t_p[1], 3),
        "parse_speedup_vs_v035": round(171.454 / t_p[1], 2),
        "math_6000_calls_ms": round(t_m[1], 3),
        "math_speedup_vs_v035": round(97.975 / t_m[1], 2),
        "english_and_then_fix_text": en_specs[0].params.get("text"),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v36_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v36 live verification local grant",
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
        "version": "0.36.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v36-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_focused_control` (normal + read_only_mode)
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
        marker = "VeriPaneV36焦点核验"
        fc_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_control", "target": "查找什么", "control_type": "Edit"},
                {"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": marker},
                {
                    "kind": "read_focused_control",
                    "expect_control_type": "Edit",
                    "expect_name_contains": "查找什么",
                    "expect_value_contains": marker,
                },
            ],
            verify_after=False,
        )
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        fres = fc_r.get("results") or []
        fc_live = fres[2].get("focused_control_result") or {} if len(fres) >= 3 else {}

        # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_focused_control!
        runtime.auth.revoke_one_time(reason="v36_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_focused_control",
                    "expect_control_type": "Edit",
                    "expect_value_contains": marker,
                }
            ],
            verify_after=False,
        )
        ro_fc = ((ro_r.get("results") or [{}])[0]).get("focused_control_result") or {}

        # Re-grant, clear Edit, close msinfo32 cleanly
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v36-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": ""},
                {"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True},
            ],
            verify_after=False,
        )
        msinfo_left = _count_proc_windows("msinfo32.exe")

        fctl = fc_live.get("focused_control") or {}
        t1_ok = bool(
            fc_r.get("ok") is True
            and fc_live.get("status") == "ok"
            and fc_live.get("found") is True
            and fctl.get("control_type") == "Edit"
            and "查找什么" in str(fctl.get("name", ""))
            and fctl.get("value") == marker
            and (fc_live.get("foreground") or {}).get("process_name", "").lower() == "msinfo32.exe"
            and cursor_moved_px == 0
            and ro_r.get("ok") is True
            and ro_fc.get("status") == "ok"
            and (ro_fc.get("focused_control") or {}).get("value") == marker
            and msinfo_left == 0
        )
        report["tests"]["read_focused_control_live_and_readonly"] = {
            "passed": t1_ok,
            "live_read_ms": fc_live.get("elapsed_ms"),
            "readonly_read_ms": ro_fc.get("elapsed_ms"),
            "focused_name": fctl.get("name"),
            "focused_control_type": fctl.get("control_type"),
            "focused_automation_id": fctl.get("automation_id"),
            "focused_value": fctl.get("value"),
            "foreground_process": (fc_live.get("foreground") or {}).get("process_name"),
            "cursor_moved_px": cursor_moved_px,
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_fc.get("status") == "ok"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized NL Planner Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_nl_planner_and_math"] = _bench_fast_nl_planner()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_fc = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_focused_control"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v36_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V36Run1」，在Edge搜「VeriPane v0.36 read_focused_control」，用计算器算 14*9 并读回结果", "126"),
            ("在记事本写「V36Run2」，在Edge搜「COM UIA GetFocusedElement」，用计算器算 350+150 并读回结果", "500"),
            ("在记事本写「V36Run3」，在Edge搜「VeriPane 31 primitives」，用计算器算 820-320 并读回结果", "500"),
            ("在记事本写「V36Run4」，在Edge搜「VeriPane fast nl_planner」，用计算器算 720/6 并读回结果", "120"),
            ("在记事本写「V36Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 48+52 并读回结果", "100"),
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
            "estop_blocked_read_focused_status": es_fc["status"],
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

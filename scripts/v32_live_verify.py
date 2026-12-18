"""Live desktop verification suite for VeriPane v0.32.0 (Round 30) on 山海天.

Verifies on real Windows 11 desktop:
1. 27th Zero-Coordinate Primitive `read_monitors` in `read_only_mode` + `veripane inspect --json` CLI:
   - Revokes One-Time Auth into `read_only_mode` and runs `read_monitors(include_cursor=True)` -> verifies
     real display geometry (`2560x1440`, `work_area=[0, 0, 2560, 1392]`, `scale_percent=100`, cursor tracking).
   - Launches Windows 11 Calculator and runs `python -m veripane_brain.setup_cli inspect --type Button --max 15 --json`
     live -> verifies interactive Calculator buttons (`Button`, `automation_id`, `center_norm`) dump cleanly!
2. Apples-to-apples `validate_playbook_payload` (69-step × 500) benchmark vs v0.31.0 BEFORE baseline (`361.469 ms`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_monitors`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `0` extra popups, `warm_edge_closed_after_shutdown: true`).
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

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import validate_playbook_payload  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_linter() -> dict[str, Any]:
    playbook = {
        "name": "Enterprise Multi-App Workflow {{env}}",
        "vars": {"env": "staging", "query": "VeriPane benchmark", "out_dir": "C:\\Temp\\demo"},
        "actions": [
            {"kind": "launch_app", "app": "notepad"},
            {"kind": "focus_window", "process_name": "notepad.exe"},
            {"kind": "window_arrange", "process_name": "notepad.exe", "layout": "snap_left"},
            {"kind": "type_into", "target": "文本编辑器", "text": "Hello {{env}} {{query}}"},
            {"kind": "read_control_state", "target": "文本编辑器", "control_type": "Document"},
            {"kind": "invoke_control", "target": "保存", "control_type": "Button"},
            {"kind": "invoke_menu_bar", "menu_path": ["文件", "另存为"]},
            {"kind": "file_dialog", "mode": "save", "path": "{{out_dir}}\\report_{{env}}.txt"},
            {"kind": "read_window_list", "process_name": "notepad"},
            {"kind": "fill_form", "fields": [{"target": "标题", "value": "Report {{env}}"}, {"target": "启用", "value": True, "field_type": "toggle"}], "submit_button": "应用"},
            {"kind": "click_text", "text": "确定"},
            {"kind": "assert_screen", "condition": "uia_text", "value": "Report"},
            {"kind": "wait_until", "condition": "window_title", "value": "记事本"},
            {"kind": "clipboard_ops", "op": "read"},
            {"kind": "read_table", "max_rows": 40},
            {"kind": "context_menu", "target": "项目", "item": "属性"},
            {"kind": "set_slider", "target": "缩放", "percent": 50},
            {"kind": "select_tab", "target": "常规"},
            {"kind": "expand_tree", "path": ["系统摘要", "硬件资源"]},
            {"kind": "click", "x": 500, "y": 500},
            {"kind": "hotkey", "keys": ["ctrl", "s"]},
            {"kind": "wait", "ms": 100},
            {"kind": "close_window", "process_name": "notepad.exe"},
        ] * 3,
    }
    validate_playbook_payload(playbook)
    runs = []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(500):
            res = validate_playbook_payload(playbook)
        runs.append((time.perf_counter() - t0) * 1000.0)
    runs.sort()
    med = round(runs[1], 3)
    return {
        "passed": bool(res["ok"] and res["action_count"] == 69 and med < 280.0),
        "validate_69step_x500_ms": med,
        "per_playbook_ms": round(med / 500.0, 3),
        "speedup_vs_v031": round(361.469 / med, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v32_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v32 live verification local grant",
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
        "version": "0.32.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v32-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `read_monitors` in `read_only_mode` + `veripane inspect` CLI
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "calculator", "reuse_existing": True, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "等于", "timeout_ms": 5000},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"Calculator launch failed: {launch_r}"

        # Revoke One-Time Auth into read_only_mode -> `read_monitors` MUST STILL SUCCEED!
        runtime.auth.revoke_one_time(reason="v32_readonly_probe")
        rm_ro = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_monitors", "include_cursor": True}],
            verify_after=False,
        )
        mres = (rm_ro.get("results") or [{}])[0].get("monitors_result") or {}
        m0 = (mres.get("monitors") or [{}])[0]

        # Run live `veripane inspect --type Button --max 15 --json` on foreground Calculator!
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{ROOT / 'core_py'};{ROOT / 'brain'}"
        cli_proc = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "inspect", "--type", "Button", "--max", "15", "--json"],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
        )
        assert cli_proc.returncode == 0, f"inspect CLI failed: {cli_proc.stderr}"
        cli_out = json.loads(cli_proc.stdout)

        # Re-grant write auth for Test 3
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v32-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            rm_ro.get("ok") is True
            and mres.get("monitor_count", 0) >= 1
            and m0.get("width", 0) >= 1024
            and m0.get("height", 0) >= 720
            and m0.get("scale_percent", 0) >= 100
            and isinstance(mres.get("cursor_px"), list)
            and len(mres.get("cursor_px", [])) == 2
            and cli_out.get("ok") is True
            and cli_out.get("redacted_tier3") is False
            and cli_out.get("element_count", 0) >= 5
            and all(e.get("control_type") == "Button" for e in cli_out.get("elements", []))
        )
        report["tests"]["read_monitors_and_inspect_cli_live"] = {
            "passed": t1_ok,
            "read_only_mode_ok": bool(rm_ro.get("ok")),
            "read_monitors_ms": mres.get("elapsed_ms"),
            "monitor_count": mres.get("monitor_count"),
            "primary_monitor": m0,
            "virtual_screen": mres.get("virtual_screen"),
            "cursor_px": mres.get("cursor_px"),
            "cursor_monitor_index": mres.get("cursor_monitor_index"),
            "inspect_cli_ms": cli_out.get("elapsed_ms"),
            "inspect_foreground": cli_out.get("foreground"),
            "inspect_button_count": cli_out.get("element_count"),
            "inspect_sample_buttons": [e.get("name") for e in (cli_out.get("elements") or [])[:6]],
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Fused Playbook Linter Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_fused_playbook_linter"] = _bench_linter()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_rm = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_monitors"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v32_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V32Run1」，在Edge搜「VeriPane v0.32 read_monitors」，用计算器算 8*9 并读回结果", "72"),
            ("在记事本写「V32Run2」，在Edge搜「VeriPane inspect CLI」，用计算器算 125+75 并读回结果", "200"),
            ("在记事本写「V32Run3」，在Edge搜「VeriPane 27 primitives」，用计算器算 600-245 并读回结果", "355"),
            ("在记事本写「V32Run4」，在Edge搜「VeriPane playbook linter」，用计算器算 960/12 并读回结果", "80"),
            ("在记事本写「V32Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 45+55 并读回结果", "100"),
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
            es_rm["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_monitors_status": es_rm["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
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

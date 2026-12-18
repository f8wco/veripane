"""Real-host Round 13 (v0.15.0) live desktop verification on host 山海天.

Verifies:
  1. Live idempotent `set_toggle` on real Windows `charmap.exe` CheckBox (`高级查看(V)`):
     - Launches `charmap.exe`, toggles `高级查看` -> `on` (`clicks_performed == 1` or `0` if already on),
     - Calls `set_toggle("高级查看", state="on")` a SECOND time -> proves idempotent `status == "already_in_state"` and `clicks_performed == 0`!
     - Calls `set_toggle("高级查看", state="off")` -> verifies COM UIA flips to `"off"` (`clicks_performed == 1`)!
     - Closes `charmap.exe` cleanly (`0` leaked windows).
  2. Live `veripane run --live --var app=charmap --var target=高级查看 --trace-out ... --json`
     parameterized playbook + missing `--var` strict error (`unresolved_playbook_var`).
  3. Safety invariants: E-Stop blocks `set_toggle`, remote `safety_reset` denied, local reset works.
  4. 5-run live 3-app readback regression (Notepad + Edge + Calculator, strict readback, clean warm-Edge teardown).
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
for rel in ("core_py", "brain"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, is_window_alive


async def main() -> int:
    report: dict[str, Any] = {"checks": {}}
    all_pass = True
    warm_hwnd: int | None = None

    subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
    await asyncio.sleep(0.15)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    tmp = Path(tempfile.mkdtemp(prefix="veripane_v15_"))

    async def _approve_consent(_req: Any) -> ConsentResult:
        return ConsentResult(approved=True, status="approved", reason="live_v15_verify")

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp / "audit.jsonl",
        memory_path=tmp / "mem.json",
        consent_handler=_approve_consent,
    )

    try:
        # 1. Live idempotent COM UIA `set_toggle` on real `charmap.exe` CheckBox!
        t0 = time.perf_counter()
        batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                {"kind": "set_toggle", "target": "高级查看", "state": "on"},
                {"kind": "set_toggle", "target": "高级查看", "state": "on"},
                {"kind": "set_toggle", "target": "高级查看", "state": "off"},
                {"kind": "set_toggle", "target": "高级查看", "state": "off"},
                {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
            ],
            verify_after=False,
        )
        batch_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        res_steps = batch.get("results") or []
        t_statuses = [s.get("toggle_result", {}).get("status") for s in res_steps[1:5]] if len(res_steps) >= 5 else []
        t_clicks = [s.get("toggle_result", {}).get("clicks_performed") for s in res_steps[1:5]] if len(res_steps) >= 5 else []
        leftover = find_visible_windows(process_name="charmap.exe")
        c1_ok = (
            bool(batch.get("ok"))
            and batch.get("executed_count") == 6
            and len(t_statuses) == 4
            and t_statuses[1] == "already_in_state" and t_clicks[1] == 0
            and t_statuses[2] == "toggled" and t_clicks[2] == 1
            and t_statuses[3] == "already_in_state" and t_clicks[3] == 0
            and len(leftover) == 0
        )
        report["checks"]["live_idempotent_set_toggle"] = {
            "passed": c1_ok,
            "duration_ms": batch_ms,
            "toggle_statuses": t_statuses,
            "toggle_clicks": t_clicks,
            "leftover_charmap_windows": len(leftover),
        }
        all_pass = all_pass and c1_ok

        # 2. Parameterized `veripane run --live --var ... --trace-out ...` + strict missing-var error
        pb_path = tmp / "v15_param_playbook.json"
        trace_path = tmp / "v15_param_trace.html"
        pb_path.write_text(
            json.dumps(
                {
                    "name": "Param Playbook {{app}}",
                    "vars": {"desired_state": "off"},
                    "actions": [
                        {"kind": "launch_app", "app": "{{app}}", "wait_ms": 5000},
                        {"kind": "set_toggle", "target": "{{toggle_label}}", "state": "{{desired_state}}"},
                        {"kind": "close_window", "process_name": "{{app}}.exe", "wait_ms": 2500},
                        {"kind": "assert_screen", "condition": "window_open", "value": "{{app}}.exe", "negate": True},
                    ],
                    "verify_after": False,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{ROOT / 'core_py'};{ROOT / 'brain'}"

        # 2a. Missing --var fails strictly before step 1
        p_miss = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "run", str(pb_path), "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=20,
        )
        miss_json = json.loads(p_miss.stdout) if p_miss.stdout.strip() else {}

        # 2b. With --var overrides succeeds live and writes HTML trace
        p_ok = subprocess.run(
            [
                sys.executable, "-m", "veripane_brain.setup_cli", "run", str(pb_path),
                "--live", "--var", "app=charmap", "--var", "toggle_label=高级查看",
                "--trace-out", str(trace_path), "--json",
            ],
            capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=30,
        )
        ok_json = json.loads(p_ok.stdout) if p_ok.returncode == 0 and p_ok.stdout.strip() else {}
        c2_ok = (
            p_miss.returncode != 0
            and miss_json.get("error_code") == "unresolved_playbook_var"
            and p_ok.returncode == 0
            and bool(ok_json.get("ok"))
            and ok_json.get("executed_count") == 4
            and trace_path.is_file()
            and len(find_visible_windows(process_name="charmap.exe")) == 0
        )
        report["checks"]["cli_run_param_vars"] = {
            "passed": c2_ok,
            "missing_var_error_code": miss_json.get("error_code"),
            "param_run_ok": bool(ok_json.get("ok")),
            "param_run_ms": ok_json.get("duration_ms"),
            "resolved_vars_count": ok_json.get("resolved_vars_count"),
            "trace_exists": trace_path.is_file(),
        }
        all_pass = all_pass and c2_ok

        # 3. Safety invariants
        await rt.tool_safety_emergency_stop()
        es_tog = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "set_toggle", "target": "高级查看", "state": "on"}],
            verify_after=False,
        )
        rem_reset = await rt.tool_safety_reset()
        loc_reset = await rt.local_safety_reset(require_confirm=False, reason="v15_verify_reset")
        c3_ok = (
            (not es_tog["ok"])
            and es_tog["status"] == "blocked_by_emergency_stop"
            and (not rem_reset["ok"])
            and bool(loc_reset["ok"])
        )
        report["checks"]["safety_invariants"] = {
            "passed": c3_ok,
            "estop_toggle_status": es_tog.get("status"),
            "remote_reset_denied": not rem_reset.get("ok"),
            "local_reset_ok": bool(loc_reset.get("ok")),
        }
        all_pass = all_pass and c3_ok

        # 4. 5-Run live 3-app readback regression
        sess = await rt.tool_session_open(
            client_name="v15_live_verify",
            allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"],
            ttl_sec=180,
            note="v0.15.0 5-run 3-app regression",
        )
        sid = sess["session_id"]
        goals = [
            ("在记事本写「V15Run1」，在Edge搜「Rust async」，用计算器算 17*6 并读回结果", "102"),
            ("在记事本写「V15Run2」，在Edge搜「Windows UIA」，用计算器算 63+37 并读回结果", "100"),
            ("在记事本写「V15Run3」，在Edge搜「DXGI capture」，用计算器算 250-85 并读回结果", "165"),
            ("在记事本写「V15Run4」，在Edge搜「MCP protocol」，用计算器算 180/12 并读回结果", "15"),
            ("在记事本写「V15Run5」，在Edge搜「VeriPane agent」，用计算器算 24*5 并读回结果", "120"),
        ]
        runs: list[dict[str, Any]] = []
        for idx, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = res.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(res.get("all_passed")) and str(exp_calc) in str(calc_sub.get("readback", ""))
            runs.append({"run": idx, "passed": ok_r, "duration_ms": dt, "calc_readback": calc_sub.get("readback", "")})
        warm_hwnd = rt._orchestrator._warm_edge_hwnd if rt._orchestrator else None
        await rt.tool_session_revoke(session_id=sid)
        passed_runs = sum(1 for r in runs if r["passed"])
        warm_ms = [r["duration_ms"] for r in runs[1:] if r["passed"]]
        c4_ok = passed_runs == len(goals)
        report["checks"]["three_app_regression_5x"] = {
            "passed": c4_ok,
            "passed_runs": passed_runs,
            "total_runs": len(goals),
            "cold_ms": runs[0]["duration_ms"] if runs else None,
            "warm_p50_ms": round(statistics.median(warm_ms), 1) if warm_ms else None,
            "warm_min_ms": round(min(warm_ms), 1) if warm_ms else None,
            "runs": runs,
        }
        all_pass = all_pass and c4_ok
    finally:
        await rt.shutdown()
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        if "three_app_regression_5x" in report["checks"]:
            closed_after = True if warm_hwnd is None else (not is_window_alive(warm_hwnd))
            report["checks"]["three_app_regression_5x"]["warm_edge_closed_after_shutdown"] = closed_after
            all_pass = all_pass and closed_after

    report["all_passed"] = all_pass
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

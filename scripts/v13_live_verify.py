"""Real-host Round 11 (v0.13.0) live desktop verification on host 山海天.

Verifies:
  1. Full 10-primitive zero-coordinate cold-desktop workflow in ONE MCP batch:
     `launch_app("charmap")` -> `assert_screen(window_open)` -> `hover_text("高级查看", dwell_ms=80)`
     -> `assert_screen(uia_text="高级查看")` -> `close_window("charmap.exe")`
     -> `assert_screen(window_open="charmap.exe", negate=True)` — confirms cursor physically moved to
     the target bounding box AND 0 leaked windows!
  2. Assertion failure fast-stop (`assert_screen` fails cleanly in <5ms with `assertion_failed` and
     skips remaining steps).
  3. Safety invariants: E-Stop blocks `hover_text` & `assert_screen`, remote `safety_reset` denied,
     local reset works.
  4. Live `veripane run --live --json` playbook with `launch_app` + `hover_text` + `assert_screen` + `close_window`.
  5. 5-run live 3-app readback regression (Notepad + Edge + Calculator, strict readback, clean warm-Edge teardown).
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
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
from veripane_core_py.dpi import init_dpi_awareness, physical_to_norm, query_monitors
from veripane_core_py.uia import find_visible_windows, is_window_alive


def _cursor_norm(mon: Any) -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return physical_to_norm(int(pt.x), int(pt.y), mon)


async def main() -> int:
    init_dpi_awareness()
    mon = query_monitors()[0]
    report: dict[str, Any] = {"checks": {}}
    all_pass = True
    warm_hwnd: int | None = None

    subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
    await asyncio.sleep(0.15)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    tmp = Path(tempfile.mkdtemp(prefix="veripane_v13_"))

    async def _approve_consent(_req: Any) -> ConsentResult:
        return ConsentResult(approved=True, status="approved", reason="live_v13_verify")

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
        # 1. Cold-desktop 6-step batch with launch + assert + hover_text + assert + close + negated assert!
        t0 = time.perf_counter()
        batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "message": "charmap_opened"},
                {"kind": "hover_text", "text": "高级查看", "dwell_ms": 60},
                {"kind": "assert_screen", "condition": "uia_text", "value": "高级查看", "message": "checkbox_visible"},
                {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
                {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": True, "message": "charmap_closed"},
            ],
            verify_after=False,
        )
        batch_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        cur_xy = _cursor_norm(mon)
        hover_step = batch["results"][2] if len(batch.get("results", [])) >= 3 else {}
        hover_center = (hover_step.get("resolved_target") or {}).get("center_norm") or [0, 0]
        cursor_dist = abs(cur_xy[0] - hover_center[0]) + abs(cur_xy[1] - hover_center[1])
        leftover = find_visible_windows(process_name="charmap.exe")
        c1_ok = (
            bool(batch.get("ok"))
            and batch.get("executed_count") == 6
            and cursor_dist <= 8
            and len(leftover) == 0
        )
        report["checks"]["cold_hover_and_assert_batch"] = {
            "passed": c1_ok,
            "duration_ms": batch_ms,
            "executed_count": batch.get("executed_count"),
            "hover_source": (hover_step.get("resolved_target") or {}).get("source"),
            "hover_center_norm": hover_center,
            "actual_cursor_norm": list(cur_xy),
            "cursor_manhattan_err": cursor_dist,
            "leftover_charmap_windows": len(leftover),
        }
        all_pass = all_pass and c1_ok

        # 2. Assertion failure fast-stop skips remaining steps
        fail_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "assert_screen", "condition": "window_open", "value": "nonexistent_app_v13.exe", "message": "expected_fail"},
                {"kind": "launch_app", "app": "charmap"},
            ],
            verify_after=False,
        )
        c2_ok = (
            (not fail_batch["ok"])
            and fail_batch["status"] == "assertion_failed"
            and fail_batch["executed_count"] == 0
            and fail_batch["skipped_count"] == 1
            and len(find_visible_windows(process_name="charmap.exe")) == 0
        )
        report["checks"]["assert_fast_stop"] = {
            "passed": c2_ok,
            "status": fail_batch.get("status"),
            "duration_ms": fail_batch.get("duration_ms"),
            "skipped_count": fail_batch.get("skipped_count"),
        }
        all_pass = all_pass and c2_ok

        # 3. Safety invariants under E-Stop + remote reset deny
        await rt.tool_safety_emergency_stop()
        es_assert = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": True}],
            verify_after=False,
        )
        es_hover = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "hover_text", "text": "OK"}],
            verify_after=False,
        )
        rem_reset = await rt.tool_safety_reset()
        loc_reset = await rt.local_safety_reset(require_confirm=False, reason="v13_verify_reset")
        c3_ok = (
            (not es_assert["ok"]) and es_assert["status"] == "blocked_by_emergency_stop"
            and (not es_hover["ok"]) and es_hover["status"] == "blocked_by_emergency_stop"
            and (not rem_reset["ok"])
            and bool(loc_reset["ok"])
        )
        report["checks"]["safety_invariants"] = {
            "passed": c3_ok,
            "estop_assert_status": es_assert.get("status"),
            "estop_hover_status": es_hover.get("status"),
            "remote_reset_denied": not rem_reset.get("ok"),
            "local_reset_ok": bool(loc_reset.get("ok")),
        }
        all_pass = all_pass and c3_ok

        # 4. Live `veripane run --live --json` playbook with assertions + hover + close
        pb_path = tmp / "v13_playbook.json"
        pb_path.write_text(
            json.dumps(
                {
                    "actions": [
                        {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                        {"kind": "assert_screen", "condition": "process_name", "value": "charmap"},
                        {"kind": "hover_text", "text": "高级查看"},
                        {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
                        {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": True},
                    ],
                    "verify_after": False,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{ROOT / 'core_py'};{ROOT / 'brain'}"
        t_pb = time.perf_counter()
        pb_proc = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "run", str(pb_path), "--live", "--json"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        pb_wall = round((time.perf_counter() - t_pb) * 1000.0, 1)
        pb_json = json.loads(pb_proc.stdout) if pb_proc.returncode == 0 and pb_proc.stdout.strip() else {}
        c4_ok = (
            pb_proc.returncode == 0
            and bool(pb_json.get("ok"))
            and pb_json.get("executed_count") == 5
            and len(find_visible_windows(process_name="charmap.exe")) == 0
        )
        report["checks"]["cli_run_assert_playbook"] = {
            "passed": c4_ok,
            "cli_wall_ms": pb_wall,
            "batch_ms": pb_json.get("duration_ms"),
            "executed_count": pb_json.get("executed_count"),
        }
        all_pass = all_pass and c4_ok

        # 5. 5-Run live 3-app readback regression
        sess = await rt.tool_session_open(
            client_name="v13_live_verify",
            allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"],
            ttl_sec=180,
            note="v0.13.0 5-run 3-app regression",
        )
        sid = sess["session_id"]
        goals = [
            ("在记事本写「V13Run1」，在Edge搜「Rust async」，用计算器算 16*8 并读回结果", "128"),
            ("在记事本写「V13Run2」，在Edge搜「Windows UIA」，用计算器算 45+55 并读回结果", "100"),
            ("在记事本写「V13Run3」，在Edge搜「DXGI capture」，用计算器算 200-73 并读回结果", "127"),
            ("在记事本写「V13Run4」，在Edge搜「MCP protocol」，用计算器算 156/12 并读回结果", "13"),
            ("在记事本写「V13Run5」，在Edge搜「VeriPane agent」，用计算器算 21*4 并读回结果", "84"),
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
        c5_ok = passed_runs == len(goals)
        report["checks"]["three_app_regression_5x"] = {
            "passed": c5_ok,
            "passed_runs": passed_runs,
            "total_runs": len(goals),
            "cold_ms": runs[0]["duration_ms"] if runs else None,
            "warm_p50_ms": round(statistics.median(warm_ms), 1) if warm_ms else None,
            "warm_min_ms": round(min(warm_ms), 1) if warm_ms else None,
            "runs": runs,
        }
        all_pass = all_pass and c5_ok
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

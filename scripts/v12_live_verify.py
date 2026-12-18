"""Real-host Round 10 (v0.12.0) live desktop verification on host 山海天.

Verifies:
  1. Cold-desktop 4-step zero-coordinate lifecycle in ONE MCP batch:
     `launch_app("charmap")` -> `read_text(uia)` -> `close_window("charmap.exe")` -> `close_window(allow_missing=True)`
     and confirms 0 leaked `charmap.exe` windows on the OS desktop.
  2. Live `close_window` security invariants (Tier-3 hard deny on 1password.exe, E-Stop block, remote safety_reset deny).
  3. Live `veripane run --live --json` declarative playbook end-to-end (`launch_app` -> `read_text` -> `close_window`).
  4. Live `veripane bench --micro-only --json` v2 suite (all 11 metric groups present with real DXGI/UIA/SoM/Verifier/OCR data).
  5. 5-run live 3-app readback regression (Notepad + Edge + Calculator, strict readback, clean warm-Edge teardown).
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

    # Ensure clean cold desktop for charmap
    subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
    await asyncio.sleep(0.15)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    tmp = Path(tempfile.mkdtemp(prefix="veripane_v12_"))
    async def _approve_consent(_req: Any) -> ConsentResult:
        return ConsentResult(approved=True, status="approved", reason="live_v12_verify")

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
        # 1. Cold-desktop 4-step lifecycle batch (launch -> read -> close -> idempotent close)
        t0 = time.perf_counter()
        batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                {"kind": "read_text", "source": "uia", "filter": "高级查看", "require_match": True},
                {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
                {"kind": "close_window", "process_name": "charmap.exe", "allow_missing": True},
            ],
            verify_after=False,
        )
        batch_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        leftover_charmap = find_visible_windows(process_name="charmap.exe")
        c1_ok = (
            bool(batch.get("ok"))
            and batch.get("executed_count") == 4
            and batch["results"][0]["launch_result"]["status"] == "launched"
            and batch["results"][2]["close_result"]["status"] == "closed"
            and batch["results"][3]["close_result"]["status"] == "already_closed"
            and len(leftover_charmap) == 0
        )
        report["checks"]["cold_lifecycle_batch"] = {
            "passed": c1_ok,
            "duration_ms": batch_ms,
            "launch_ms": batch["results"][0]["launch_result"]["elapsed_ms"] if batch.get("results") else None,
            "close_ms": batch["results"][2]["close_result"]["elapsed_ms"] if len(batch.get("results", [])) >= 3 else None,
            "statuses": [
                batch["results"][0]["launch_result"]["status"],
                batch["results"][1]["read_result"].get("source", "ok"),
                batch["results"][2]["close_result"]["status"],
                batch["results"][3]["close_result"]["status"],
            ] if len(batch.get("results", [])) == 4 else [],
            "leftover_charmap_windows": len(leftover_charmap),
        }
        all_pass = all_pass and c1_ok

        # 2. Security invariants (Tier-3 close deny, E-Stop blocks close_window, remote safety_reset deny)
        t3_res = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "1password.exe", "allow_missing": True}],
            verify_after=False,
        )
        await rt.tool_safety_emergency_stop()
        es_close = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "charmap.exe", "allow_missing": True}],
            verify_after=False,
        )
        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=False, reason="v12_verify_reset")
        c2_ok = (
            (not t3_res["ok"])
            and t3_res["status"] == "denied"
            and t3_res["tier"] == "tier3_never_touch"
            and (not es_close["ok"])
            and es_close["status"] == "blocked_by_emergency_stop"
            and (not remote_reset["ok"])
            and bool(local_reset["ok"])
        )
        report["checks"]["security_invariants"] = {
            "passed": c2_ok,
            "tier3_close_status": t3_res.get("status"),
            "tier3_close_tier": t3_res.get("tier"),
            "estop_close_status": es_close.get("status"),
            "remote_reset_denied": not remote_reset.get("ok"),
            "local_reset_ok": bool(local_reset.get("ok")),
        }
        all_pass = all_pass and c2_ok

        # 3. Live CLI `veripane run --live --json` lifecycle playbook
        pb_path = tmp / "v12_lifecycle_playbook.json"
        pb_path.write_text(
            json.dumps(
                {
                    "actions": [
                        {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                        {"kind": "read_text", "source": "uia", "filter": "复制", "require_match": True},
                        {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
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
        pb_ms = round((time.perf_counter() - t_pb) * 1000.0, 1)
        pb_json = json.loads(pb_proc.stdout) if pb_proc.returncode == 0 and pb_proc.stdout.strip() else {}
        leftover_pb = find_visible_windows(process_name="charmap.exe")
        c3_ok = (
            pb_proc.returncode == 0
            and bool(pb_json.get("ok"))
            and pb_json.get("executed_count") == 3
            and len(leftover_pb) == 0
        )
        report["checks"]["cli_run_lifecycle_playbook"] = {
            "passed": c3_ok,
            "cli_wall_ms": pb_ms,
            "batch_ms": pb_json.get("duration_ms"),
            "executed_count": pb_json.get("executed_count"),
            "leftover_charmap_windows": len(leftover_pb),
        }
        all_pass = all_pass and c3_ok

        # 4. Live `veripane bench --micro-only --json` v2 suite
        t_b = time.perf_counter()
        b_proc = subprocess.run(
            [sys.executable, "-m", "veripane_brain.bench", "--micro-only", "--json", "--runs", "15"],
            capture_output=True,
            text=True,
            env=env,
            timeout=60,
        )
        b_wall_ms = round((time.perf_counter() - t_b) * 1000.0, 1)
        b_json = json.loads(b_proc.stdout) if b_proc.returncode == 0 and b_proc.stdout.strip() else {}
        req_keys = (
            "capture_ms",
            "capture_static_ms",
            "window_list_ms",
            "uia_ms",
            "som_render_ms",
            "verifier_ms",
            "win_ocr_ms",
            "click_ms",
            "control_step_ms",
            "estop_local_ms",
            "estop_ipc_ms",
        )
        c4_ok = (
            b_proc.returncode == 0
            and all(k in b_json for k in req_keys)
            and "dxgi" in str(b_json.get("encoded_frame", {}).get("backend", "")).lower()
            and b_json["capture_ms"]["p50_ms"] > 0
            and b_json["window_list_ms"]["p50_ms"] > 0
            and b_json["uia_ms"]["p50_ms"] > 0
            and b_json["som_render_ms"]["p50_ms"] > 0
            and b_json["verifier_ms"]["p50_ms"] > 0
            and bool(b_json["win_ocr_ms"].get("available"))
        )
        report["checks"]["bench_v2_micro"] = {
            "passed": c4_ok,
            "wall_ms": b_wall_ms,
            "backend": b_json.get("encoded_frame", {}).get("backend"),
            "capture_p50_ms": b_json.get("capture_ms", {}).get("p50_ms"),
            "capture_static_p50_ms": b_json.get("capture_static_ms", {}).get("p50_ms"),
            "window_list_p50_ms": b_json.get("window_list_ms", {}).get("p50_ms"),
            "uia_p50_ms": b_json.get("uia_ms", {}).get("p50_ms"),
            "uia_fg": b_json.get("uia_ms", {}).get("foreground_process"),
            "som_render_p50_ms": b_json.get("som_render_ms", {}).get("p50_ms"),
            "verifier_p50_ms": b_json.get("verifier_ms", {}).get("p50_ms"),
            "win_ocr_p50_ms": b_json.get("win_ocr_ms", {}).get("p50_ms"),
            "win_ocr_boxes": b_json.get("win_ocr_ms", {}).get("boxes"),
            "click_p50_ms": b_json.get("click_ms", {}).get("p50_ms"),
            "control_step_p50_ms": b_json.get("control_step_ms", {}).get("p50_ms"),
            "estop_local_p50_ms": b_json.get("estop_local_ms", {}).get("p50_ms"),
            "estop_ipc_p50_ms": b_json.get("estop_ipc_ms", {}).get("p50_ms"),
        }
        all_pass = all_pass and c4_ok

        # 5. 5-Run live 3-app readback regression (Notepad + Edge + Calculator)
        sess = await rt.tool_session_open(
            client_name="v12_live_verify",
            allowed_apps=["msedge.exe", "notepad.exe", "CalculatorApp.exe"],
            ttl_sec=180,
            note="v0.12.0 5-run 3-app regression",
        )
        sid = sess["session_id"]
        goals = [
            ("在记事本写「V12Run1」，在Edge搜「Rust async」，用计算器算 14*7 并读回结果", "98"),
            ("在记事本写「V12Run2」，在Edge搜「Windows UIA」，用计算器算 39+61 并读回结果", "100"),
            ("在记事本写「V12Run3」，在Edge搜「DXGI capture」，用计算器算 125-48 并读回结果", "77"),
            ("在记事本写「V12Run4」，在Edge搜「MCP protocol」，用计算器算 144/12 并读回结果", "12"),
            ("在记事本写「V12Run5」，在Edge搜「VeriPane agent」，用计算器算 19*5 并读回结果", "95"),
        ]
        runs: list[dict[str, Any]] = []
        for idx, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = res.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(res.get("all_passed")) and str(exp_calc) in str(calc_sub.get("readback", ""))
            runs.append(
                {
                    "run": idx,
                    "passed": ok_r,
                    "duration_ms": dt,
                    "calc_readback": calc_sub.get("readback", ""),
                    "edge_warm": next((s.get("details", {}).get("warm_window") for s in subs if s.get("kind") == "edge_search"), None),
                }
            )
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

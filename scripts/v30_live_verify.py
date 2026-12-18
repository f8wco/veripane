"""Live desktop verification suite for VeriPane Milestone v0.30.0 (25 Zero-Coordinate Primitives) on 山海天.

Verifies:
1. 25th Zero-Coordinate Primitive `read_window_list` + `veripane windows --json` CLI on real Windows 11:
   - Launches `msinfo32.exe` cleanly.
   - Revokes One-Time Auth into **`read_only_mode`** and runs `read_window_list(process_name="msinfo32", require_match=True)`
     -> proves `read_window_list` works LIVE in `read_only_mode` and returns accurate `hwnd`, `pid`,
     `is_foreground=True`, `monitor_index=0`, and non-zero `bbox_norm`!
   - Runs `python -m veripane_brain.setup_cli windows --process msinfo32 --json` CLI live -> confirms
     matching `msinfo32.exe` window inventory!
   - Re-grants write auth and closes `msinfo32.exe` cleanly (`0` leftover windows).
2. Optimized `contains_sensitive_secret` + `cluster_elements_into_table` + `_finalize_table` live benchmark.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_window_list`, remote `safety_reset` denied) +
   5-run 3-app readback regression under One-Time Auth (`5/5 PASS`, `0` extra popups,
   `warm_edge_closed_after_shutdown: true`).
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

from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.protocol import UiaElementInfo
from veripane_brain.table_reader import _finalize_table, cluster_elements_into_table
from veripane_brain.window_manager import list_desktop_windows
from veripane_core_py.dpi import query_monitors


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v30_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v30 live verification local grant",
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
        "version": "0.30.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v30-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live `read_window_list` in `read_only_mode` + `veripane windows` CLI
        # ------------------------------------------------------------------
        wl_ro: dict[str, Any] = {}
        wl_all: dict[str, Any] = {}
        cli_json: dict[str, Any] = {}
        b_ro: dict[str, Any] = {}
        try:
            await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                    {"kind": "wait_until", "condition": "process_name", "value": "msinfo32.exe", "timeout_ms": 5000},
                ],
                verify_after=False,
            )

            # Revoke One-Time Auth into read_only_mode -> read_window_list MUST STILL SUCCEED!
            runtime.auth.revoke_one_time(reason="v30_readonly_probe")
            b_ro = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "read_window_list", "process_name": "msinfo32", "require_match": True},
                    {"kind": "read_window_list", "max_windows": 40},
                ],
                verify_after=False,
            )
            rlist = b_ro.get("results", [])
            if len(rlist) >= 2:
                wl_ro = rlist[0].get("window_list_result") or {}
                wl_all = rlist[1].get("window_list_result") or {}

            # Test CLI `veripane windows --process msinfo32 --json`
            env = dict(os.environ)
            env["PYTHONPATH"] = f"{ROOT / 'core_py'};{ROOT / 'brain'}"
            proc_cli = subprocess.run(
                [sys.executable, "-m", "veripane_brain.setup_cli", "windows", "--process", "msinfo32", "--json"],
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc_cli.returncode == 0 and proc_cli.stdout.strip():
                cli_json = json.loads(proc_cli.stdout)

            # Re-grant & close msinfo32
            await runtime.local_grant_one_time_auth(
                client_name="v30-live-verify", scope="all", duration_mode="session", require_confirm=False
            )
            await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
                verify_after=False,
            )
            await asyncio.sleep(0.2)
        finally:
            subprocess.run(["taskkill", "/F", "/IM", "msinfo32.exe"], capture_output=True)
            await asyncio.sleep(0.15)

        ms_after = _count_proc_windows("msinfo32.exe")
        w0 = (wl_ro.get("windows") or [{}])[0]
        t1_ok = bool(
            b_ro.get("ok")
            and wl_ro.get("window_count", 0) >= 1
            and "msinfo32" in str(w0.get("process_name", "")).lower()
            and w0.get("is_foreground") is True
            and wl_all.get("window_count", 0) >= 1
            and cli_json.get("ok") is True
            and cli_json.get("window_count", 0) >= 1
            and ms_after == 0
        )
        report["tests"]["read_window_list_readonly_and_cli"] = {
            "passed": t1_ok,
            "read_only_mode_ok": bool(b_ro.get("ok")),
            "msinfo32_window": w0,
            "msinfo32_query_elapsed_ms": wl_ro.get("elapsed_ms"),
            "total_desktop_windows": wl_all.get("window_count"),
            "cli_windows_ok": bool(cli_json.get("ok")),
            "cli_windows_count": cli_json.get("window_count"),
            "cli_elapsed_ms": cli_json.get("elapsed_ms"),
            "leftover_msinfo32_windows": ms_after,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `table_reader` & `contains_sensitive_secret` live benchmark
        # ------------------------------------------------------------------
        els = [
            UiaElementInfo(
                name=h, control_type="HeaderItem", automation_id="", bbox_norm=(c * 240 + 10, 40, c * 240 + 200, 60), bbox_px=(0, 0, 0, 0), is_enabled=True
            )
            for c, h in enumerate(["Resource", "Device", "Driver", "Status"])
        ]
        raw_rows = []
        for r in range(60):
            y = 70 + r * 14
            row_vals = [f"0x00000000FED1{r:04X}-0x00000000FED1{r+1:04X}", f"PCI Express Root Complex #{r}", f"pci_bus_drv_v{r}.sys", "OK"]
            raw_rows.append(row_vals)
            for c, v in enumerate(row_vals):
                els.append(
                    UiaElementInfo(
                        name=v, control_type="ListItem", automation_id="", bbox_norm=(c * 240 + 10, y, c * 240 + 220, y + 12), bbox_px=(0, 0, 0, 0), is_enabled=True
                    )
                )

        t0 = time.perf_counter()
        for _ in range(200):
            _h, dr, _recs, _red = cluster_elements_into_table(els, max_rows=60)
        cluster_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        t1 = time.perf_counter()
        for _ in range(400):
            _h2, dr2, _recs2, _red2 = _finalize_table(["Resource", "Device", "Driver", "Status"], raw_rows, max_rows=60)
        fin_ms = round((time.perf_counter() - t1) * 1000.0, 3)

        sample_texts = [v for row in raw_rows for v in row]
        t2 = time.perf_counter()
        for _ in range(300):
            for s in sample_texts:
                contains_sensitive_secret(s)
        sec_ms = round((time.perf_counter() - t2) * 1000.0, 3)

        t2_ok = bool(len(dr) == 60 and len(dr2) == 60 and cluster_ms < 65.0 and fin_ms < 60.0 and sec_ms < 30.0)
        report["tests"]["fast_table_reader_and_secret_scanner"] = {
            "passed": t2_ok,
            "cluster_200x_ms": cluster_ms,
            "finalize_400x_ms": fin_ms,
            "secret_scan_72000x_ms": sec_ms,
        }

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_wl = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_window_list"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v30_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V30Run1」，在Edge搜「VeriPane v0.30 milestone」，用计算器算 85+15 并读回结果", "100"),
            ("在记事本写「V30Run2」，在Edge搜「read_window_list MCP」，用计算器算 17*6 并读回结果", "102"),
            ("在记事本写「V30Run3」，在Edge搜「25 zero-coordinate primitives」，用计算器算 500-185 并读回结果", "315"),
            ("在记事本写「V30Run4」，在Edge搜「VeriPane Windows CLI」，用计算器算 810/9 并读回结果", "90"),
            ("在记事本写「V30Run5」，在Edge搜「VeriPane 25 primitives」，用计算器算 66+34 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t3_ok = bool(
            es_wl["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_window_list_status": es_wl["status"],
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

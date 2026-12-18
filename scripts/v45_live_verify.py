"""Live desktop verification suite for VeriPane v0.45.0 (Milestone Round 43 — 40 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. Milestone 40th Zero-Coordinate Primitive `read_tooltip` on a real visible Win32 `tooltips_class32`
   tooltip popup (`"VeriPane 40th Primitive Tooltip: Zero-Screenshot Ready"`):
   - Step 1: Call `read_tooltip(require_found=True, expect_contains="40th Primitive")` ->
     asserts `status == "ok"`, `found == True`, exact tooltip text captured.
   - Step 2: Revoke One-Time Auth (`read_only_mode`) and call `read_tooltip(require_found=True)` ->
     proves read-only mode succeeds (`allowed_in_read_only_mode == True`) with **`cursor_moved_px == 0`**,
     cleanly closes the test dialog (`0` leftovers).
2. Optimized `brain/veripane_brain/window_manager.py` benchmarks (`match_window_entry` + LIVE Windows 11
   `list_desktop_windows(mon, gatekeeper=gk)`) vs `v0.44.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_tooltip`, remote `safety_reset` denied) +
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

from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.window_manager import (  # noqa: E402
    FocusWindowSpec,
    WindowEntry,
    list_desktop_windows,
    match_window_entry,
)
from veripane_core_py.dpi import query_monitors  # noqa: E402

_PS_TOOLTIP_DIALOG = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'VeriPane V45 TooltipTest'
$form.Size = New-Object System.Drawing.Size(420, 160)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$btn = New-Object System.Windows.Forms.Button
$btn.Text = 'Inspect Target'
$btn.Location = New-Object System.Drawing.Point(30, 30)
$btn.Size = New-Object System.Drawing.Size(140, 34)
$form.Controls.Add($btn)

$tt = New-Object System.Windows.Forms.ToolTip
$tt.IsBalloon = $false
$tt.ShowAlways = $true

$form.Add_Shown({
    $form.Activate()
    $tt.Show('VeriPane 40th Primitive Tooltip: Zero-Screenshot Ready', $btn, 10, 40, 20000)
    [Console]::Out.WriteLine('READY')
    [Console]::Out.Flush()
})
[void]$form.ShowDialog()
"""


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_window_manager() -> dict[str, Any]:
    mon = query_monitors()[0]
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    wins = []
    for i in range(60):
        proc = "Notepad.exe" if i == 47 else (f"App{i}.exe" if i % 4 else "msedge.exe")
        title = "Project Notes - Notepad" if i == 47 else f"Document Window {i} - Workspace"
        wins.append(
            WindowEntry(
                hwnd=10000 + i,
                pid=2000 + i,
                process_name=proc,
                window_title=title,
                bbox_norm=(10, 20, 800, 600),
                is_minimized=(i % 3 == 0),
                is_foreground=(i == 5),
                monitor_index=0,
                blocked_tier3=False,
                requires_session_tier1=False,
                raw_title=title,
            )
        )
    spec = FocusWindowSpec(process_name="notepad", title_contains="Project Notes")

    hit = match_window_entry(spec, wins)
    lw = list_desktop_windows(mon, gatekeeper=gk)

    t_match, t_live = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(10000):
            match_window_entry(spec, wins)
        t_match.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(200):
            list_desktop_windows(mon, gatekeeper=gk)
        t_live.append((time.perf_counter() - t0) * 1000.0)

    t_match.sort()
    t_live.sort()
    passed = bool(
        hit is not None
        and hit.hwnd == 10047
        and t_match[1] < 130.0
        and t_live[1] < 100.0
    )
    return {
        "passed": passed,
        "match_window_entry_10k_ms": round(t_match[1], 3),
        "match_speedup_vs_v044": round(341.857 / t_match[1], 2),
        "live_list_windows_200_ms": round(t_live[1], 3),
        "live_list_windows_per_call_ms": round(t_live[1] / 200.0, 3),
        "live_list_speedup_vs_v044": round(80.415 / t_live[1], 2),
        "live_window_count": len(lw),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v45_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v45 live verification local grant",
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
        "version": "0.45.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    ps_proc: subprocess.Popen[str] | None = None

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v45-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Milestone 40th Primitive `read_tooltip` on real Windows 11 `tooltips_class32`
        # ------------------------------------------------------------------
        ps_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _PS_TOOLTIP_DIALOG],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert ps_proc.stdout is not None
        ready_line = await asyncio.to_thread(ps_proc.stdout.readline)
        assert "READY" in ready_line, f"Tooltip dialog failed to open: {ready_line!r}"
        await asyncio.sleep(0.20)

        pos_before = _get_cursor_pos()

        tt1_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_tooltip",
                    "require_found": True,
                    "expect_contains": "40th Primitive",
                }
            ],
            verify_after=False,
        )
        tt1 = ((tt1_r.get("results") or [{}])[0]).get("tooltip_result") or {}

        # Revoke One-Time Auth -> `read_only_mode` MUST STILL ALLOW `read_tooltip`!
        runtime.auth.revoke_one_time(reason="v45_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_tooltip", "require_found": True}],
            verify_after=False,
        )
        ro_tt = ((ro_r.get("results") or [{}])[0]).get("tooltip_result") or {}

        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        if ps_proc.poll() is None:
            ps_proc.terminate()
            try:
                ps_proc.wait(timeout=2.0)
            except Exception:
                ps_proc.kill()
        ps_proc = None
        await asyncio.sleep(0.15)

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v45-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            tt1_r.get("ok") is True
            and tt1.get("status") == "ok"
            and tt1.get("found") is True
            and "40th primitive" in str(tt1.get("primary_text") or "").lower()
            and ro_r.get("ok") is True
            and ro_tt.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_tooltip_live_and_readonly"] = {
            "passed": t1_ok,
            "tooltip_ms": tt1.get("elapsed_ms"),
            "primary_text": tt1.get("primary_text"),
            "count": tt1.get("count"),
            "source": (tt1.get("items") or [{}])[0].get("source"),
            "class_name": (tt1.get("items") or [{}])[0].get("class_name"),
            "readonly_tooltip_ms": ro_tt.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_tt.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `window_manager.py` Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_window_manager_bench"] = _bench_fast_window_manager()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_tt = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_tooltip"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v45_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V45Run1」，在Edge搜「VeriPane v0.45 40 primitives」，用计算器算 20*5 并读回结果", "100"),
            ("在记事本写「V45Run2」，在Edge搜「VeriPane read_tooltip」，用计算器算 410+190 并读回结果", "600"),
            ("在记事本写「V45Run3」，在Edge搜「Win32 tooltips_class32 UIA」，用计算器算 880-380 并读回结果", "500"),
            ("在记事本写「V45Run4」，在Edge搜「VeriPane fast window_manager」，用计算器算 810/9 并读回结果", "90"),
            ("在记事本写「V45Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 40+60 并读回结果", "100"),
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
            es_tt["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_tooltip_status": es_tt["status"],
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
        if ps_proc is not None and ps_proc.poll() is None:
            ps_proc.kill()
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

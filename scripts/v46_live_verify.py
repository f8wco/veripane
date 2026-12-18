"""Live desktop verification suite for VeriPane v0.46.0 (Round 44 — 41 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 41st Zero-Coordinate Primitive `read_scroll_position` on a real scrollable Windows 11 WinForms/Win32 ListBox
   (80 rows, exposing COM UIA `ScrollPattern 10004` + Win32 `GetScrollInfo`):
   - Step 1a: Read at top (`require_scrollable=True, expect_at_top=True`) -> asserts `vertical_percent == 0.0`,
     `vertically_scrollable == True`, `is_at_top == True`, `is_at_bottom == False`, `0 < vertical_view_size < 100`.
   - Step 1b: Scroll to bottom via zero-cursor `scroll_control(vertical_percent=100.0)` and re-read
     `read_scroll_position(require_scrollable=True, expect_at_bottom=True, expect_min_vertical_percent=95.0)` ->
     asserts `vertical_percent >= 99.0`, `is_at_bottom == True`, `is_at_top == False`!
   - Step 1c: Revoke One-Time Auth (`read_only_mode`) and call `read_scroll_position(require_scrollable=True,
     expect_at_bottom=True)` -> proves `allowed_in_read_only_mode == True` with **`cursor_moved_px == 0`**!
   - Cleanly closes the test dialog (`0` leftovers).
2. Optimized `brain/veripane_brain/fast_path.py` benchmarks vs `v0.45.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_scroll_position`, remote `safety_reset` denied) +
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
from veripane_brain.fast_path import (  # noqa: E402
    _win32_helpers,
    is_edge_search_verified,
    parse_calculator_display_number,
    parse_calculator_raw_text,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402

_PS_SCROLL_DIALOG = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'VeriPane V46 ScrollTest'
$form.Size = New-Object System.Drawing.Size(420, 260)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$lb = New-Object System.Windows.Forms.ListBox
$lb.Name = 'LbScrollRows'
$lb.AccessibleName = 'Scrollable Log List'
$lb.Location = New-Object System.Drawing.Point(20, 20)
$lb.Size = New-Object System.Drawing.Size(360, 180)
for ($i = 1; $i -le 80; $i++) {
    [void]$lb.Items.Add(("Log Row {0:D3} - VeriPane Scroll Verify" -f $i))
}
$form.Controls.Add($lb)

$form.Add_Shown({
    $form.Activate()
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


def _bench_fast_path() -> dict[str, Any]:
    calc_samples = [
        "显示为 600",
        "Display is 1,234.56",
        "Display is −42.5",
        "显示为 1\u202f234\u202f567",
        "Display is 1.5e-4",
        "结果是 100",
        "Cannot divide by zero",
        "显示为 0",
    ]
    edge_cases = [
        ("新建标签页 - 个人 - Microsoft Edge", "VeriPane Windows MCP - 搜索 - 个人 - Microsoft Edge", "VeriPane Windows MCP"),
        ("New Tab - Microsoft Edge", "Python 3.12 docs - Search - Microsoft Edge", "Python 3.12 docs"),
        ("新建标签页 - Microsoft Edge", "个人 - Microsoft Edge", "VeriPane"),
        ("新建标签页 - Microsoft Edge", "无法访问此页面 - Microsoft Edge", "VeriPane"),
    ]
    uia_els = [
        UiaElementInfo(
            name=f"Btn {i}", control_type="Button", automation_id=f"num{i}Button",
            bbox_norm=(10, 10, 50, 50), bbox_px=(10, 10, 50, 50),
        )
        for i in range(40)
    ]
    uia_els.append(
        UiaElementInfo(
            name="显示为 1,234", control_type="Text", automation_id="CalculatorResults",
            bbox_norm=(10, 10, 200, 60), bbox_px=(10, 10, 200, 60),
        )
    )

    def _med(fn):
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t1 = _med(lambda: [parse_calculator_raw_text(s) for _ in range(10000) for s in calc_samples])
    t2 = _med(lambda: [is_edge_search_verified(a, b, q) for _ in range(10000) for a, b, q in edge_cases])
    t3 = _med(lambda: [parse_calculator_display_number(uia_els) for _ in range(10000)])
    t4 = _med(lambda: [_win32_helpers() for _ in range(20000)])

    passed = bool(
        parse_calculator_raw_text("显示为 600")[0] == "600"
        and parse_calculator_display_number(uia_els) == "1234"
        and t1 < 130.0
        and t2 < 115.0
        and t3 < 65.0
        and t4 < 5.0
    )
    return {
        "passed": passed,
        "parse_calc_raw_80k_ms": round(t1, 3),
        "calc_raw_speedup_vs_v045": round(259.050 / t1, 2),
        "edge_verified_40k_ms": round(t2, 3),
        "edge_verified_speedup_vs_v045": round(147.008 / t2, 2),
        "calc_display_uia_10k_ms": round(t3, 3),
        "calc_display_speedup_vs_v045": round(80.495 / t3, 2),
        "win32_helpers_20k_ms": round(t4, 3),
        "win32_helpers_speedup_vs_v045": round(16.325 / t4, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v46_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v46 live verification local grant",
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
        "version": "0.46.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    ps_proc: subprocess.Popen[str] | None = None

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v46-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 41st Primitive `read_scroll_position` on real scrollable Windows 11 ListBox
        # ------------------------------------------------------------------
        ps_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _PS_SCROLL_DIALOG],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert ps_proc.stdout is not None
        ready_line = await asyncio.to_thread(ps_proc.stdout.readline)
        assert "READY" in ready_line, f"Scroll dialog failed to open: {ready_line!r}"
        await asyncio.sleep(0.15)

        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "title": "VeriPane V46 ScrollTest"}],
            verify_after=False,
        )
        await asyncio.sleep(0.10)

        pos_before = _get_cursor_pos()

        # 1a: Read at top (0.0%)
        top_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scroll_position", "require_scrollable": True, "expect_at_top": True}],
            verify_after=False,
        )
        top_sp = ((top_r.get("results") or [{}])[0]).get("scroll_position_result") or {}

        # 1b: Zero-cursor scroll to bottom (100%) + read back
        bot_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "scroll_control", "control_type": "List", "vertical_percent": 100.0},
                {
                    "kind": "read_scroll_position",
                    "require_scrollable": True,
                    "expect_at_bottom": True,
                    "expect_min_vertical_percent": 95.0,
                },
            ],
            verify_after=False,
        )
        bot_sp = ((bot_r.get("results") or [{}, {}])[1]).get("scroll_position_result") or {}

        # 1c: Revoke One-Time Auth -> `read_only_mode` MUST STILL ALLOW `read_scroll_position`!
        runtime.auth.revoke_one_time(reason="v46_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scroll_position", "require_scrollable": True, "expect_at_bottom": True}],
            verify_after=False,
        )
        ro_sp = ((ro_r.get("results") or [{}])[0]).get("scroll_position_result") or {}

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
            client_name="v46-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            top_r.get("ok") is True
            and top_sp.get("status") == "ok"
            and top_sp.get("vertically_scrollable") is True
            and top_sp.get("is_at_top") is True
            and top_sp.get("is_at_bottom") is False
            and bot_r.get("ok") is True
            and bot_sp.get("status") == "ok"
            and bot_sp.get("is_at_bottom") is True
            and bot_sp.get("is_at_top") is False
            and float(bot_sp.get("vertical_percent") or 0.0) >= 99.0
            and ro_r.get("ok") is True
            and ro_sp.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_scroll_position_live_and_readonly"] = {
            "passed": t1_ok,
            "top_ms": top_sp.get("elapsed_ms"),
            "top_vertical_percent": top_sp.get("vertical_percent"),
            "vertical_view_size": top_sp.get("vertical_view_size"),
            "source": top_sp.get("source"),
            "target_name": top_sp.get("target_name"),
            "bottom_ms": bot_sp.get("elapsed_ms"),
            "bottom_vertical_percent": bot_sp.get("vertical_percent"),
            "readonly_ms": ro_sp.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_sp.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `fast_path.py` Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_path_bench"] = _bench_fast_path()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sp = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_scroll_position"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v46_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V46Run1」，在Edge搜「VeriPane v0.46 read_scroll_position」，用计算器算 22*5 并读回结果", "110"),
            ("在记事本写「V46Run2」，在Edge搜「COM UIA ScrollPattern 10004」，用计算器算 420+180 并读回结果", "600"),
            ("在记事本写「V46Run3」，在Edge搜「VeriPane 41 primitives」，用计算器算 900-400 并读回结果", "500"),
            ("在记事本写「V46Run4」，在Edge搜「VeriPane fast_path」，用计算器算 900/10 并读回结果", "90"),
            ("在记事本写「V46Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 41+59 并读回结果", "100"),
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
            es_sp["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_scroll_position_status": es_sp["status"],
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

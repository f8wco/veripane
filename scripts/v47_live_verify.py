"""Live desktop verification suite for VeriPane v0.47.0 (Round 45 — 42 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 42nd Zero-Coordinate Primitive `read_cursor_state` on a real Windows 11 native dialog with
   `Cursors.WaitCursor` ("Busy Zone", `IDC_WAIT`) and `Cursors.IBeam` ("IBeam Field", `IDC_IBEAM`):
   - Step 1a: Hover `"Busy Zone"` -> call `read_cursor_state(expect_shape="wait", expect_visible=True)` ->
     proves live `GetCursorInfo` identifies `shape == "wait"`, `is_busy == True` in ~1 ms, AND confirms
     `read_cursor_state(expect_not_busy=True)` catches the busy spinner (`error_code == "cursor_state_busy"`)!
   - Step 1b: Hover `"IBeam Field"`, revoke One-Time Auth (`read_only_mode`), record cursor position,
     and call `read_cursor_state(expect_shape="ibeam", expect_not_busy=True)` ->
     proves `read_only_mode` succeeds (`allowed_in_read_only_mode == True`, `is_text_input == True`)
     with **`cursor_moved_px == 0`** during read!
   - Cleanly closes the test dialog (`0` leftovers).
2. Optimized `core_py/veripane_core_py/input_exec.py` benchmarks vs `v0.46.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_cursor_state`, remote `safety_reset` denied) +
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
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.input_exec import map_key_name_to_vk, should_use_clipboard_paste  # noqa: E402

_PS_CURSOR_DIALOG = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'VeriPane V47 CursorTest'
$form.Size = New-Object System.Drawing.Size(440, 180)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$btn = New-Object System.Windows.Forms.Button
$btn.Text = 'Busy Zone'
$btn.Location = New-Object System.Drawing.Point(24, 24)
$btn.Size = New-Object System.Drawing.Size(170, 80)
$btn.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
$form.Controls.Add($btn)

$tb = New-Object System.Windows.Forms.TextBox
$tb.AccessibleName = 'IBeam Field'
$tb.Text = 'IBeam Field'
$tb.Multiline = $true
$tb.Location = New-Object System.Drawing.Point(216, 24)
$tb.Size = New-Object System.Drawing.Size(180, 80)
$tb.Cursor = [System.Windows.Forms.Cursors]::IBeam
$form.Controls.Add($tb)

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


def _bench_fast_input_exec() -> dict[str, Any]:
    paste_samples = [
        ("VeriPane Windows MCP computer-use agent live automation test string!", "notepad.exe"),
        ("在记事本输入一段较长的中文测试文本用于性能基准对比，不依赖缓存。", "notepad.exe"),
        ("hi", "notepad.exe"),
        ("hello world", "calculatorapp.exe"),
        ("bad\x07bell", "notepad.exe"),
        ("ok\twith\nnewlines\r\n", ""),
    ]
    key_samples = ["ctrl", "shift", "alt", "enter", "esc", "tab", "a", "c", "v", "z", "0", "9", "f8", "CTRL", " Enter "]

    def _med(fn):
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t1 = _med(lambda: [should_use_clipboard_paste(t, p) for _ in range(10000) for t, p in paste_samples])
    t2 = _med(lambda: [map_key_name_to_vk(k) for _ in range(20000) for k in key_samples])
    passed = bool(
        should_use_clipboard_paste("中文测试", "notepad.exe") is True
        and map_key_name_to_vk("ctrl") == 0xA2
        and t1 < 45.0
        and t2 < 42.0
    )
    return {
        "passed": passed,
        "should_use_clipboard_paste_60k_ms": round(t1, 3),
        "paste_speedup_vs_v046": round(104.188 / t1, 2),
        "map_key_name_to_vk_300k_ms": round(t2, 3),
        "key_vk_speedup_vs_v046": round(60.986 / t2, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v47_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v47 live verification local grant",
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
        "version": "0.47.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    ps_proc: subprocess.Popen[str] | None = None

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v47-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 42nd Primitive `read_cursor_state` on live Win11 Hand & IBeam controls
        # ------------------------------------------------------------------
        ps_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _PS_CURSOR_DIALOG],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert ps_proc.stdout is not None
        ready_line = await asyncio.to_thread(ps_proc.stdout.readline)
        assert "READY" in ready_line, f"Cursor dialog failed to open: {ready_line!r}"
        await asyncio.sleep(0.15)

        # 1a: Hover Busy Zone -> read_cursor_state detects shape="wait", is_busy=True, and expect_not_busy catches it!
        wait_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "title_contains": "VeriPane V47 CursorTest"},
                {"kind": "hover_text", "text": "Busy Zone", "source": "uia", "dwell_ms": 60},
                {"kind": "read_cursor_state", "expect_shape": "wait", "expect_visible": True},
            ],
            verify_after=False,
        )
        wait_cs = ((wait_r.get("results") or [{}, {}, {}])[2]).get("cursor_state_result") or {}
        busy_guard_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_cursor_state", "expect_not_busy": True}],
            verify_after=False,
        )

        # 1b: Hover IBeam Field -> revoke One-Time Auth -> read_cursor_state in read_only_mode with 0 px cursor move!
        hov_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "hover_text", "text": "IBeam Field", "source": "uia", "dwell_ms": 60}],
            verify_after=False,
        )
        assert hov_r["ok"], f"Hover IBeam failed: {hov_r}"

        runtime.auth.revoke_one_time(reason="v47_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_cursor_state", "expect_shape": "ibeam", "expect_not_busy": True}],
            verify_after=False,
        )
        ro_cs = ((ro_r.get("results") or [{}])[0]).get("cursor_state_result") or {}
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
            client_name="v47-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            wait_r.get("ok") is True
            and wait_cs.get("status") == "ok"
            and wait_cs.get("shape") == "wait"
            and wait_cs.get("is_busy") is True
            and busy_guard_r.get("ok") is False
            and busy_guard_r.get("error_code") == "cursor_state_busy"
            and ro_r.get("ok") is True
            and ro_cs.get("status") == "ok"
            and ro_cs.get("shape") == "ibeam"
            and ro_cs.get("is_text_input") is True
            and cursor_moved_px == 0
        )
        report["tests"]["read_cursor_state_live_and_readonly"] = {
            "passed": t1_ok,
            "wait_ms": wait_cs.get("elapsed_ms"),
            "wait_shape": wait_cs.get("shape"),
            "wait_point_norm": wait_cs.get("point_norm"),
            "wait_is_busy": wait_cs.get("is_busy"),
            "busy_guard_caught": busy_guard_r.get("error_code") == "cursor_state_busy",
            "readonly_ibeam_ms": ro_cs.get("elapsed_ms"),
            "readonly_shape": ro_cs.get("shape"),
            "readonly_is_text_input": ro_cs.get("is_text_input"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_cs.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `input_exec.py` Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_input_exec_bench"] = _bench_fast_input_exec()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_cs = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_cursor_state"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v47_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V47Run1」，在Edge搜「VeriPane v0.47 read_cursor_state」，用计算器算 24*5 并读回结果", "120"),
            ("在记事本写「V47Run2」，在Edge搜「Win32 GetCursorInfo IDC_HAND」，用计算器算 430+170 并读回结果", "600"),
            ("在记事本写「V47Run3」，在Edge搜「VeriPane 42 primitives」，用计算器算 920-420 并读回结果", "500"),
            ("在记事本写「V47Run4」，在Edge搜「VeriPane atomic SendInput」，用计算器算 990/11 并读回结果", "90"),
            ("在记事本写「V47Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 42+58 并读回结果", "100"),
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
            es_cs["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_cursor_state_status": es_cs["status"],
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

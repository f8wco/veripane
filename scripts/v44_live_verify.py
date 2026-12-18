"""Live desktop verification suite for VeriPane v0.44.0 (Round 42 — 39 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 39th Zero-Coordinate Primitive `read_progress_bar` on a real Windows 11 native WinForms/Win32 dialog
   containing TWO real `msctls_progress32` / COM UIA `ProgressBar (50012)` controls:
   - Determinate bar (`AccessibleName="Download Progress"`, `Value=73`, `Min=0`, `Max=100`)
   - Indeterminate Marquee bar (`AccessibleName="Verify Progress"`, `PBS_MARQUEE`)
   - Step 1: Call `read_progress_bar(target="Download", require_found=True, expect_min_percent=70, expect_max_percent=75)` ->
     asserts `status == "ok"`, `primary_percent == 73.0`, `count == 1`, `is_indeterminate == False`.
   - Step 2: Revoke One-Time Auth (`read_only_mode`) and call `read_progress_bar(require_found=True)` ->
     proves read-only mode succeeds (`allowed_in_read_only_mode == True`), returns BOTH bars
     (`count == 2`, `primary_percent == 73.0`, `any_indeterminate == True`), **`cursor_moved_px == 0`**,
     cleanly closes the test dialog (`0` leftovers).
2. Optimized `brain/veripane_brain/win_ocr.py` benchmarks (`normalize_ocr_text`, `cluster_ocr_lines_to_boxes`,
   slotted `OcrBox.to_dict`) vs `v0.43.0` baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_progress_bar`, remote `safety_reset` denied) +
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
from veripane_brain.win_ocr import cluster_ocr_lines_to_boxes, normalize_ocr_text  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402

_PS_PROGRESS_DIALOG = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'VeriPane V44 ProgressTest'
$form.Size = New-Object System.Drawing.Size(440, 180)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$pb1 = New-Object System.Windows.Forms.ProgressBar
$pb1.Name = 'PbDownload'
$pb1.AccessibleName = 'Download Progress'
$pb1.Location = New-Object System.Drawing.Point(24, 24)
$pb1.Size = New-Object System.Drawing.Size(370, 28)
$pb1.Minimum = 0
$pb1.Maximum = 100
$pb1.Value = 73
$form.Controls.Add($pb1)

$pb2 = New-Object System.Windows.Forms.ProgressBar
$pb2.Name = 'PbVerify'
$pb2.AccessibleName = 'Verify Progress'
$pb2.Location = New-Object System.Drawing.Point(24, 72)
$pb2.Size = New-Object System.Drawing.Size(370, 28)
$pb2.Style = [System.Windows.Forms.ProgressBarStyle]::Marquee
$form.Controls.Add($pb2)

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


def _bench_fast_win_ocr() -> dict[str, Any]:
    samples = [
        "文 件 编 辑 查 看 帮 助",
        "保 存 更 改 到 桌 面",
        "第 1 页  共 12 页",
        "Save   Changes",
        "UTF-8",
        "打 开 设 置 (Ctrl+,)",
        "确 定",
        "取 消 操 作",
    ]
    lines = []
    for row in range(30):
        y = 20 + row * 36
        words = []
        if row % 2 == 0:
            for col, ch in enumerate(["文", "件", "编", "辑", "查", "看", "帮", "助"]):
                words.append({"t": ch, "x": 20 + col * 18 + (80 if col >= 4 else 0), "y": y, "w": 16, "h": 18})
        else:
            for col, tok in enumerate(["Save", "Changes", "Open", "Settings", "UTF-8", "100%"]):
                words.append({"t": tok, "x": 20 + col * 68 + (90 if col >= 3 else 0), "y": y, "w": 46, "h": 18})
        lines.append({"line": "", "words": words})

    boxes = cluster_ocr_lines_to_boxes(lines, 1920, 1080)
    t_norm, t_clust, t_dict = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(10000):
            for s in samples:
                normalize_ocr_text(s)
        t_norm.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            cluster_ocr_lines_to_boxes(lines, 1920, 1080)
        t_clust.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(2000):
            for b in boxes:
                b.to_dict()
        t_dict.append((time.perf_counter() - t0) * 1000.0)

    t_norm.sort()
    t_clust.sort()
    t_dict.sort()
    passed = bool(
        normalize_ocr_text("文 件 编 辑") == "文件编辑"
        and len(boxes) == 60
        and t_norm[1] < 130.0
        and t_clust[1] < 270.0
        and t_dict[1] < 40.0
    )
    return {
        "passed": passed,
        "normalize_ocr_text_80k_ms": round(t_norm[1], 3),
        "norm_speedup_vs_v043": round(167.990 / t_norm[1], 2),
        "cluster_ocr_lines_1k_ms": round(t_clust[1], 3),
        "cluster_speedup_vs_v043": round(321.819 / t_clust[1], 2),
        "ocr_box_to_dict_120k_ms": round(t_dict[1], 3),
        "to_dict_speedup_vs_v043": round(368.391 / t_dict[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v44_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v44 live verification local grant",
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
        "version": "0.44.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    ps_proc: subprocess.Popen[str] | None = None

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v44-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_progress_bar` on real WinForms/Win32 ProgressBars
        # ------------------------------------------------------------------
        ps_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _PS_PROGRESS_DIALOG],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert ps_proc.stdout is not None
        ready_line = await asyncio.to_thread(ps_proc.stdout.readline)
        assert "READY" in ready_line, f"Progress dialog failed to open: {ready_line!r}"
        await asyncio.sleep(0.15)

        # Ensure the dialog has foreground focus
        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "title": "VeriPane V44 ProgressTest"}],
            verify_after=False,
        )
        await asyncio.sleep(0.10)

        pos_before = _get_cursor_pos()

        # 1a: Filtered read of determinate 73% bar with min/max percent assertions
        pb1_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_progress_bar",
                    "target": "Download",
                    "require_found": True,
                    "expect_min_percent": 70.0,
                    "expect_max_percent": 75.0,
                }
            ],
            verify_after=False,
        )
        pb1 = ((pb1_r.get("results") or [{}])[0]).get("progress_bar_result") or {}

        # 1b: Revoke One-Time Auth -> `read_only_mode` MUST STILL ALLOW `read_progress_bar` & detect BOTH bars!
        runtime.auth.revoke_one_time(reason="v44_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_progress_bar", "require_found": True}],
            verify_after=False,
        )
        ro_pb = ((ro_r.get("results") or [{}])[0]).get("progress_bar_result") or {}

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
            client_name="v44-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            pb1_r.get("ok") is True
            and pb1.get("status") == "ok"
            and pb1.get("count") == 1
            and pb1.get("primary_percent") == 73.0
            and pb1.get("any_indeterminate") is False
            and ro_r.get("ok") is True
            and ro_pb.get("status") == "ok"
            and ro_pb.get("count") == 2
            and ro_pb.get("primary_percent") == 73.0
            and ro_pb.get("any_indeterminate") is True
            and cursor_moved_px == 0
        )
        report["tests"]["read_progress_bar_live_and_readonly"] = {
            "passed": t1_ok,
            "filtered_73pct_ms": pb1.get("elapsed_ms"),
            "filtered_primary_percent": pb1.get("primary_percent"),
            "filtered_source": (pb1.get("items") or [{}])[0].get("source"),
            "readonly_all_ms": ro_pb.get("elapsed_ms"),
            "readonly_count": ro_pb.get("count"),
            "readonly_primary_percent": ro_pb.get("primary_percent"),
            "readonly_any_indeterminate": ro_pb.get("any_indeterminate"),
            "readonly_items_summary": [
                {
                    "name": it.get("name"),
                    "percent": it.get("percent"),
                    "is_indeterminate": it.get("is_indeterminate"),
                    "source": it.get("source"),
                }
                for it in (ro_pb.get("items") or [])
            ],
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_pb.get("status") == "ok"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `win_ocr.py` Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_win_ocr_bench"] = _bench_fast_win_ocr()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_pb = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_progress_bar"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v44_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V44Run1」，在Edge搜「VeriPane v0.44 read_progress_bar」，用计算器算 18*5 并读回结果", "90"),
            ("在记事本写「V44Run2」，在Edge搜「COM UIA ProgressBar 50012」，用计算器算 390+210 并读回结果", "600"),
            ("在记事本写「V44Run3」，在Edge搜「VeriPane 39 primitives」，用计算器算 860-360 并读回结果", "500"),
            ("在记事本写「V44Run4」，在Edge搜「VeriPane fast win_ocr」，用计算器算 720/8 并读回结果", "90"),
            ("在记事本写「V44Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 39+61 并读回结果", "100"),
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
            es_pb["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_progress_bar_status": es_pb["status"],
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

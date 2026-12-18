"""Live desktop verification suite for Milestone VeriPane v0.50.0 (Round 48 — 45 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. Milestone 45th Zero-Coordinate Primitive `read_active_menu` on a real Windows 11 native dialog
   with a rich `ContextMenuStrip` (enabled item w/ Ctrl+C shortcut, disabled item, checked toggle
   item, and nested submenu):
   - Opens the context menu via right-click on `"Menu Zone"`, then calls
     `read_active_menu(require_open=True, expect_item_contains="Copy Action", expect_item_enabled=True)` ->
     proves live menu extraction (enabled/disabled/checked/submenu items!) WITHOUT dismissing the menu!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and calls
     `read_active_menu(require_open=True, expect_item_contains="Disabled Item", expect_item_enabled=False)` ->
     proves menu stayed open, `read_only_mode` succeeded, disabled state detected accurately, and
     **`cursor_moved_px == 0`**!
   - Dismisses menu & closes test dialog (`0` leftovers) -> confirms `read_active_menu()` reports `is_open: false`.
2. Optimized `core_py/veripane_core_py/safety.py` benchmarks (`from_address` OS hook deref + detector + `is_stopped`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_active_menu`, remote `safety_reset` denied) +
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
from veripane_core_py.safety import HumanOverrideDetector, SafetyController  # noqa: E402
from veripane_core_py.win32_types import LLMHF_INJECTED, LLKHF_INJECTED, MSLLHOOKSTRUCT  # noqa: E402

_PS_MENU_DIALOG = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'VeriPane V50 MenuTest'
$form.Size = New-Object System.Drawing.Size(420, 220)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$cms = New-Object System.Windows.Forms.ContextMenuStrip
$mi1 = New-Object System.Windows.Forms.ToolStripMenuItem('Copy Action')
$mi1.ShortcutKeys = [System.Windows.Forms.Keys]::Control -bor [System.Windows.Forms.Keys]::C
$mi2 = New-Object System.Windows.Forms.ToolStripMenuItem('Disabled Item')
$mi2.Enabled = $false
$mi3 = New-Object System.Windows.Forms.ToolStripMenuItem('Auto Save')
$mi3.Checked = $true
$mi4 = New-Object System.Windows.Forms.ToolStripMenuItem('More Tools')
$sub1 = New-Object System.Windows.Forms.ToolStripMenuItem('Export JSON')
[void]$mi4.DropDownItems.Add($sub1)
[void]$cms.Items.AddRange(@($mi1, $mi2, $mi3, $mi4))

$btn = New-Object System.Windows.Forms.Button
$btn.Text = 'Menu Zone'
$btn.Location = New-Object System.Drawing.Point(80, 45)
$btn.Size = New-Object System.Drawing.Size(240, 90)
$btn.ContextMenuStrip = $cms
$form.Controls.Add($btn)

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


def _bench_fast_safety() -> dict[str, Any]:
    det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
    det.mark_agent_active(window_ms=60000, now_ms=1_000_000)
    sc = SafetyController()
    st = MSLLHOOKSTRUCT()
    st.pt.x = 500
    st.pt.y = 500
    st.flags = 0
    lp = ctypes.addressof(st)
    from_addr = MSLLHOOKSTRUCT.from_address

    for i in range(1000):
        det.on_mouse_event(500 + (i % 5), 500, 0, True, False)
        det.on_mouse_event(500 + (i % 5), 500, LLMHF_INJECTED, True, False)
        det.on_key_event(0x41, LLKHF_INJECTED, True, 1_000_000)
        sc.is_stopped()
        from_addr(lp)

    def _med(fn):
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_deref_old = _med(lambda: [ctypes.cast(lp, ctypes.POINTER(MSLLHOOKSTRUCT)).contents.flags for _ in range(100000)])
    t_deref_new = _med(lambda: [from_addr(lp).flags for _ in range(100000)])
    t_inj_mouse = _med(lambda: [det.on_mouse_event(500 + (i & 15), 500, LLMHF_INJECTED, True, False) for i in range(200000)])
    t_key = _med(
        lambda: [
            (
                det.on_key_event(0x41, LLKHF_INJECTED, True, 1_000_000),
                det.on_key_event(0x41, 0, False, 1_000_000),
                det.on_key_event(0x10, 0, True, 1_000_000),
            )
            for _ in range(70000)
        ]
    )
    t_stopped = _med(lambda: [sc.is_stopped() for _ in range(500000)])

    passed = bool(t_deref_new < 25.0 and (t_deref_old / t_deref_new) >= 3.0 and t_stopped < 38.0)
    return {
        "passed": passed,
        "hook_deref_old_100k_ms": round(t_deref_old, 3),
        "hook_deref_new_100k_ms": round(t_deref_new, 3),
        "hook_deref_speedup": round(t_deref_old / t_deref_new, 2),
        "mouse_inj_200k_ms": round(t_inj_mouse, 3),
        "mouse_inj_speedup_vs_v049": round(36.977 / t_inj_mouse, 2),
        "key_210k_ms": round(t_key, 3),
        "key_speedup_vs_v049": round(37.269 / t_key, 2),
        "is_stopped_500k_ms": round(t_stopped, 3),
        "is_stopped_speedup_vs_v049": round(41.640 / t_stopped, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v50_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v50 milestone live verification local grant",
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
        "version": "0.50.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    ps_proc: subprocess.Popen[str] | None = None

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v50-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Milestone 45th Primitive `read_active_menu` on real Win11 ContextMenuStrip
        # ------------------------------------------------------------------
        ps_proc = subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-STA", "-Command", _PS_MENU_DIALOG],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert ps_proc.stdout is not None
        ready_line = await asyncio.to_thread(ps_proc.stdout.readline)
        assert "READY" in ready_line, f"Menu dialog failed to open: {ready_line!r}"
        await asyncio.sleep(0.15)

        # Open context menu via right-click on "Menu Zone" then inspect WITHOUT closing it!
        open_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "title_contains": "VeriPane V50 MenuTest"},
                {"kind": "click_text", "text": "Menu Zone", "source": "uia", "button": "right"},
                {"kind": "wait", "ms": 180},
                {
                    "kind": "read_active_menu",
                    "require_open": True,
                    "expect_item_contains": "Copy Action",
                    "expect_item_enabled": True,
                },
            ],
            verify_after=False,
        )
        am_live = ((open_r.get("results") or [{}, {}, {}, {}])[3]).get("active_menu_result") or {}
        live_items = am_live.get("items") or []
        by_lbl = {str(it.get("label") or ""): it for it in live_items}

        # Revoke One-Time Auth -> menu MUST still be open! Verify read_only_mode + Disabled Item + 0 px move!
        runtime.auth.revoke_one_time(reason="v50_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_active_menu",
                    "require_open": True,
                    "expect_item_contains": "Disabled Item",
                    "expect_item_enabled": False,
                }
            ],
            verify_after=False,
        )
        ro_am = ((ro_r.get("results") or [{}])[0]).get("active_menu_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        # Cleanly close dialog and confirm is_open == False
        if ps_proc.poll() is None:
            ps_proc.terminate()
            try:
                ps_proc.wait(timeout=2.0)
            except Exception:
                ps_proc.kill()
        ps_proc = None
        await asyncio.sleep(0.18)

        closed_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_menu", "require_open": False}],
            verify_after=False,
        )
        closed_am = ((closed_r.get("results") or [{}])[0]).get("active_menu_result") or {}

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v50-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            open_r.get("ok") is True
            and am_live.get("is_open") is True
            and am_live.get("item_count", 0) >= 4
            and any("Copy Action" in k for k in by_lbl)
            and any("Disabled Item" in k and not v.get("is_enabled") for k, v in by_lbl.items())
            and ro_r.get("ok") is True
            and ro_am.get("is_open") is True
            and cursor_moved_px == 0
            and closed_r.get("ok") is True
            and closed_am.get("is_open") is False
        )
        report["tests"]["read_active_menu_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": am_live.get("elapsed_ms"),
            "source_used": am_live.get("source_used"),
            "menu_class": am_live.get("menu_class"),
            "item_count": am_live.get("item_count"),
            "enabled_count": am_live.get("enabled_count"),
            "disabled_count": am_live.get("disabled_count"),
            "items_summary": [
                {
                    "label": it.get("label"),
                    "shortcut": it.get("shortcut"),
                    "enabled": it.get("is_enabled"),
                    "checked": it.get("is_checked"),
                    "submenu": it.get("has_submenu"),
                }
                for it in live_items
            ],
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_am.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
            "closed_is_open": closed_am.get("is_open"),
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized safety.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_safety_benchmark"] = _bench_fast_safety()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_menu"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v50_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V50Run1」，在Edge搜「VeriPane v0.50 milestone 45 primitives」，用计算器算 50*10 并读回结果", "500"),
            ("在记事本写「V50Run2」，在Edge搜「Win32 read_active_menu MN_GETHMENU」，用计算器算 450+150 并读回结果", "600"),
            ("在记事本写「V50Run3」，在Edge搜「VeriPane 45 zero-coordinate」，用计算器算 950-450 并读回结果", "500"),
            ("在记事本写「V50Run4」，在Edge搜「VeriPane hardware E-Stop hook」，用计算器算 900/15 并读回结果", "60"),
            ("在记事本写「V50Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 45+55 并读回结果", "100"),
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
            estop_r.get("status") == "blocked_by_emergency_stop"
            and remote_reset.get("status") == "denied_remote_reset"
            and local_reset.get("ok") is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_active_menu_status": estop_r.get("status"),
            "remote_safety_reset_status": remote_reset.get("status"),
            "local_safety_reset_ok": local_reset.get("ok"),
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


if __name__ == "__main__":
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    raise SystemExit(0 if res.get("all_passed") else 1)

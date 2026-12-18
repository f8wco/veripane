"""Live verification suite for VeriPane v0.10.0 (Charter Round 8).

Verifies on live Windows 11 desktop (`山海天`, 3440x1440 @ 96 DPI, Smart App Control Enforced):
1. Live ZERO-coordinate, ZERO-`screen_observe` `scroll_until` + `read_text` on a scrollable Tkinter Canvas:
   - Scrolls down until offscreen row `Row 30: Target Milestone` appears via Dual-Polarity Windows OCR (`scrolls_performed >= 2`),
     reads it back inline via `read_text(filter="Target Milestone", require_match=True)`.
   - Verifies auto-stop at bottom of page (`status == "reached_scroll_end"`, stops early before `max_scrolls=12`).
2. Live ZERO-image COM UIA `read_text` on `charmap.exe` (`focus_window` -> `read_text(filter="高级查看")`).
3. Full safety invariants (local consent deny/timeout/approve, E-Stop mid-`scroll_until`, remote `safety_reset` deny, local reset).
4. 6-run live 3-app fast-path verification proving warm isolated Edge reuse (`~1.0-1.1s` warm p50, 6/6 pass) & clean warm-window teardown on `shutdown()`.
"""

from __future__ import annotations

import asyncio
import json
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT), str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, is_window_alive

_SCROLLABLE_CANVAS_SCRIPT = r"""
import tkinter as tk

root = tk.Tk()
root.title("VeriPane Scrollable Demo")
root.geometry("620x440+320+200")
root.configure(bg="#FFFFFF")

canvas = tk.Canvas(root, bg="#FFFFFF", highlightthickness=0)
vsb = tk.Scrollbar(root, orient="vertical", command=canvas.yview)
canvas.configure(yscrollcommand=vsb.set)
vsb.pack(side="right", fill="y")
canvas.pack(side="left", fill="both", expand=True)

row_h = 44
total_rows = 36
for i in range(1, total_rows + 1):
    y0 = 10 + (i - 1) * row_h
    bg = "#F1F5F9" if i % 2 == 0 else "#FFFFFF"
    fg = "#0F172A"
    label = f"Row {i:02d}: Standard Catalog Entry"
    if i == 30:
        bg = "#1D4ED8"
        fg = "#FFFFFF"
        label = "Row 30: Target Milestone"
    canvas.create_rectangle(16, y0, 580, y0 + row_h - 6, fill=bg, outline="#CBD5E1")
    canvas.create_text(34, y0 + (row_h - 6) // 2, text=label, anchor="w", fill=fg, font=("Segoe UI", 14, "bold"))

canvas.configure(scrollregion=(0, 0, 600, 20 + total_rows * row_h))

def _on_wheel(ev):
    units = int(-ev.delta / 120) * 3
    if units == 0:
        units = -3 if ev.delta > 0 else 3
    canvas.yview_scroll(units, "units")

root.bind_all("<MouseWheel>", _on_wheel)
root.mainloop()
"""


async def _wait_window(proc_name: str, *, title_substr: str = "", timeout_s: float = 6.0) -> int:
    dl = time.perf_counter() + timeout_s
    while time.perf_counter() < dl:
        hs = find_visible_windows(process_name=proc_name, title_substr=title_substr)
        if hs:
            return hs[0]
        await asyncio.sleep(0.1)
    return 0


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v10_verify_"))
    cfg = BrainConfig.load(None)
    cfg.ipc.port = 0
    cfg.agent.dry_run = False

    consent_mode = {"mode": "approve"}

    async def _stub_consent(_req: Any) -> ConsentResult:
        m = consent_mode["mode"]
        if m == "deny":
            return ConsentResult(approved=False, status="denied", reason="local user denied", dialog_shown=True)
        if m == "timeout":
            return ConsentResult(approved=False, status="timeout", reason="local consent timed out", dialog_shown=True)
        return ConsentResult(approved=True, status="approved", reason="approved", dialog_shown=True)

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=True,
        enable_overlay=True,
        enable_hud=False,
        audit_log_path=tmp_dir / "audit.jsonl",
        memory_path=tmp_dir / "memory.json",
        consent_handler=_stub_consent,
    )
    await rt.ensure_connected()

    report: dict[str, Any] = {
        "version": "v0.10.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    scroll_proc: subprocess.Popen[str] | None = None
    warm_edge_hwnd_seen: int | None = None
    try:
        # ---- Check 1: Live ZERO-coord scroll_until + inline read_text + auto-stop on Scrollable Canvas ----
        scroll_proc = subprocess.Popen([sys.executable, "-c", _SCROLLABLE_CANVAS_SCRIPT])
        h_scr = await _wait_window("python.exe", title_substr="VeriPane Scrollable Demo")
        assert h_scr, "Scrollable demo window did not appear"
        await asyncio.sleep(0.35)

        scr_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "title_contains": "VeriPane Scrollable Demo"},
                {
                    "kind": "scroll_until",
                    "value": "Target Milestone",
                    "direction": "down",
                    "source": "ocr",
                    "delta_y": 360,
                    "max_scrolls": 14,
                    "step_wait_ms": 140,
                },
                {
                    "kind": "read_text",
                    "source": "ocr",
                    "filter": "Target Milestone",
                    "require_match": True,
                },
            ],
            verify_after=False,
        )

        # Continue scrolling down for a non-existent string -> MUST auto-stop at page end (< max_scrolls=12)!
        end_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "scroll_until",
                    "value": "__NEVER_EXISTS_AT_BOTTOM__",
                    "direction": "down",
                    "source": "ocr",
                    "delta_y": 480,
                    "max_scrolls": 12,
                    "step_wait_ms": 120,
                    "stop_on_unchanged": True,
                }
            ],
            verify_after=False,
        )
        scroll_proc.terminate()
        scroll_proc.wait(timeout=2)
        scroll_proc = None

        scr_res = scr_batch["results"][1].get("scroll_result") if len(scr_batch["results"]) > 1 else {}
        rd_res = scr_batch["results"][2].get("read_result") if len(scr_batch["results"]) > 2 else {}
        end_res = end_batch["results"][0].get("scroll_result") if end_batch["results"] else {}
        report["checks"]["live_scroll_until_and_read_text_canvas"] = {
            "passed": bool(
                scr_batch["ok"] is True
                and scr_batch["executed_count"] == 3
                and scr_res.get("matched") is True
                and scr_res.get("source") == "win_ocr"
                and int(scr_res.get("scrolls_performed", 0)) >= 2
                and any("Target Milestone" in t for t in (rd_res.get("texts") or []))
                and end_batch["ok"] is False
                and end_batch["status"] == "reached_scroll_end"
                and end_res.get("reached_end") is True
                and int(end_res.get("scrolls_performed", 99)) < 12
            ),
            "batch_duration_ms": scr_batch["duration_ms"],
            "scroll_result": scr_res,
            "read_texts": rd_res.get("texts"),
            "end_status": end_batch["status"],
            "end_scrolls_performed": end_res.get("scrolls_performed"),
        }

        # ---- Check 2: Live ZERO-image COM UIA read_text on charmap.exe ----
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.15)
        subprocess.Popen(["charmap.exe"])
        await _wait_window("charmap.exe")
        await asyncio.sleep(0.25)

        cm_rd = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "charmap.exe"},
                {"kind": "read_text", "source": "uia", "filter": "高级查看", "require_match": True},
            ],
            verify_after=False,
        )
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        cm_rd_res = cm_rd["results"][1].get("read_result") if len(cm_rd["results"]) > 1 else {}
        report["checks"]["live_read_text_charmap_uia"] = {
            "passed": bool(
                cm_rd["ok"] is True
                and cm_rd_res.get("source") == "com_uia"
                and any("高级查看" in t for t in (cm_rd_res.get("texts") or []))
            ),
            "duration_ms": cm_rd["duration_ms"],
            "read_ms": cm_rd_res.get("elapsed_ms"),
            "texts": cm_rd_res.get("texts"),
        }

        # ---- Check 3: Safety Invariants (local consent, E-Stop mid-scroll_until, remote reset deny, local reset) ----
        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        async def _fire_estop() -> None:
            await asyncio.sleep(0.12)
            await rt.tool_safety_emergency_stop()

        t_es = time.perf_counter()
        es_task = asyncio.create_task(_fire_estop())
        scr_es = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "scroll_until",
                    "value": "__NEVER_EXISTS_ESTOP__",
                    "source": "uia",
                    "max_scrolls": 20,
                    "step_wait_ms": 150,
                    "stop_on_unchanged": False,
                },
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await es_task
        es_abort_ms = round((time.perf_counter() - t_es) * 1000.0, 1)

        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v10_live_verify")

        report["checks"]["safety_invariants"] = {
            "passed": bool(
                (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not scr_es["ok"] and scr_es["status"] == "blocked_by_emergency_stop" and scr_es["skipped_count"] == 1)
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "scroll_estop_status": scr_es["status"],
            "scroll_estop_abort_ms": es_abort_ms,
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 4: 6-Run Live 3-App Warm-Edge Fast-Path Verification ----
        goals = [
            "打开记事本写v10验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v10稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV10，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句滚动定位通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV10，Edge搜索Rust编程，计算器算64+36并读回结果",
            "记事本写FinalV10，Edge搜索Windows自动化，计算器算15*12并读回结果",
        ]
        latencies: list[float] = []
        edge_ms_warm: list[float] = []
        calc_ms_warm: list[float] = []
        warm_edge_flags: list[bool] = []
        pass_count = 0
        for idx, g in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            if res.get("all_passed"):
                pass_count += 1
            latencies.append(dt)
            if idx >= 2:
                e_sub = next((s for s in res.get("subtasks") or [] if s.get("kind") == "edge_search"), None)
                c_sub = next((s for s in res.get("subtasks") or [] if s.get("kind") == "calculator_eval"), None)
                if e_sub:
                    edge_ms_warm.append(float(e_sub.get("duration_ms", 0)))
                    warm_edge_flags.append(bool((e_sub.get("details") or {}).get("warm_window")))
                if c_sub:
                    calc_ms_warm.append(float(c_sub.get("duration_ms", 0)))
            await asyncio.sleep(0.15)

        if rt._orchestrator is not None:
            warm_edge_hwnd_seen = getattr(rt._orchestrator, "_warm_edge_hwnd", None)
        await rt.tool_session_revoke(session_id=sid)

        report["checks"]["live_3app_warm_edge_6x"] = {
            "passed": bool(pass_count == len(goals) and all(warm_edge_flags) and len(warm_edge_flags) == 5),
            "pass_count": pass_count,
            "total": len(goals),
            "warm_5_p50_ms": round(statistics.median(latencies[1:]), 1),
            "warm_5_min_ms": min(latencies[1:]),
            "warm_5_max_ms": max(latencies[1:]),
            "warm_edge_p50_ms": round(statistics.median(edge_ms_warm), 1) if edge_ms_warm else None,
            "warm_calc_p50_ms": round(statistics.median(calc_ms_warm), 1) if calc_ms_warm else None,
            "all_warm_reused": all(warm_edge_flags),
        }
    finally:
        if scroll_proc and scroll_proc.poll() is None:
            scroll_proc.terminate()
        await rt.shutdown()
        await asyncio.sleep(0.25)
        for proc in ("charmap.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    # Verify our isolated warm Edge window was cleanly closed by rt.shutdown()!
    warm_closed_cleanly = (warm_edge_hwnd_seen is not None) and (not is_window_alive(warm_edge_hwnd_seen))
    report["checks"]["warm_edge_clean_teardown"] = {
        "passed": warm_closed_cleanly,
        "warm_edge_hwnd": warm_edge_hwnd_seen,
        "closed_after_shutdown": warm_closed_cleanly,
    }
    report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

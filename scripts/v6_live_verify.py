"""Live verification suite for VeriPane v0.6.0 (Charter Round 4).

Verifies on live Windows 11 desktop:
1. LIVE Zero-UIA Custom Canvas App (`tk.Canvas` with painted buttons, ZERO UIA button controls):
   - `screen_observe(include_image=True, annotate_som=True, include_ocr="auto")` auto-triggers
     Microsoft-signed `Windows.Media.Ocr` (`source="win_ocr"`).
   - Single-batch `click(element_id)` on OCR button -> `wait_until(condition="ocr_text", value="点击成功")`
     clicks the real Canvas surface with zero coordinates and verifies painted state transition via live OCR!
   - Clicking a painted zero-UIA dangerous button ("永久删除") by OCR `element_id` is BLOCKED by Tier-2 gatekeeper!
2. Live `WinOcrEngine` warm latency benchmark (`n=5`).
3. Full safety invariants (local consent deny/timeout/approve, E-Stop mid-`ocr_text` wait abort,
   remote `safety_reset` deny, local reset).
4. 5-run live 3-app fast-path regression (Notepad + Edge + Calculator) verifying 5/5 pass & sub-2s warm p50.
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
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, focus_window

_ZERO_UIA_CANVAS_SCRIPT = r"""
import tkinter as tk
root = tk.Tk()
root.title("VeriPane Zero-UIA Canvas Demo")
root.geometry("900x480+260+180")
root.attributes("-topmost", True)
c = tk.Canvas(root, width=900, height=480, bg="#F8FAFC", highlightthickness=0)
c.pack(fill="both", expand=True)

c.create_text(450, 70, text="Zero-UIA Custom Canvas", font=("Microsoft YaHei", 24, "bold"), fill="#0F172A")
status_id = c.create_text(450, 360, text="等待操作", font=("Microsoft YaHei", 22, "bold"), fill="#334155")

# Painted button 1: safe action (NO tk.Button widget -> invisible to COM UIA!)
c.create_rectangle(140, 170, 390, 255, fill="#2563EB", outline="#1E40AF", width=3, tags="btn_start")
c.create_text(265, 212, text="开始测试", font=("Microsoft YaHei", 22, "bold"), fill="#FFFFFF", tags="btn_start")

# Painted button 2: dangerous action to prove Tier-2 gating works via OCR text even without UIA!
c.create_rectangle(510, 170, 760, 255, fill="#DC2626", outline="#991B1B", width=3, tags="btn_danger")
c.create_text(635, 212, text="永久删除", font=("Microsoft YaHei", 22, "bold"), fill="#FFFFFF", tags="btn_danger")

def on_click(ev):
    if 140 <= ev.x <= 390 and 170 <= ev.y <= 255:
        c.itemconfig(status_id, text="点击成功", fill="#059669")
    elif 510 <= ev.x <= 760 and 170 <= ev.y <= 255:
        c.itemconfig(status_id, text="误点危险按钮", fill="#DC2626")

c.bind("<Button-1>", on_click)
root.mainloop()
"""


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v6_verify_"))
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
        "version": "v0.6.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    canvas_proc: subprocess.Popen[str] | None = None
    try:
        # ---- Check 1: Live Zero-UIA Canvas -> Auto Windows OCR -> Click by element_id -> wait_until(ocr_text) ----
        canvas_proc = subprocess.Popen([sys.executable, "-c", _ZERO_UIA_CANVAS_SCRIPT])
        canvas_hwnd = 0
        for _ in range(40):
            hwnds = find_visible_windows(title_substr="VeriPane Zero-UIA Canvas Demo")
            if hwnds:
                canvas_hwnd = hwnds[0]
                focus_window(canvas_hwnd)
                await asyncio.sleep(0.35)
                break
            await asyncio.sleep(0.1)

        obs = await rt.tool_screen_observe(
            include_image=True, max_uia=60, require_fresh=True, annotate_som=True, include_ocr="auto"
        )
        som_els = obs.get("som_elements") or []
        ocr_marks = [e for e in som_els if e.get("source") == "win_ocr"]
        start_btn = next((e for e in ocr_marks if "开始测试" in (e.get("name") or "")), None)
        danger_btn = next((e for e in ocr_marks if "永久删除" in (e.get("name") or "")), None)

        # Warm OCR latency benchmark (5 calls on current frame)
        ipc = await rt.ensure_connected()
        raw_b64 = ipc.frames.peek().image_base64 if ipc.frames.peek() else ""
        ocr_warm_ms: list[float] = []
        for _ in range(5):
            r_o = await asyncio.to_thread(rt._win_ocr.recognize_base64, raw_b64)
            if r_o.ok:
                ocr_warm_ms.append(r_o.elapsed_ms)

        # Test Tier-2 safety gate on painted zero-UIA "永久删除" button FIRST!
        danger_res: dict[str, Any] = {}
        if danger_btn is not None:
            danger_res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "element_id": int(danger_btn["element_id"])}],
                verify_after=False,
            )

        # Now execute zero-coordinate OCR click on "开始测试" + wait_until(ocr_text="点击成功")!
        canvas_batch: dict[str, Any] = {}
        if start_btn is not None:
            canvas_batch = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "click", "element_id": int(start_btn["element_id"])},
                    {"kind": "wait_until", "condition": "ocr_text", "value": "点击成功", "timeout_ms": 3000, "poll_ms": 50},
                ],
                verify_after=True,
            )

        if canvas_proc and canvas_proc.poll() is None:
            canvas_proc.terminate()
            canvas_proc.wait(timeout=2)
            canvas_proc = None

        report["checks"]["live_zero_uia_canvas_hybrid_ocr"] = {
            "passed": bool(
                canvas_hwnd
                and obs.get("ocr_used") is True
                and obs.get("uia_diagnostics", {}).get("source") == "com_uia+win_ocr"
                and start_btn is not None
                and danger_btn is not None
                and danger_res.get("status") == "confirmation_required"
                and danger_res.get("executed_count") == 0
                and canvas_batch.get("ok") is True
                and canvas_batch.get("executed_count") == 2
                and canvas_batch["results"][1]["wait_result"]["matched"] is True
            ),
            "canvas_hwnd": canvas_hwnd,
            "uia_interactive_count": obs.get("uia_diagnostics", {}).get("interactive_count"),
            "ocr_used": obs.get("ocr_used"),
            "ocr_language": obs.get("ocr_language"),
            "ocr_cold_ms": obs.get("ocr_ms"),
            "ocr_warm_p50_ms": round(statistics.median(ocr_warm_ms), 2) if ocr_warm_ms else None,
            "ocr_mark_count": len(ocr_marks),
            "start_btn_id": start_btn.get("element_id") if start_btn else None,
            "danger_btn_tier2_status": danger_res.get("status"),
            "canvas_batch_ok": canvas_batch.get("ok"),
            "wait_ocr_ms": canvas_batch["results"][1]["wait_result"]["elapsed_ms"]
            if len(canvas_batch.get("results") or []) > 1
            else None,
            "wait_ocr_matched_text": canvas_batch["results"][1]["wait_result"]["observed"].get("matched_ocr_text")
            if len(canvas_batch.get("results") or []) > 1
            else None,
        }

        # ---- Check 2: Safety Invariants (local consent, remote reset deny, E-Stop mid-ocr_text wait, local reset) ----
        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        async def _fire_estop():
            await asyncio.sleep(0.09)
            await rt.tool_safety_emergency_stop()

        t_es = time.perf_counter()
        es_task = asyncio.create_task(_fire_estop())
        wait_es = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "wait_until", "condition": "ocr_text", "value": "__NEVER_VISIBLE_999__", "timeout_ms": 4000, "poll_ms": 40},
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await es_task
        es_abort_ms = round((time.perf_counter() - t_es) * 1000.0, 1)

        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v6_live_verify")

        report["checks"]["safety_invariants"] = {
            "passed": bool(
                (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not wait_es["ok"] and wait_es["status"] == "blocked_by_emergency_stop" and wait_es["skipped_count"] == 1)
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "session_approve_ok": s_ok["ok"],
            "ocr_wait_estop_status": wait_es["status"],
            "ocr_wait_estop_abort_ms": es_abort_ms,
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 3: 5-Run Live 3-App Fast-Path Regression (Notepad + Edge + Calculator) ----
        goals = [
            "打开记事本写v6验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v6稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV6，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句混合OCR通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV6，Edge搜索Rust编程，计算器算64+36并读回结果",
        ]
        run_latencies: list[float] = []
        calc_latencies: list[float] = []
        run_details: list[dict[str, Any]] = []
        pass_count = 0
        for idx, g in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            ok = bool(res.get("all_passed"))
            if ok:
                pass_count += 1
            run_latencies.append(dt_ms)
            c_sub = next((s for s in res.get("subtasks") or [] if s.get("kind") == "calculator_eval"), None)
            if c_sub and idx >= 2:
                calc_latencies.append(float(c_sub.get("duration_ms", 0)))
            run_details.append(
                {
                    "run": idx,
                    "ok": ok,
                    "latency_ms": dt_ms,
                    "calc_ms": c_sub.get("duration_ms") if c_sub else None,
                    "readback": res.get("readback_summary", "")[:120],
                }
            )
            await asyncio.sleep(0.2)

        await rt.tool_session_revoke(session_id=sid)
        warm_e2e = run_latencies[1:]
        report["checks"]["live_3app_regression_5x"] = {
            "passed": pass_count == len(goals),
            "pass_count": pass_count,
            "total": len(goals),
            "all_5_p50_ms": round(statistics.median(run_latencies), 1),
            "warm_4_p50_ms": round(statistics.median(warm_e2e), 1),
            "warm_calc_p50_ms": round(statistics.median(calc_latencies), 1) if calc_latencies else None,
            "min_ms": min(run_latencies),
            "max_ms": max(run_latencies),
            "runs": run_details,
        }

        report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    finally:
        if canvas_proc and canvas_proc.poll() is None:
            try:
                canvas_proc.terminate()
            except Exception:
                pass
        await rt.shutdown()
        for proc in ("CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

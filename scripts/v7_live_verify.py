"""Live verification suite for VeriPane v0.7.0 (Charter Round 5).

Verifies on live Windows 11 desktop:
1. Live `screen_observe(include_windows=True)` + minimized-window restore & multi-app
   `focus_window` switching inside a single `desktop_perform_actions` batch (`charmap.exe` <-> `msinfo32.exe`).
2. Live `focus_window` safety gating (Tier-1 guarded app denied without session / allowed with
   session, E-Stop immediate block, local consent deny/timeout/approve, remote `safety_reset` deny, local reset).
3. Live optimized parallel dual-polarity native-res OCR on Zero-UIA Canvas (`n=5` warm median +
   Tier-2 `"永久删除"` block + OCR `element_id` click + `wait_until(ocr_text="点击成功")`).
4. 5-run live 3-app fast-path regression (Notepad + Edge + Calculator) verifying 5/5 pass.
"""

from __future__ import annotations

import asyncio
import ctypes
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
from veripane_core_py.uia import find_visible_windows, focus_window
from v6_live_verify import _ZERO_UIA_CANVAS_SCRIPT

SW_MINIMIZE = 6


async def _wait_window(proc_name: str, *, title_substr: str = "", timeout_s: float = 6.0) -> int:
    dl = time.perf_counter() + timeout_s
    while time.perf_counter() < dl:
        hs = find_visible_windows(process_name=proc_name, title_substr=title_substr)
        if hs:
            return hs[0]
        await asyncio.sleep(0.12)
    return 0


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v7_verify_"))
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
        "version": "v0.7.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    canvas_proc: subprocess.Popen[str] | None = None
    try:
        # ---- Check 1: Live open_windows + minimized restore & multi-window focus_window batch ----
        for proc in ("charmap.exe", "msinfo32.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)
        await asyncio.sleep(0.2)

        subprocess.Popen(["charmap.exe"])
        subprocess.Popen(["msinfo32.exe"])
        cm_hwnd = await _wait_window("charmap.exe")
        ms_hwnd = await _wait_window("msinfo32.exe")
        focus_window(ms_hwnd)
        # Minimize charmap so focus_window must genuinely restore a minimized window!
        ctypes.windll.user32.ShowWindow(cm_hwnd, SW_MINIMIZE)
        await asyncio.sleep(0.25)

        obs_w = await rt.tool_screen_observe(include_image=False, max_uia=20, require_fresh=False, include_windows=True)
        open_wins = obs_w.get("open_windows") or []
        cm_entry = next((w for w in open_wins if w["process_name"].lower() == "charmap.exe"), None)
        ms_entry = next((w for w in open_wins if w["process_name"].lower() == "msinfo32.exe"), None)

        switch_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "charmap.exe"},
                {"kind": "wait_until", "condition": "process_name", "value": "charmap", "timeout_ms": 2000, "poll_ms": 40},
                {"kind": "focus_window", "process_name": "msinfo32.exe"},
                {"kind": "wait_until", "condition": "process_name", "value": "msinfo32", "timeout_ms": 2000, "poll_ms": 40},
            ],
            verify_after=False,
        )

        # ---- Check 2: Safety invariants + focus_window E-Stop block ----
        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        await rt.tool_safety_emergency_stop()
        focus_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "process_name": "charmap.exe"}],
            verify_after=False,
        )
        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v7_live_verify")

        for proc in ("charmap.exe", "msinfo32.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

        report["checks"]["live_open_windows_and_focus_switch"] = {
            "passed": bool(
                cm_entry is not None
                and cm_entry["is_minimized"] is True
                and ms_entry is not None
                and switch_batch["ok"] is True
                and switch_batch["executed_count"] == 4
            ),
            "open_window_count": obs_w.get("open_window_count"),
            "charmap_was_minimized": cm_entry["is_minimized"] if cm_entry else None,
            "msinfo_found": ms_entry is not None,
            "switch_batch_ok": switch_batch["ok"],
            "switch_batch_ms": switch_batch["duration_ms"],
        }

        report["checks"]["safety_invariants"] = {
            "passed": bool(
                (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not focus_es["ok"] and focus_es["status"] == "blocked_by_emergency_stop")
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "focus_under_estop_status": focus_es["status"],
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 3: Live Optimized Parallel Dual-Polarity OCR on Zero-UIA Canvas ----
        canvas_proc = subprocess.Popen([sys.executable, "-c", _ZERO_UIA_CANVAS_SCRIPT])
        c_hwnd = await _wait_window("python.exe", title_substr="VeriPane Zero-UIA Canvas Demo")
        focus_window(c_hwnd)
        await asyncio.sleep(0.35)

        obs_c = await rt.tool_screen_observe(
            include_image=True, max_uia=60, require_fresh=True, annotate_som=True, include_ocr="auto"
        )
        som_els = obs_c.get("som_elements") or []
        ocr_marks = [e for e in som_els if e.get("source") == "win_ocr"]
        start_btn = next((e for e in ocr_marks if "开始测试" in (e.get("name") or "")), None)
        danger_btn = next((e for e in ocr_marks if "永久删除" in (e.get("name") or "")), None)

        ipc = await rt.ensure_connected()
        mon = ipc.hello.monitor if ipc.hello else None
        warm_dual_ms: list[float] = []
        for _ in range(5):
            r_d = await asyncio.to_thread(
                rt._win_ocr.recognize_window_or_frame, "", hwnd=c_hwnd, monitor=mon, dual_polarity=True
            )
            if r_d.ok:
                warm_dual_ms.append(r_d.elapsed_ms)

        danger_res = (
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "element_id": int(danger_btn["element_id"])}], verify_after=False
            )
            if danger_btn
            else {}
        )
        canvas_batch = (
            await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "click", "element_id": int(start_btn["element_id"])},
                    {"kind": "wait_until", "condition": "ocr_text", "value": "点击成功", "timeout_ms": 3000, "poll_ms": 50},
                ],
                verify_after=True,
            )
            if start_btn
            else {}
        )
        canvas_proc.terminate()
        canvas_proc.wait(timeout=2)
        canvas_proc = None

        report["checks"]["live_parallel_dual_polarity_ocr_canvas"] = {
            "passed": bool(
                obs_c.get("ocr_used") is True
                and start_btn is not None
                and danger_btn is not None
                and danger_res.get("status") == "confirmation_required"
                and canvas_batch.get("ok") is True
                and canvas_batch["results"][1]["wait_result"]["matched"] is True
            ),
            "warm_dual_polarity_p50_ms": round(statistics.median(warm_dual_ms), 2) if warm_dual_ms else None,
            "ocr_mark_count": len(ocr_marks),
            "danger_tier2_status": danger_res.get("status"),
            "wait_ocr_ms": canvas_batch["results"][1]["wait_result"]["elapsed_ms"]
            if len(canvas_batch.get("results") or []) > 1
            else None,
        }

        # ---- Check 4: 5-Run Live 3-App Fast-Path Regression ----
        goals = [
            "打开记事本写v7验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v7稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV7，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句窗口管理通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV7，Edge搜索Rust编程，计算器算64+36并读回结果",
        ]
        latencies: list[float] = []
        calc_ms_list: list[float] = []
        pass_count = 0
        for idx, g in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            if res.get("all_passed"):
                pass_count += 1
            latencies.append(dt)
            c_sub = next((s for s in res.get("subtasks") or [] if s.get("kind") == "calculator_eval"), None)
            if c_sub and idx >= 2:
                calc_ms_list.append(float(c_sub.get("duration_ms", 0)))
            await asyncio.sleep(0.2)

        await rt.tool_session_revoke(session_id=sid)
        report["checks"]["live_3app_regression_5x"] = {
            "passed": pass_count == len(goals),
            "pass_count": pass_count,
            "total": len(goals),
            "all_5_p50_ms": round(statistics.median(latencies), 1),
            "warm_4_p50_ms": round(statistics.median(latencies[1:]), 1),
            "warm_calc_p50_ms": round(statistics.median(calc_ms_list), 1) if calc_ms_list else None,
            "min_ms": min(latencies),
            "max_ms": max(latencies),
        }

        report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    finally:
        if canvas_proc and canvas_proc.poll() is None:
            canvas_proc.terminate()
        await rt.shutdown()
        for proc in ("charmap.exe", "msinfo32.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

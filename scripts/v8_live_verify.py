"""Live verification suite for VeriPane v0.8.0 (Charter Round 6).

Verifies on live Windows 11 desktop:
1. ZERO-`screen_observe`, ZERO-coordinate single-batch UIA control on `charmap.exe`:
   `focus_window(charmap.exe)` -> `click_text("高级查看")` -> `wait_until(uia_text="搜索")`!
2. ZERO-`screen_observe`, ZERO-coordinate single-batch Zero-UIA Canvas control (`tk.Canvas`):
   - `click_text("永久删除")` BLOCKED by Tier-2 gatekeeper (`confirmation_required`, 0 clicks!)
   - `focus_window` -> `click_text("开始测试")` (auto-fallback `source="win_ocr"`) -> `wait_until(ocr_text="点击成功")`!
3. Full safety invariants (local consent deny/timeout/approve, E-Stop mid-`click_text`, remote `safety_reset` deny, local reset).
4. 5-run live 3-app fast-path regression (Notepad + Edge + Calculator) verifying 5/5 pass.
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
from veripane_core_py.uia import find_visible_windows
from v6_live_verify import _ZERO_UIA_CANVAS_SCRIPT


async def _wait_window(proc_name: str, *, title_substr: str = "", timeout_s: float = 6.0) -> int:
    dl = time.perf_counter() + timeout_s
    while time.perf_counter() < dl:
        hs = find_visible_windows(process_name=proc_name, title_substr=title_substr)
        if hs:
            return hs[0]
        await asyncio.sleep(0.12)
    return 0


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v8_verify_"))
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
        "version": "v0.8.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    canvas_proc: subprocess.Popen[str] | None = None
    try:
        # ---- Check 1: Single-batch ZERO-screen_observe UIA click_text on charmap.exe ----
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.2)
        subprocess.Popen(["charmap.exe"])
        await _wait_window("charmap.exe")
        await asyncio.sleep(0.25)

        # If charmap remembers expanded view, collapse it first via click_text itself!
        probe_u = await rt.tool_screen_observe(include_image=False, max_uia=40, require_fresh=False)
        if any("搜索" in (e.get("name") or "") for e in (probe_u.get("uia_elements") or [])):
            await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "focus_window", "process_name": "charmap.exe"},
                    {"kind": "click_text", "text": "高级查看"},
                ],
                verify_after=False,
            )
            await asyncio.sleep(0.2)

        cm_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "charmap.exe"},
                {"kind": "click_text", "text": "高级查看"},
                {"kind": "wait_until", "condition": "uia_text", "value": "搜索", "timeout_ms": 3000, "poll_ms": 40},
            ],
            verify_after=True,
        )
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        cm_target = cm_batch["results"][1].get("resolved_target") if len(cm_batch["results"]) > 1 else None
        report["checks"]["live_charmap_click_text_uia"] = {
            "passed": bool(
                cm_batch["ok"]
                and cm_batch["executed_count"] == 3
                and cm_target is not None
                and cm_target.get("source") == "com_uia"
                and cm_batch["results"][2]["wait_result"]["matched"] is True
            ),
            "duration_ms": cm_batch["duration_ms"],
            "grounding": cm_target,
            "wait_ms": cm_batch["results"][2]["wait_result"]["elapsed_ms"] if len(cm_batch["results"]) > 2 else None,
        }

        # ---- Check 2: Single-batch ZERO-screen_observe Zero-UIA Canvas click_text (OCR auto-fallback + Tier-2 gate!) ----
        canvas_proc = subprocess.Popen([sys.executable, "-c", _ZERO_UIA_CANVAS_SCRIPT])
        await _wait_window("python.exe", title_substr="VeriPane Zero-UIA Canvas Demo")
        await asyncio.sleep(0.35)

        # Tier-2 gatekeeper MUST block click_text("永久删除") even on zero-UIA Canvas!
        danger_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "title_contains": "VeriPane Zero-UIA Canvas Demo"},
                {"kind": "click_text", "text": "永久删除"},
            ],
            verify_after=False,
        )

        # Safe click_text("开始测试") auto-falls back to OCR & wait_until(ocr_text="点击成功") passes!
        canvas_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "title_contains": "VeriPane Zero-UIA Canvas Demo"},
                {"kind": "click_text", "text": "开始测试"},
                {"kind": "wait_until", "condition": "ocr_text", "value": "点击成功", "timeout_ms": 3000, "poll_ms": 50},
            ],
            verify_after=True,
        )
        canvas_proc.terminate()
        canvas_proc.wait(timeout=2)
        canvas_proc = None

        c_target = canvas_batch["results"][1].get("resolved_target") if len(canvas_batch["results"]) > 1 else None
        report["checks"]["live_canvas_click_text_ocr_and_tier2"] = {
            "passed": bool(
                danger_batch["ok"] is False
                and danger_batch["status"] == "confirmation_required"
                and danger_batch["failed_step"] == 2
                and canvas_batch["ok"] is True
                and canvas_batch["executed_count"] == 3
                and c_target is not None
                and c_target.get("source") == "win_ocr"
                and canvas_batch["results"][2]["wait_result"]["matched"] is True
            ),
            "danger_status": danger_batch["status"],
            "canvas_duration_ms": canvas_batch["duration_ms"],
            "grounding": c_target,
            "wait_ocr_ms": canvas_batch["results"][2]["wait_result"]["elapsed_ms"]
            if len(canvas_batch["results"]) > 2
            else None,
        }

        # ---- Check 3: Safety invariants (local consent, E-Stop mid-click_text, remote reset deny, local reset) ----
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
        ct_es = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click_text", "text": "__NEVER_EXISTS_999__", "source": "uia", "timeout_ms": 3000, "poll_ms": 40},
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await es_task
        es_abort_ms = round((time.perf_counter() - t_es) * 1000.0, 1)

        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v8_live_verify")

        report["checks"]["safety_invariants"] = {
            "passed": bool(
                (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not ct_es["ok"] and ct_es["status"] == "blocked_by_emergency_stop" and ct_es["skipped_count"] == 1)
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "click_text_estop_status": ct_es["status"],
            "click_text_estop_abort_ms": es_abort_ms,
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 4: 5-Run Live 3-App Fast-Path Regression ----
        goals = [
            "打开记事本写v8验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v8稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV8，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句语义点击通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV8，Edge搜索Rust编程，计算器算64+36并读回结果",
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
        for proc in ("charmap.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

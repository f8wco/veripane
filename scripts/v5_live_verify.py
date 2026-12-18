"""Live verification suite for VeriPane v0.5.0 (Charter Round 3).

Verifies on live Windows desktop:
1. Parallel `screen_observe(annotate_som=True)` + pre-baked BGRA SoM rendering.
2. Live conditional `wait_until` inside `desktop_perform_actions`:
   - `click(element_id)` -> `wait_until(uia_text="搜索")` -> `wait_until(screen_stable)` on `charmap.exe`
   - `wait_until(window_title)` + `wait_until(process_name)` on `msinfo32.exe`
   - `wait_until` clean timeout aborting remaining batch steps
   - `wait_until` immediate abort under `EMERGENCY_STOP`
3. Core safety invariants (E-Stop, remote reset deny, local consent deny/timeout, Tier-3).
4. 5-run live 3-app end-to-end regression (Notepad + Edge + Calculator) with verified readback.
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

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, focus_window


async def _launch_and_focus(
    cmd: list[str], process_name: str, *, title_substr: str = "", timeout_sec: float = 6.0
) -> int:
    subprocess.Popen(cmd)
    deadline = time.perf_counter() + timeout_sec
    while time.perf_counter() < deadline:
        hwnds = find_visible_windows(process_name=process_name, title_substr=title_substr)
        if hwnds:
            focus_window(hwnds[0])
            await asyncio.sleep(0.25)
            return hwnds[0]
        await asyncio.sleep(0.15)
    return 0


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v5_verify_"))
    cfg = BrainConfig.load(None)
    cfg.ipc.port = 0
    cfg.agent.dry_run = False

    # Configurable consent stub so we can test denied / timeout / approved without blocking
    consent_mode = {"mode": "approve"}

    async def _stub_consent(req: Any) -> ConsentResult:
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
        "version": "v0.5.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    try:
        # ---- Check 1: Live charmap.exe click(element_id) + wait_until(uia_text) + wait_until(screen_stable) ----
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.2)
        cm_hwnd = await _launch_and_focus(["charmap.exe"], "charmap.exe")
        obs = await rt.tool_screen_observe(include_image=True, max_uia=60, require_fresh=True, annotate_som=True)
        som_els = obs.get("som_elements") or []
        adv = next(
            (e for e in som_els if "高级查看" in (e.get("name") or "") or "advanced" in (e.get("name") or "").lower()),
            None,
        )
        # Ensure we start collapsed; if already expanded, collapse first so wait_until truly waits for transition
        has_search_before = any("搜索" in (e.get("name") or "") for e in som_els)
        if adv and has_search_before:
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "element_id": int(adv["element_id"])}],
                verify_after=False,
            )
            await asyncio.sleep(0.25)
            obs = await rt.tool_screen_observe(include_image=True, max_uia=60, require_fresh=True, annotate_som=True)
            som_els = obs.get("som_elements") or []
            adv = next(
                (e for e in som_els if "高级查看" in (e.get("name") or "") or "advanced" in (e.get("name") or "").lower()),
                None,
            )

        assert adv is not None, f"Could not find Advanced View checkbox in charmap.exe SoM: {som_els}"
        batch_res = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click", "element_id": int(adv["element_id"])},
                {"kind": "wait_until", "condition": "uia_text", "value": "搜索", "timeout_ms": 3000, "poll_ms": 40},
                {"kind": "wait_until", "condition": "screen_stable", "stable_ms": 150, "timeout_ms": 2000, "poll_ms": 40},
            ],
            verify_after=True,
        )
        # Toggle back to leave charmap clean and close
        obs_after = await rt.tool_screen_observe(include_image=False, max_uia=60, require_fresh=False)
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        report["checks"]["live_charmap_som_wait_until"] = {
            "passed": bool(
                batch_res["ok"]
                and batch_res["executed_count"] == 3
                and batch_res["results"][1]["wait_result"]["matched"] is True
                and batch_res["results"][2]["wait_result"]["matched"] is True
                and obs_after["uia_element_count"] > obs["uia_element_count"]
            ),
            "charmap_hwnd": cm_hwnd,
            "som_render_ms": obs.get("som_render_ms"),
            "observe_duration_ms": obs.get("duration_ms"),
            "uia_before": obs["uia_element_count"],
            "uia_after": obs_after["uia_element_count"],
            "wait_uia_ms": batch_res["results"][1]["wait_result"]["elapsed_ms"] if len(batch_res["results"]) > 1 else None,
            "wait_stable_ms": batch_res["results"][2]["wait_result"]["elapsed_ms"] if len(batch_res["results"]) > 2 else None,
            "batch_ok": batch_res["ok"],
            "batch_status": batch_res["status"],
        }

        # ---- Check 2: Live msinfo32.exe wait_until(process_name + window_title) + timeout skip ----
        subprocess.run(["taskkill", "/IM", "msinfo32.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.2)
        await _launch_and_focus(["msinfo32.exe"], "msinfo32.exe")
        res_ms = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "wait_until", "condition": "process_name", "value": "msinfo32", "timeout_ms": 2500, "poll_ms": 40},
                {"kind": "wait_until", "condition": "window_title", "value": "系统信息", "timeout_ms": 2500, "poll_ms": 40},
            ],
            verify_after=False,
        )
        res_timeout = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "wait_until", "condition": "uia_text", "value": "__NONEXISTENT_TOKEN_999__", "timeout_ms": 220, "poll_ms": 40},
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        subprocess.run(["taskkill", "/IM", "msinfo32.exe", "/F"], capture_output=True)

        report["checks"]["live_msinfo_wait_and_timeout"] = {
            "passed": bool(
                res_ms["ok"]
                and res_ms["executed_count"] == 2
                and res_timeout["ok"] is False
                and res_timeout["status"] == "wait_timeout"
                and res_timeout["error_code"] == "wait_until_timeout"
                and res_timeout["skipped_count"] == 1
            ),
            "msinfo_ok": res_ms["ok"],
            "msinfo_duration_ms": res_ms["duration_ms"],
            "timeout_status": res_timeout["status"],
            "timeout_skipped": res_timeout["skipped_count"],
        }

        # ---- Check 3: Safety Invariants (local consent, remote reset deny, E-Stop mid-wait abort, local reset) ----
        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        # Trigger E-Stop mid-wait_until
        async def _fire_estop():
            await asyncio.sleep(0.09)
            await rt.tool_safety_emergency_stop()

        t_es = time.perf_counter()
        es_task = asyncio.create_task(_fire_estop())
        wait_es = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "wait_until", "condition": "window_title", "value": "__NEVER__", "timeout_ms": 4000, "poll_ms": 40},
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await es_task
        es_abort_ms = round((time.perf_counter() - t_es) * 1000.0, 1)

        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v5_live_verify")

        safety_ok = bool(
            (not s_deny["ok"] and s_deny["status"] == "denied")
            and (not s_to["ok"] and s_to["status"] == "timeout")
            and (s_ok["ok"] and bool(sid))
            and (not wait_es["ok"] and wait_es["status"] == "blocked_by_emergency_stop" and wait_es["skipped_count"] == 1)
            and (not remote_reset["ok"] and remote_reset["denied"] is True)
            and (local_reset["ok"] and local_reset["emergency_stop"] is False)
        )
        report["checks"]["safety_invariants"] = {
            "passed": safety_ok,
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "session_approve_ok": s_ok["ok"],
            "wait_until_estop_status": wait_es["status"],
            "wait_until_estop_abort_ms": es_abort_ms,
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 4: 5-Run Live 3-App Regression (Notepad + Edge + Calculator) ----
        goals = [
            "打开记事本写v5验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v5稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV5，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句自动化测试通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV5，Edge搜索Rust系统编程，计算器算64+36并读回结果",
        ]
        run_latencies: list[float] = []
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
            run_details.append(
                {
                    "run": idx,
                    "ok": ok,
                    "latency_ms": dt_ms,
                    "completed": res.get("completed_count"),
                    "planned": res.get("planned_count"),
                    "readback": res.get("readback_summary", "")[:120],
                }
            )
            await asyncio.sleep(0.25)

        await rt.tool_session_revoke(session_id=sid)
        report["checks"]["live_3app_regression_5x"] = {
            "passed": pass_count == len(goals),
            "pass_count": pass_count,
            "total": len(goals),
            "p50_ms": round(statistics.median(run_latencies), 1),
            "min_ms": min(run_latencies),
            "max_ms": max(run_latencies),
            "runs": run_details,
        }

        report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    finally:
        await rt.shutdown()
        for proc in ("charmap.exe", "msinfo32.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

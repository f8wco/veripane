"""Live verification suite for VeriPane v0.11.0 (Charter Round 9).

Verifies on live Windows 11 desktop (`山海天`, 3440x1440 @ 96 DPI, Smart App Control Enforced):
1. Cold-desktop single-batch ZERO-coordinate 5-step E2E workflow on `charmap.exe`:
   - `launch_app("charmap")` -> `click_text("高级查看")` -> `wait_until("搜索(E)")` ->
     `type_into("搜索", "gamma", submit=True)` -> `read_text(source="uia", filter="高级查看", require_match=True)`
   - Verifies Win32 `WM_GETTEXT` readback == `"gamma"`, AND a follow-up `launch_app("charmap", reuse_existing=True)`
     returns `status == "reused_existing"` cleanly without spawning a duplicate window!
2. Live 4-Tier security gates on `launch_app`:
   - `regedit.exe` -> Tier-3 `denied` (`tier3_never_touch`)
   - `powershell.exe` -> Tier-2 `confirmation_required` (`high_risk_launch_shell`)
   - `edge` without `session_id` -> Tier-1 `denied` (`tier1_session_grant`)
3. Live `veripane run <cold_desktop_playbook.json> --live --json` executing cold-desktop
   `launch_app("charmap")` -> `read_text(filter="高级查看", require_match=True)` from declarative JSON!
4. Concurrent `screen_observe(include_windows=True)` verification + Safety Invariants + 5-run live 3-app warm-Edge regression.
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
for p in (str(ROOT), str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from scripts.v9_live_verify import _read_child_edit_texts
from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import find_visible_windows, post_close_window


async def main() -> int:
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v11_verify_"))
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
        "version": "v0.11.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    try:
        # ---- Check 1: Cold-desktop 1-call ZERO-coordinate 5-step E2E via launch_app ----
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.2)

        # Normalize charmap collapsed state if Windows remembered expanded view from an earlier run
        pre_launch = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "charmap"}], verify_after=False
        )
        assert pre_launch["ok"] is True
        probe_rd = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "read_text", "source": "uia", "filter": "搜索(E)"}], verify_after=False
        )
        if probe_rd["results"][0]["read_result"]["count"] > 0:
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click_text", "text": "高级查看"}], verify_after=False
            )
            await asyncio.sleep(0.2)
        # Close gracefully via WM_CLOSE so charmap.exe persists its collapsed view state to Registry!
        for h_cm in find_visible_windows(process_name="charmap.exe"):
            post_close_window(h_cm)
        await asyncio.sleep(0.35)

        cold_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "charmap", "reuse_existing": True, "wait_ms": 5000},
                {"kind": "click_text", "text": "高级查看"},
                {"kind": "wait_until", "condition": "uia_text", "value": "搜索(E)", "timeout_ms": 3000, "poll_ms": 40},
                {"kind": "type_into", "target": "搜索", "text": "gamma", "clear_first": True, "submit": True},
                {"kind": "read_text", "source": "uia", "filter": "高级查看", "require_match": True},
            ],
            verify_after=False,
        )
        await asyncio.sleep(0.12)
        cm_wins = find_visible_windows(process_name="charmap.exe")
        edit_texts = _read_child_edit_texts(cm_wins[0]) if cm_wins else []

        # Follow-up launch_app(reuse_existing=True) MUST reuse the open window without spawning a 2nd window!
        reuse_res = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "charmap", "reuse_existing": True}], verify_after=False
        )
        cm_wins_after_reuse = find_visible_windows(process_name="charmap.exe")
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        l_res = cold_batch["results"][0].get("launch_result") if cold_batch["results"] else {}
        r_res = reuse_res["results"][0].get("launch_result") if reuse_res["results"] else {}
        report["checks"]["live_cold_desktop_launch_app_e2e"] = {
            "passed": bool(
                cold_batch["ok"] is True
                and cold_batch["executed_count"] == 5
                and l_res.get("status") == "launched"
                and any("gamma" in t.lower() for t in edit_texts)
                and reuse_res["ok"] is True
                and r_res.get("status") == "reused_existing"
                and len(cm_wins_after_reuse) == 1
            ),
            "batch_duration_ms": cold_batch["duration_ms"],
            "launch_ms": l_res.get("elapsed_ms"),
            "reuse_ms": r_res.get("elapsed_ms"),
            "edit_texts": edit_texts,
            "window_count_after_reuse": len(cm_wins_after_reuse),
        }

        # ---- Check 2: Live 4-Tier security gates on launch_app ----
        r_reg = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "regedit.exe"}], verify_after=False
        )
        r_ps = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "powershell.exe"}], verify_after=False
        )
        r_edge = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "edge"}], verify_after=False
        )
        report["checks"]["live_launch_app_security_gates"] = {
            "passed": bool(
                (r_reg["ok"] is False and r_reg["status"] == "denied" and r_reg["tier"] == "tier3_never_touch")
                and (r_ps["ok"] is False and r_ps["status"] == "confirmation_required" and r_ps["rule_id"] == "high_risk_launch_shell")
                and (r_edge["ok"] is False and r_edge["status"] == "denied" and r_edge["tier"] == "tier1_session_grant")
            ),
            "regedit_status": r_reg["status"],
            "powershell_status": r_ps["status"],
            "edge_no_session_status": r_edge["status"],
        }

        # ---- Check 3: Live `veripane run <cold_playbook.json> --live --json` ----
        env_cli = dict(os.environ)
        env_cli["PYTHONPATH"] = f"{ROOT / 'core_py'}{os.pathsep}{ROOT / 'brain'}"
        pb_file = tmp_dir / "cold_charmap.json"
        pb_file.write_text(
            json.dumps(
                {
                    "name": "Cold Desktop Launch + ReadText",
                    "actions": [
                        {"kind": "launch_app", "app": "charmap"},
                        {"kind": "read_text", "source": "uia", "filter": "高级查看", "require_match": True},
                    ],
                    "verify_after": False,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        p_cli = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "run", str(pb_file), "--live", "--json"],
            env=env_cli,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        cli_out = json.loads(p_cli.stdout) if p_cli.stdout.strip() else {}
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        report["checks"]["live_cli_cold_launch_playbook"] = {
            "passed": bool(
                p_cli.returncode == 0
                and cli_out.get("ok") is True
                and cli_out.get("mode") == "live"
                and cli_out.get("executed_count") == 2
            ),
            "rc": p_cli.returncode,
            "duration_ms": cli_out.get("duration_ms"),
        }

        # ---- Check 4: Concurrent screen_observe(include_windows=True) + Safety Invariants ----
        obs = await rt.tool_screen_observe(include_image=True, include_windows=True, max_uia=40, require_fresh=True)

        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        await rt.tool_safety_emergency_stop()
        es_la = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "charmap"}], verify_after=False
        )
        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v11_live_verify")

        report["checks"]["concurrent_observe_and_safety"] = {
            "passed": bool(
                obs["ok"] is True
                and obs.get("open_window_count", 0) >= 1
                and (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not es_la["ok"] and es_la["status"] == "blocked_by_emergency_stop")
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "observe_ms": obs["duration_ms"],
            "open_window_count": obs.get("open_window_count"),
            "estop_launch_status": es_la["status"],
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 5: 5-Run Live 3-App Warm-Edge Regression ----
        goals = [
            "打开记事本写v11验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v11稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV11，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句启动编排通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV11，Edge搜索Rust编程，计算器算64+36并读回结果",
        ]
        latencies: list[float] = []
        pass_count = 0
        for g in goals:
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            if res.get("all_passed"):
                pass_count += 1
            latencies.append(dt)
            await asyncio.sleep(0.15)
        await rt.tool_session_revoke(session_id=sid)

        report["checks"]["live_3app_regression_5x"] = {
            "passed": pass_count == len(goals),
            "pass_count": pass_count,
            "total": len(goals),
            "warm_4_p50_ms": round(statistics.median(latencies[1:]), 1),
            "warm_4_min_ms": min(latencies[1:]),
        }

        report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    finally:
        await rt.shutdown()
        for proc in ("charmap.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

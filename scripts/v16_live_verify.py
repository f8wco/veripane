"""Real-host Round 14 (v0.16.0) live acceptance verification on host 山海天.

Verifies every acceptance item in C:\\MuseDispatch\\veripane-one-time-auth-task.md:
  1. One-Time Auth (default mode, strict_mode=False) -> continuous live desktop ops
     (launch, click, type, copy/paste, scroll, drag, focus_window, close_window) with
     ZERO additional popups (exact prompt counter proof!).
  2. All 5 real danger classes intercepted individually (`delete_format`, `payment_order`,
     `send_message`, `system_security`, `install_uninstall`) + live native desktop modal
     rendering check (`dialog_shown=True`, timeout=1s default DENY, AI blocked by Tier-3)
     + Password & CAPTCHA Tier-3 hard block.
  3. All 4 E-Stops (voice stop, double-Esc/F8, live HUD stop/revoke + WS_EX_NOACTIVATE +
     WDA_EXCLUDEFROMCAPTURE, physical mouse & keyboard takeover) + auto-expiry & one-click
     revocation reverting to Read-Only + Strict Mode toggle restoring legacy 4-tier +
     remote safety_reset & remote one-time extend permanently denied.
  4. 5-run live 3-app readback regression under One-Time Auth (`scope="all"`, ZERO session_id,
     ZERO extra popups, clean warm-Edge teardown).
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
for rel in ("core_py", "brain"):
    p = str(ROOT / rel)
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.auth import AuthTier
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.local_consent import (
    CONSENT_WINDOW_TITLE,
    ConsentRequest,
    ConsentResult,
    build_one_time_auth_consent_request,
    prompt_local_desktop_consent,
)
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, HotkeyAction, TypeTextAction, UiaElementInfo
from veripane_core_py.safety import HumanOverrideDetector
from veripane_core_py.uia import find_visible_windows, is_window_alive


async def main() -> int:
    report: dict[str, Any] = {"checks": {}}
    all_pass = True
    warm_hwnd: int | None = None

    for proc_name in ("Notepad.exe", "charmap.exe", "CalculatorApp.exe"):
        subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
    await asyncio.sleep(0.15)

    tmp = Path(tempfile.mkdtemp(prefix="veripane_v16_"))
    ota_prompts: list[str] = []
    danger_prompts: list[str] = []

    async def _approve_one_time(req: ConsentRequest) -> ConsentResult:
        ota_prompts.append(req.kind)
        return ConsentResult(
            approved=True,
            status="approved",
            reason="live_v16_local_approve",
            dialog_shown=True,
            selected_scope="all",
            selected_duration="24h",
        )

    async def _deny_danger(req: ConsentRequest) -> ConsentResult:
        danger_prompts.append(req.danger_category)
        return ConsentResult(
            approved=False,
            status="denied",
            reason=f"Local user denied {req.danger_category}",
            dialog_shown=True,
        )

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    cfg.safety.strict_mode = False  # Default One-Time Authorization Mode!
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=True,  # Real live desktop HUD pill in Session 15!
        audit_log_path=tmp / "audit.jsonl",
        memory_path=tmp / "mem.json",
        consent_handler=_approve_one_time,
        danger_consent_handler=_deny_danger,
    )

    try:
        await rt.start_background_services()
        await asyncio.sleep(0.35)  # Allow HUD subprocess to report ready!
        hud_st = rt._hud.status_dict()

        # ------------------------------------------------------------------
        # CHECK 1: One-Time Auth -> continuous normal live ops with ZERO extra popups
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        b1 = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "wait_ms": 5000},
                {"kind": "type_text", "text": "VeriPane v0.16 One-Time Auth Live Test"},
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "hotkey", "keys": ["ctrl", "c"]},
                {"kind": "hotkey", "keys": ["right"]},
                {"kind": "hotkey", "keys": ["enter"]},
                {"kind": "hotkey", "keys": ["ctrl", "v"]},
                {"kind": "scroll", "x": 500, "y": 500, "delta_y": -120},
                {"kind": "launch_app", "app": "charmap", "wait_ms": 5000},
                {"kind": "focus_window", "process_name": "notepad.exe"},
                {"kind": "drag", "from_x": 450, "from_y": 450, "to_x": 520, "to_y": 450, "duration_ms": 120},
                {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 2500},
            ],
            verify_after=False,
        )
        # Undo last text action (Ctrl+Z) + kill Notepad cleanly (avoiding unsaved-changes modal)
        undo_res = await rt.local_undo_last_action()
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        b1_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        st_after_b1 = await rt.tool_session_status()
        c1_ok = (
            bool(b1.get("ok"))
            and b1.get("executed_count") == 12
            and len(ota_prompts) == 1
            and st_after_b1["one_time_prompt_count"] == 1
            and st_after_b1["danger_prompt_count"] == 0
            and st_after_b1["auth_mode"] == "one_time"
            and st_after_b1["one_time_auth"]["state"] == "authorized"
            and st_after_b1["one_time_auth"]["scope"] == "all"
            and bool(undo_res.get("ok"))
            and len(find_visible_windows(process_name="charmap.exe")) == 0
        )
        report["checks"]["one_time_auth_zero_popup_ops"] = {
            "passed": c1_ok,
            "duration_ms": b1_ms,
            "executed_steps": b1.get("executed_count"),
            "initial_auth_popups": len(ota_prompts),
            "additional_popups_during_12_normal_ops": st_after_b1["one_time_prompt_count"] - 1 + st_after_b1["danger_prompt_count"],
            "hud_visible": hud_st.get("visible"),
            "hud_noactivate": hud_st.get("noactivate"),
            "hud_excluded_from_capture": hud_st.get("excluded_from_capture"),
            "hud_auth_remaining": rt._hud.status_dict().get("auth_remaining_human"),
            "undo_ok": undo_res.get("ok"),
        }
        all_pass = all_pass and c1_ok

        # ------------------------------------------------------------------
        # CHECK 2: All 5 danger classes intercepted + real native modal check + password/CAPTCHA hard block
        # ------------------------------------------------------------------
        danger_results: dict[str, Any] = {}
        danger_tests = [
            ("delete_format", [{"kind": "hotkey", "keys": ["shift", "delete"]}], ""),
            ("payment_order", [{"kind": "click", "x": 500, "y": 500}], "确认付款"),
            ("send_message", [{"kind": "click", "x": 500, "y": 500}], "发送邮件"),
            ("system_security", [{"kind": "hotkey", "keys": ["win", "r"]}], ""),
            ("install_uninstall", [{"kind": "launch_app", "app": "msiexec.exe"}], ""),
        ]
        for cat, acts, tgt in danger_tests:
            r_d = await rt.tool_desktop_perform_actions(actions=acts, target_text=tgt, verify_after=False)
            step0 = (r_d.get("results") or [{}])[0]
            danger_results[cat] = {
                "blocked": (not r_d.get("ok")) and r_d.get("status") == "confirmation_required",
                "danger_category": step0.get("danger_category"),
                "executed_count": r_d.get("executed_count"),
            }

        # Real native One-Time Auth Tkinter dialog render & fail-closed 1s timeout proof in Session 15!
        real_modal_res = await prompt_local_desktop_consent(
            build_one_time_auth_consent_request(
                client_name="v16-live-verify",
                default_scope="all",
                default_duration="24h",
                timeout_sec=1,
            )
        )

        # Password & CAPTCHA & Self-Click Tier-3 hard blocks
        gk = rt.gatekeeper
        t3_pwd = gk.evaluate(
            action=TypeTextAction(text="MySecret123"),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="请输入登录密码"),
        )
        t3_pay = gk.evaluate(
            action=TypeTextAction(text="123456"),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="请输入支付密码"),
        )
        t3_cap = gk.evaluate(
            action=ClickAction(x=400, y=400),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="请完成图形验证码"),
        )
        t3_modal = gk.evaluate(
            action=ClickAction(x=400, y=400),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="python.exe", window_title=CONSENT_WINDOW_TITLE),
        )
        c2_ok = (
            all(v["blocked"] and v["danger_category"] == k and v["executed_count"] == 0 for k, v in danger_results.items())
            and len(danger_prompts) == 5
            and (not real_modal_res.approved)
            and real_modal_res.status == "timeout"
            and real_modal_res.dialog_shown is True
            and t3_pwd.verdict == GateVerdict.DENY and t3_pwd.tier == AuthTier.TIER_3_NEVER_TOUCH
            and t3_pay.verdict == GateVerdict.DENY and t3_pay.tier == AuthTier.TIER_3_NEVER_TOUCH
            and t3_cap.verdict == GateVerdict.DENY and t3_cap.tier == AuthTier.TIER_3_NEVER_TOUCH
            and t3_modal.verdict == GateVerdict.DENY and t3_modal.tier == AuthTier.TIER_3_NEVER_TOUCH
        )
        report["checks"]["five_dangers_and_password_hard_block"] = {
            "passed": c2_ok,
            "danger_classes": danger_results,
            "danger_modals_invoked": len(danger_prompts),
            "real_native_ota_modal_shown": real_modal_res.dialog_shown,
            "real_native_ota_modal_default_deny": (not real_modal_res.approved and real_modal_res.status == "timeout"),
            "password_hard_blocked": t3_pwd.rule_id,
            "payment_password_hard_blocked": t3_pay.rule_id,
            "captcha_hard_blocked": t3_cap.rule_id,
            "ai_cannot_click_confirm_modal": t3_modal.rule_id,
        }
        all_pass = all_pass and c2_ok

        # ------------------------------------------------------------------
        # CHECK 3: All 4 E-Stops + Expiry & Revocation -> Read-Only + Strict Mode + Redlines
        # ------------------------------------------------------------------
        # 3a. Voice stop
        v_stop = await rt.tool_voice_command(text_override="停")
        estop_after_voice = bool(rt._current_emergency_stop())
        # Remote reset must be denied!
        rem_reset = await rt.tool_safety_reset()
        await rt.local_safety_reset(require_confirm=False, reason="v16_live_after_voice_stop")

        # 3b. HUD stop button callback
        await rt._on_hud_estop_clicked()
        estop_after_hud = bool(rt._current_emergency_stop())
        await rt.local_safety_reset(require_confirm=False, reason="v16_live_after_hud_stop")

        # 3c. Hardware detector: double-Esc + F8 + physical mouse + physical keyboard takeover
        det = HumanOverrideDetector()
        r_esc1 = det.on_key_event(0x1B, 0, True, 1000)
        r_esc2 = det.on_key_event(0x1B, 0, True, 1250)
        r_f8 = det.on_key_event(0x77, 0, True, 2000)
        det.on_mouse_event(100, 100, 0, True, False)
        r_mouse = det.on_mouse_event(160, 100, 0, True, False)
        det.mark_agent_active(window_ms=1500, now_ms=3000)
        r_kbd = det.on_key_event(0x41, 0, True, 3100)

        # 3d. Remote one-time extend denied
        rem_ext = await rt.reject_remote_one_time_extend(client_name="remote-mcp")

        # 3e. HUD one-click revoke -> Read-Only (blocks writes, allows screen_observe!)
        await rt._on_hud_revoke_auth_clicked()
        r_revoked_write = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": 500, "y": 500}], verify_after=False
        )
        r_revoked_obs = await rt.tool_screen_observe(include_image=False, max_uia=5, require_fresh=False)

        # 3f. Auto-expiry -> Read-Only!
        await rt.local_grant_one_time_auth(scope="all", duration_mode="24h", ttl_sec=0.2, require_confirm=False)
        await asyncio.sleep(0.28)
        r_expired_write = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": 500, "y": 500}], verify_after=False
        )

        # 3g. Strict Mode switch cleanly restores legacy 4-tier per-app check!
        await rt.local_grant_one_time_auth(scope="all", duration_mode="24h", require_confirm=False)
        strict_gk = PreActionGatekeeper(SafetyConfig(strict_mode=True), auth_manager=rt.auth)
        d_strict_edge = strict_gk.evaluate(
            action=ClickAction(x=400, y=400),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="Edge"),
        )

        c3_ok = (
            estop_after_voice
            and (not rem_reset.get("ok"))
            and estop_after_hud
            and r_esc1 is None and r_esc2 == "double_escape"
            and r_f8 == "f8_hotkey"
            and r_mouse == "human_mouse_override"
            and r_kbd == "human_keyboard_override"
            and (not rem_ext.get("ok"))
            and (not r_revoked_write.get("ok")) and r_revoked_write.get("status") == "read_only_mode"
            and bool(r_revoked_obs.get("ok"))
            and (not r_expired_write.get("ok")) and r_expired_write.get("error_code") == "one_time_auth_expired"
            and d_strict_edge.verdict == GateVerdict.DENY and d_strict_edge.tier == AuthTier.TIER_1_SESSION_GRANT
        )
        report["checks"]["estops_expiry_revoke_strict_and_redlines"] = {
            "passed": c3_ok,
            "voice_stop_ok": estop_after_voice,
            "hud_stop_ok": estop_after_hud,
            "double_esc_reason": r_esc2,
            "f8_reason": r_f8,
            "mouse_takeover_reason": r_mouse,
            "keyboard_takeover_reason": r_kbd,
            "remote_reset_denied": not rem_reset.get("ok"),
            "remote_extend_denied": not rem_ext.get("ok"),
            "revoked_blocks_write": r_revoked_write.get("error_code"),
            "revoked_allows_observe": r_revoked_obs.get("ok"),
            "expired_blocks_write": r_expired_write.get("error_code"),
            "strict_mode_restores_tier1": d_strict_edge.tier.value,
        }
        all_pass = all_pass and c3_ok

        # ------------------------------------------------------------------
        # CHECK 4: 5-Run live 3-app readback regression under One-Time Auth (ZERO session_id, ZERO popups!)
        # ------------------------------------------------------------------
        popups_before_5x = rt._one_time_prompt_count + rt._danger_prompt_count
        goals = [
            ("在记事本写「V16Run1」，在Edge搜「OneTimeAuth」，用计算器算 19*5 并读回结果", "95"),
            ("在记事本写「V16Run2」，在Edge搜「Windows UIA」，用计算器算 48+52 并读回结果", "100"),
            ("在记事本写「V16Run3」，在Edge搜「DXGI capture」，用计算器算 300-75 并读回结果", "225"),
            ("在记事本写「V16Run4」，在Edge搜「VeriPane MCP」，用计算器算 144/12 并读回结果", "12"),
            ("在记事本写「V16Run5」，在Edge搜「Fast Gatekeeper」，用计算器算 33*3 并读回结果", "99"),
        ]
        runs: list[dict[str, Any]] = []
        for idx, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            # ZERO session_id passed — authorized directly by One-Time Auth!
            res = await rt.tool_desktop_execute_goal(goal=g)
            dt = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = res.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(res.get("all_passed")) and str(exp_calc) in str(calc_sub.get("readback", ""))
            runs.append({"run": idx, "passed": ok_r, "duration_ms": dt, "calc_readback": calc_sub.get("readback", "")})
        popups_during_5x = (rt._one_time_prompt_count + rt._danger_prompt_count) - popups_before_5x
        warm_hwnd = rt._orchestrator._warm_edge_hwnd if rt._orchestrator else None
        passed_runs = sum(1 for r in runs if r["passed"])
        warm_ms = [r["duration_ms"] for r in runs[1:] if r["passed"]]
        c4_ok = passed_runs == len(goals) and popups_during_5x == 0
        report["checks"]["three_app_regression_5x_one_time_auth"] = {
            "passed": c4_ok,
            "passed_runs": passed_runs,
            "total_runs": len(goals),
            "popups_during_5x": popups_during_5x,
            "cold_ms": runs[0]["duration_ms"] if runs else None,
            "warm_p50_ms": round(statistics.median(warm_ms), 1) if warm_ms else None,
            "warm_min_ms": round(min(warm_ms), 1) if warm_ms else None,
            "runs": runs,
        }
        all_pass = all_pass and c4_ok
    finally:
        await rt.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "charmap.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.15)
        if "three_app_regression_5x_one_time_auth" in report["checks"]:
            closed_after = True if warm_hwnd is None else (not is_window_alive(warm_hwnd))
            report["checks"]["three_app_regression_5x_one_time_auth"]["warm_edge_closed_after_shutdown"] = closed_after
            all_pass = all_pass and closed_after

    report["all_passed"] = all_pass
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

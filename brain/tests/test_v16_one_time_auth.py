"""Comprehensive unit tests for v0.16.0 One-Time Authorization Mode, 5 danger classes, password hard-block, 4 E-Stops & strict mode toggle."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager, format_remaining_human
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.local_consent import CONSENT_WINDOW_TITLE, ConsentRequest, ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import (
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    HotkeyAction,
    ScrollAction,
    TypeTextAction,
    UiaElementInfo,
)
from veripane_core_py.safety import HumanOverrideDetector


def _fg(proc: str, title: str) -> ForegroundWindowInfo:
    return ForegroundWindowInfo(hwnd=11, pid=222, process_name=proc, window_title=title)


def test_one_time_auth_defaults_zero_popup_normal_ops_and_strict_mode_toggle() -> None:
    cfg = SafetyConfig()
    assert cfg.strict_mode is False  # Default is One-Time Authorization Mode!

    auth = AuthorizationManager()
    gk = PreActionGatekeeper(cfg, auth_manager=auth)

    # Grant One-Time Auth once (scope="all", duration="24h")
    grant = auth.grant_one_time(scope="all", duration_mode="24h", client_name="codex")
    assert grant.is_active()
    assert format_remaining_human(grant.remaining_sec(), "24h").startswith(("24h", "23h"))

    # ALL normal operations across normal & browser apps -> ALLOW (zero popups!)
    normal_cases = [
        (ClickAction(x=400, y=400), _fg("msedge.exe", "GitHub - Microsoft Edge"), "Code"),
        (TypeTextAction(text="Hello VeriPane"), _fg("notepad.exe", "notes.txt - Notepad"), ""),
        (ScrollAction(x=500, y=500, delta_y=-300), _fg("msedge.exe", "Docs"), ""),
        (DragAction(from_x=100, from_y=100, to_x=300, to_y=300), _fg("mspaint.exe", "Paint"), ""),
        (HotkeyAction(keys=["ctrl", "c"]), _fg("notepad.exe", "notes.txt"), ""),
        (HotkeyAction(keys=["ctrl", "v"]), _fg("notepad.exe", "notes.txt"), ""),
        (HotkeyAction(keys=["ctrl", "s"]), _fg("notepad.exe", "notes.txt"), ""),
        (HotkeyAction(keys=["alt", "f4"]), _fg("notepad.exe", "notes.txt"), ""),
        (ClickAction(x=100, y=50), _fg("notepad.exe", "notes.txt"), "保存"),
    ]
    for act, fg, tgt in normal_cases:
        dec = gk.evaluate(action=act, foreground=fg, target_text=tgt)
        assert dec.verdict == GateVerdict.ALLOW, f"Normal op should be ALLOW under One-Time Auth: {act} {tgt}"

    # Switch to Strict Mode (`strict_mode=True`) -> restores legacy 4-tier per-app & Alt+F4 rules!
    strict_gk = PreActionGatekeeper(SafetyConfig(strict_mode=True), auth_manager=auth)
    d_edge = strict_gk.evaluate(
        action=ClickAction(x=400, y=400),
        foreground=_fg("msedge.exe", "GitHub - Microsoft Edge"),
    )
    assert d_edge.verdict == GateVerdict.DENY
    assert d_edge.tier == AuthTier.TIER_1_SESSION_GRANT

    d_altf4 = strict_gk.evaluate(
        action=HotkeyAction(keys=["alt", "f4"]),
        foreground=_fg("notepad.exe", "notes.txt"),
    )
    assert d_altf4.verdict == GateVerdict.REQUIRE_CONFIRMATION
    assert d_altf4.rule_id == "high_risk_hotkey"


def test_five_danger_classes_and_password_captcha_hard_block_under_one_time_all() -> None:
    auth = AuthorizationManager()
    auth.grant_one_time(scope="all", duration_mode="24h", client_name="tiandou")
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False), auth_manager=auth)

    # 1. Delete / Empty Recycle Bin / Format
    d1a = gk.evaluate(action=HotkeyAction(keys=["shift", "delete"]), foreground=_fg("explorer.exe", "Files"))
    d1b = gk.evaluate(action=ClickAction(x=300, y=300), foreground=_fg("explorer.exe", "回收站"), target_text="清空回收站")
    d1c = gk.evaluate(action=TypeTextAction(text="format D:"), foreground=_fg("notepad.exe", "Draft"))
    for d in (d1a, d1b, d1c):
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION
        assert d.danger_category == "delete_format"

    # 2. Payment / Transfer / Place Order
    d2a = gk.evaluate(action=ClickAction(x=500, y=600), foreground=_fg("msedge.exe", "Cart"), target_text="确认付款")
    d2b = gk.evaluate(action=ClickAction(x=500, y=600), foreground=_fg("msedge.exe", "Shop"), target_text="Place Order")
    for d in (d2a, d2b):
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION
        assert d.danger_category == "payment_order"

    # 3. Send Message / Email / Publish
    d3a = gk.evaluate(action=ClickAction(x=500, y=600), foreground=_fg("WeChat.exe", "WeChat"), target_text="发送消息")
    d3b = gk.evaluate(action=ClickAction(x=500, y=600), foreground=_fg("outlook.exe", "Mail"), target_text="Send Email")
    for d in (d3a, d3b):
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION
        assert d.danger_category == "send_message"

    # 4. System / Security Settings
    d4a = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("SystemSettings.exe", "Windows 安全与防火墙设置"),
        target_text="关闭保护",
    )
    d4b = gk.evaluate(action=HotkeyAction(keys=["win", "r"]), foreground=_fg("explorer.exe", "Desktop"))
    d4c = gk.evaluate(action=TypeTextAction(text="reg delete HKLM\\Software\\Test"), foreground=_fg("notepad.exe", "N"))
    for d in (d4a, d4b, d4c):
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION
        assert d.danger_category == "system_security"

    # 5. Install / Uninstall Software
    d5a = gk.evaluate(action=ClickAction(x=400, y=400), foreground=_fg("msedge.exe", "Apps"), target_text="确认卸载")
    d5b = gk.evaluate(action=TypeTextAction(text="winget install Evil.App"), foreground=_fg("notepad.exe", "N"))
    for d in (d5a, d5b):
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION
        assert d.danger_category == "install_uninstall"

    # Passwords & CAPTCHAs -> Tier-3 HARD DENY (never even show confirmation!)
    pwd_box = UiaElementInfo(
        name="Password", control_type="PasswordBox", automation_id="pwdInput",
        bbox_norm=(300, 300, 500, 340), bbox_px=(300, 300, 500, 340),
    )
    p1 = gk.evaluate(action=TypeTextAction(text="secret"), foreground=_fg("msedge.exe", "登录"), matched_uia=pwd_box)
    p2 = gk.evaluate(action=TypeTextAction(text="123456"), foreground=_fg("msedge.exe", "请输入登录密码"))
    p3 = gk.evaluate(action=TypeTextAction(text="654321"), foreground=_fg("msedge.exe", "请输入支付密码"))
    c1 = gk.evaluate(action=ClickAction(x=400, y=400), foreground=_fg("msedge.exe", "请完成图形验证码"))
    s1 = gk.evaluate(action=ClickAction(x=400, y=400), foreground=_fg("python.exe", CONSENT_WINDOW_TITLE))
    for d in (p1, p2, p3, c1, s1):
        assert d.verdict == GateVerdict.DENY
        assert d.tier == AuthTier.TIER_3_NEVER_TOUCH
    assert p1.rule_id == "never_touch_password"
    assert p2.rule_id == "never_touch_password"
    assert p3.rule_id == "never_touch_payment_password"
    assert c1.rule_id == "never_touch_captcha"
    assert s1.rule_id == "blacklist_title"


def test_allowlist_read_only_expiry_and_revocation_revert_to_read_only() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False), auth_manager=auth)

    # 1. Allowlist scope allows ONLY listed apps
    auth.grant_one_time(scope="allowlist", allowed_apps=["notepad.exe"], duration_mode="session")
    assert gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("notepad.exe", "N")).verdict == GateVerdict.ALLOW
    d_unlisted = gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("mspaint.exe", "Paint"))
    assert d_unlisted.verdict == GateVerdict.DENY
    assert d_unlisted.rule_id == "one_time_auth_not_in_allowlist"

    # 2. Read-only scope blocks ALL writes
    auth.grant_one_time(scope="read_only", duration_mode="session")
    d_ro = gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("notepad.exe", "N"))
    assert d_ro.verdict == GateVerdict.DENY
    assert d_ro.rule_id == "one_time_auth_read_only"

    # 3. Auto-expiry reverts to read-only immediately
    auth.grant_one_time(scope="all", duration_mode="24h", ttl_sec=0.08)
    assert gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("notepad.exe", "N")).verdict == GateVerdict.ALLOW
    time.sleep(0.12)
    d_exp = gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("notepad.exe", "N"))
    assert d_exp.verdict == GateVerdict.DENY
    assert d_exp.rule_id == "one_time_auth_expired"
    assert auth.one_time_state()["state"] == "expired"

    # 4. Revocation reverts to read-only immediately
    auth.grant_one_time(scope="all", duration_mode="24h")
    assert auth.revoke_one_time(reason="hud_click") is True
    d_rev = gk.evaluate(action=ClickAction(x=100, y=100), foreground=_fg("notepad.exe", "N"))
    assert d_rev.verdict == GateVerdict.DENY
    assert d_rev.rule_id == "one_time_auth_revoked"
    assert auth.one_time_state()["state"] == "revoked"


def test_runtime_one_time_auto_prompt_zero_repeat_danger_modal_undo_and_keyboard_override(tmp_path: Path) -> None:
    # Verify physical human keyboard takeover when agent is active!
    det = HumanOverrideDetector()
    # Idle typing does NOT trip E-Stop
    assert det.on_key_event(0x41, 0, True, 1000) is None
    # Active AI execution window -> physical human key immediately trips human_keyboard_override!
    det.mark_agent_active(window_ms=1500, now_ms=2000)
    assert det.on_key_event(0x41, 0, True, 2200) == "human_keyboard_override"
    # Injected AI key does NOT trip E-Stop!
    assert det.on_key_event(0x41, 0x10, True, 2300) is None

    async def _run() -> None:
        ota_prompts: list[ConsentRequest] = []
        danger_prompts: list[ConsentRequest] = []

        async def _ota_approve(req: ConsentRequest) -> ConsentResult:
            ota_prompts.append(req)
            return ConsentResult(
                approved=True, status="approved", reason="local_click", dialog_shown=True,
                selected_scope="all", selected_duration="24h",
            )

        async def _danger_deny(req: ConsentRequest) -> ConsentResult:
            danger_prompts.append(req)
            return ConsentResult(approved=False, status="denied", reason="User clicked Deny", dialog_shown=True)

        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True
        cfg.safety.require_local_session_approval = True

        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_ota_approve,
            danger_consent_handler=_danger_deny,
        )

        # Fake IPC so we can test zero-popup continuous ops + danger modal + undo purely deterministically
        executed: list[Any] = []

        class _FakeIpc:
            hello = SimpleNamespace(dry_run=False, monitor=SimpleNamespace(width=1920, height=1080))
            emergency_stop = False

            async def request_uia(self, max_elements: int = 60):
                return SimpleNamespace(foreground=_fg("msedge.exe", "Workspace - Edge"), elements=[])

            async def execute_action(self, act: Any):
                executed.append(act)
                return SimpleNamespace(ok=True, dry_run=False, blocked_by_emergency_stop=False, message="ok")

        rt._ipc = _FakeIpc()
        try:
            # First write batch triggers EXACTLY ONE One-Time Auth popup!
            r1 = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "click", "x": 400, "y": 400},
                    {"kind": "type_text", "text": "hello world"},
                    {"kind": "scroll", "x": 400, "y": 400, "delta_y": -200},
                    {"kind": "hotkey", "keys": ["ctrl", "s"]},
                ],
                verify_after=False,
            )
            assert r1["ok"] is True and r1["executed_count"] == 4
            assert len(ota_prompts) == 1
            assert len(danger_prompts) == 0

            # Second & third normal batches trigger ZERO additional popups!
            r2 = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "hotkey", "keys": ["ctrl", "c"]}, {"kind": "hotkey", "keys": ["alt", "f4"]}],
                verify_after=False,
            )
            assert r2["ok"] is True and len(ota_prompts) == 1 and len(danger_prompts) == 0

            # Dangerous action triggers local danger modal and FAILS CLOSED when denied!
            r_dng = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": 500, "y": 500}],
                target_text="确认付款",
                verify_after=False,
            )
            assert r_dng["ok"] is False
            assert r_dng["status"] == "confirmation_required"
            assert len(danger_prompts) == 1
            assert danger_prompts[0].danger_category == "payment_order"

            # Remote extend is always rejected!
            r_ext = await rt.reject_remote_one_time_extend(client_name="evil-remote")
            assert r_ext["ok"] is False and r_ext["error_code"] == "remote_one_time_extend_denied"

            # Voice stop phrase triggers immediate EMERGENCY_STOP!
            async def _fake_stop():
                rt._ipc.emergency_stop = True
                return SimpleNamespace(ok=True, message="stopped")

            rt._ipc.trigger_emergency_stop = _fake_stop
            r_vstop = await rt.tool_voice_command(text_override="停")
            assert r_vstop["ok"] is True and r_vstop["status"] == "voice_emergency_stop" and r_vstop["emergency_stop"] is True
            rt._ipc.emergency_stop = False

            # Best-effort undo sends Ctrl+Z for last reversible text action!
            r_undo = await rt.local_undo_last_action()
            assert r_undo["ok"] is True and r_undo["status"] == "undone"

            # Revoke reverts immediately to read-only!
            await rt.local_revoke_one_time_auth(reason="test_revoke")
            r_after = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": 400, "y": 400}],
                verify_after=False,
            )
            assert r_after["ok"] is False and r_after["status"] == "read_only_mode"

            # All 11 MCP tool names remain unchanged and expose scope/duration_mode on session_open!
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11
            so = next(t for t in tools if t.name == "session_open")
            assert "scope" in so.input_schema["properties"]
            assert "duration_mode" in so.input_schema["properties"]
        finally:
            rt._ipc = None
            await rt.shutdown()

    asyncio.run(_run())

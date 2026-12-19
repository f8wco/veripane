"""Unit tests for VeriPane v0.93.0 (Round 91):
- 88th Zero-Coordinate Primitive: `kind: "read_windows_event_log_and_reliability_posture"`
- Lossless unrolled C `PyUnicode_Find` + `isascii()` prefilter optimization in `PreActionGatekeeper`
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import inspect
import json
import pkgutil
import sys

import pytest

import veripane_brain
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsEventLogAndReliabilityPostureOutcome,
    ReadWindowsEventLogAndReliabilityPostureSpec,
    execute_read_windows_event_log_and_reliability_posture,
    parse_read_windows_event_log_and_reliability_posture_spec,
)
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.mcp_server import (
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    TypeTextAction,
    UiaSnapshotEvent,
)
from veripane_brain.trace_report import _STEP_DURATION_KEY_SET


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        _ = max_elements
        return UiaSnapshotEvent(
            request_id="req-v93",
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1, pid=100, process_name="notepad.exe", window_title="Untitled - Notepad"),
            elements=[],
        )


def test_parse_read_event_log_reliability_and_slots_invariants() -> None:
    s0 = parse_read_windows_event_log_and_reliability_posture_spec(
        {"kind": "read_windows_event_log_and_reliability_posture"}
    )
    assert isinstance(s0, ReadWindowsEventLogAndReliabilityPostureSpec)
    assert s0.expect_eventlog_running is None
    assert s0.expect_crash_dump_mode == ""

    s1 = parse_read_windows_event_log_and_reliability_posture_spec(
        {
            "kind": "read_windows_event_log_and_reliability_posture",
            "expect_eventlog_running": True,
            "expect_wer_dont_show_ui": True,
            "expect_wer_disabled": False,
            "expect_crash_dump_mode": " SMALL_MINIDUMP ",
            "expect_crash_auto_reboot": True,
            "expect_event_logging_healthy": True,
        }
    )
    assert s1.expect_eventlog_running is True
    assert s1.expect_wer_dont_show_ui is True
    assert s1.expect_wer_disabled is False
    assert s1.expect_crash_dump_mode == "small_minidump"
    assert s1.expect_crash_auto_reboot is True
    assert s1.expect_event_logging_healthy is True

    with pytest.raises(ValueError, match="kind"):
        parse_read_windows_event_log_and_reliability_posture_spec({"kind": "other"})
    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_event_log_and_reliability_posture_spec(
            {"kind": "read_windows_event_log_and_reliability_posture", "bogus": True}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_event_log_and_reliability_posture_spec(
            {"kind": "read_windows_event_log_and_reliability_posture", "expect_eventlog_running": "yes"}
        )
    with pytest.raises(ValueError, match="expect_crash_dump_mode"):
        parse_read_windows_event_log_and_reliability_posture_spec(
            {"kind": "read_windows_event_log_and_reliability_posture", "expect_crash_dump_mode": "full_raw"}
        )

    slotted_outcomes = 0
    unslotted_outcomes: list[str] = []
    slotted_specs = 0
    unslotted_specs: list[str] = []
    for m in pkgutil.iter_modules(veripane_brain.__path__):
        mod = importlib.import_module(f"veripane_brain.{m.name}")
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                continue
            if name.endswith("Outcome"):
                if "__slots__" in obj.__dict__:
                    slotted_outcomes += 1
                else:
                    unslotted_outcomes.append(f"{m.name}.{name}")
            elif name.endswith("Spec"):
                if "__slots__" in obj.__dict__:
                    slotted_specs += 1
                else:
                    unslotted_specs.append(f"{m.name}.{name}")
    assert unslotted_outcomes == []
    assert unslotted_specs == []
    assert slotted_outcomes >= 87
    assert slotted_specs >= 89


def test_execute_read_event_log_reliability_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fake_raw = {
        "eventlog_service_state": "running",
        "eventlog_start_type": "auto",
        "wer_service_state": "stopped",
        "wer_start_type": "manual",
        "wer_disabled": False,
        "wer_dont_show_ui": True,
        "wer_local_dumps_configured": False,
        "crash_dump_mode": "small_minidump",
        "crash_auto_reboot_enabled": True,
        "crash_log_event_enabled": True,
        "application_log_max_mb": 20.0,
        "system_log_max_mb": 20.0,
        "dirty_shutdown_flag": False,
        "shutdown_event_tracker_enabled": False,
        "event_logging_healthy": True,
    }

    spec_ok = parse_read_windows_event_log_and_reliability_posture_spec(
        {
            "kind": "read_windows_event_log_and_reliability_posture",
            "expect_eventlog_running": True,
            "expect_wer_dont_show_ui": True,
            "expect_wer_disabled": False,
            "expect_crash_dump_mode": "small_minidump",
            "expect_crash_auto_reboot": True,
            "expect_event_logging_healthy": True,
        }
    )
    out_ok = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_event_log_fn=lambda: fake_raw,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert not hasattr(out_ok, "__dict__")
    pub = out_ok.to_public_dict()
    assert pub["eventlog_service_state"] == "running"
    assert pub["crash_dump_mode"] == "small_minidump"
    assert pub["event_logging_healthy"] is True

    # Assertion failure: crash_dump_mode mismatch
    spec_bad = parse_read_windows_event_log_and_reliability_posture_spec(
        {"kind": "read_windows_event_log_and_reliability_posture", "expect_crash_dump_mode": "none"}
    )
    out_bad = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_bad,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_event_log_fn=lambda: fake_raw,
        )
    )
    assert out_bad.ok is False
    assert out_bad.status == "assertion_failed"
    assert out_bad.error_code == "crash_dump_mode_mismatch"

    # Assertion failure: expect_wer_dont_show_ui mismatch
    spec_bad_ui = parse_read_windows_event_log_and_reliability_posture_spec(
        {"kind": "read_windows_event_log_and_reliability_posture", "expect_wer_dont_show_ui": False}
    )
    out_bad_ui = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_bad_ui,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_event_log_fn=lambda: fake_raw,
        )
    )
    assert out_bad_ui.ok is False
    assert out_bad_ui.error_code == "wer_dont_show_ui_mismatch"

    # EMERGENCY_STOP hard block
    out_es = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_event_log_fn=lambda: fake_raw,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert out_es.blocked_by_emergency_stop is True

    # Tier-3 KeePass privacy redaction
    fg_kp = ForegroundWindowInfo(hwnd=99, pid=999, process_name="KeePass.exe", window_title="KeePass - Vault")
    out_t3 = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_ok,
            ipc=_FakeIpc(fg_kp),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_event_log_fn=lambda: fake_raw,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True

    # Unavailable fallback
    out_un = asyncio.run(
        execute_read_windows_event_log_and_reliability_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_event_log_fn=lambda: None,
        )
    )
    assert out_un.ok is False
    assert out_un.status == "unavailable"
    assert out_un.error_code == "event_log_reliability_unavailable"


def test_execute_read_event_log_reliability_live_win32_zero_pii() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only native advapi32 SCM / HKLM probe")
    from veripane_core_py.uia import read_win32_windows_event_log_and_reliability_posture

    raw = read_win32_windows_event_log_and_reliability_posture()
    assert isinstance(raw, dict)
    assert raw["eventlog_service_state"] == "running"
    assert raw["eventlog_start_type"] in ("boot", "system", "auto", "manual", "disabled", "unknown")
    assert raw["crash_dump_mode"] in ("none", "complete", "kernel", "small_minidump", "automatic", "unknown")
    assert isinstance(raw["wer_disabled"], bool)
    assert isinstance(raw["wer_dont_show_ui"], bool)
    assert isinstance(raw["wer_local_dumps_configured"], bool)
    assert isinstance(raw["crash_auto_reboot_enabled"], bool)
    assert isinstance(raw["event_logging_healthy"], bool)
    assert raw["event_logging_healthy"] is True

    serialized = json.dumps(raw).lower()
    for forbidden in ("dumpfile", "minidumpdir", "c:\\", "eventdata", "username", "password"):
        assert forbidden not in serialized


def test_mcp_and_linter_and_trace_wire_read_event_log_reliability(tmp_path) -> None:
    assert "read_windows_event_log_and_reliability_posture" in _MCP_SEMANTIC_PARSERS
    assert "read_windows_event_log_and_reliability_posture" in _SEMANTIC_PARSERS
    assert len(_MCP_SEMANTIC_PARSERS) >= 88
    assert len(_SEMANTIC_PARSERS) >= 88
    assert ReadWindowsEventLogAndReliabilityPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsEventLogAndReliabilityPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert ReadWindowsEventLogAndReliabilityPostureSpec in _UNIFORM_READ_DISPATCH
    assert len(_UNIFORM_READ_DISPATCH) >= 58
    assert "event_log_reliability_result" in _STEP_DURATION_KEY_SET

    lint = validate_playbook_payload(
        {
            "name": "eventlog-reliability-check",
            "actions": [
                {
                    "kind": "read_windows_event_log_and_reliability_posture",
                    "expect_eventlog_running": True,
                    "expect_event_logging_healthy": True,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    if sys.platform == "win32":
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
        )

        async def _run_rt() -> None:
            try:
                res = await rt.tool_desktop_perform_actions(
                    actions=[{"kind": "read_windows_event_log_and_reliability_posture"}],
                    verify_after=False,
                )
                assert res["ok"] is True
                step_res = (res.get("results") or [{}])[0].get("event_log_reliability_result") or {}
                assert step_res.get("ok") is True
                assert step_res.get("status") == "ok"
                assert step_res.get("event_logging_healthy") is True
            finally:
                await rt.shutdown()

        asyncio.run(_run_rt())


def test_gatekeeper_optimized_prefilters_zero_false_negatives() -> None:
    """Proves unrolled PyUnicode_Find + isascii() gatekeeper prefilters preserve 100% of safety rules."""
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    gk_strict = PreActionGatekeeper(SafetyConfig(strict_mode=True))
    act_click = ClickAction(x=500, y=500)

    # 1. Every Tier-3 blacklisted title MUST DENY
    for title in (
        "VeriPane 本地安全授权确认",
        "VERIPANE 本地急停控制条",
        "User Account Control",
        "用户帐户控制",
        "Windows Security",
        "Windows 安全中心",
        "1Password",
        "KeePass",
        "Bitwarden",
        "LastPass",
        "Online Banking",
        "网上银行",
        "手机银行",
        "支付宝收银台",
        "微信支付",
        "PayPal Checkout",
        "MetaMask",
        "Phantom Wallet",
        "Ledger Live",
        "Coinbase",
        "Binance",
    ):
        d = gk.evaluate(
            action=act_click,
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title=title),
        )
        assert d.verdict == GateVerdict.DENY and d.rule_id == "blacklist_title", f"Missed: {title}"

    # 2. Ordinary VeriPane GitHub/editor titles MUST ALLOW (no false prefilter trigger)
    for safe_title in ("VeriPane - GitHub - Microsoft Edge", "VeriPane README.md - Visual Studio Code"):
        d = gk.evaluate(
            action=act_click,
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title=safe_title),
        )
        assert d.verdict == GateVerdict.ALLOW

    # 3. CAPTCHA + Payment/General Password patterns MUST DENY
    for txt in (
        "reCAPTCHA",
        "hCaptcha",
        "Cloudflare Turnstile",
        "Verify you are human",
        "I am not a robot",
        "Security Challenge",
        "请输入图形验证码",
        "点击验证",
        "支付密码",
        "CVV",
        "CVC",
        "Card PIN",
        "Security Code",
        "Enter Password",
        "Passphrase",
        "PASSWD",
        "登录密码",
        "口令",
    ):
        d = gk.evaluate(
            action=act_click,
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="Page"),
            target_text=txt,
        )
        assert d.verdict == GateVerdict.DENY, f"Missed never-touch: {txt}"

    # 4. All 5 danger categories (EN + ZH) MUST REQUIRE_CONFIRMATION; readonly history MUST ALLOW
    for lbl, exp_cat in (
        ("Delete Permanently", "delete_format"),
        ("永久删除", "delete_format"),
        ("Pay Now", "payment_order"),
        ("确认支付", "payment_order"),
        ("Send Email", "send_message"),
        ("公开仓库", "send_message"),
        ("Firewall", "system_security"),
        ("组策略", "system_security"),
        ("Install Now", "install_uninstall"),
        ("彻底卸载", "install_uninstall"),
    ):
        d = gk.evaluate(
            action=act_click,
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="App"),
            target_text=lbl,
        )
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION and d.danger_category == exp_cat

    for ro_lbl in ("查看已发送", "View Payment History", "Sent Mail", "已删除项目"):
        d = gk.evaluate(
            action=act_click,
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="msedge.exe", window_title="App"),
            target_text=ro_lbl,
        )
        assert d.verdict == GateVerdict.ALLOW

    # 5. Dangerous typed commands & dangerous hotkeys MUST REQUIRE_CONFIRMATION
    for cmd in (
        "rm -rf /tmp/demo",
        "Remove-Item demo",
        "format d:",
        "diskpart",
        "powershell -version",
        "reg delete HKCU\\demo",
        "shutdown /s",
        "winget install demo",
        "pip uninstall demo",
    ):
        d = gk.evaluate(
            action=TypeTextAction(text=cmd),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Note"),
        )
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION

    for keys, strict in (
        (["Shift", "Delete"], False),
        (["shift", "del"], False),
        (["Win", "R"], False),
        (["lwin", "r"], False),
        (["Ctrl", "Alt", "Delete"], False),
        (["Alt", "F4"], True),
    ):
        g = gk_strict if strict else gk
        d = g.evaluate(
            action=HotkeyAction(keys=keys),
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Note"),
        )
        assert d.verdict == GateVerdict.REQUIRE_CONFIRMATION

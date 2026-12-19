"""Unit tests for VeriPane v0.76.0 (Round 74 — 71st primitive `read_windows_session_info` + 7 fast parsers)."""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsSessionInfoSpec,
    execute_read_windows_session_info,
    parse_read_windows_session_info_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.text_grounding import (
    parse_hover_text_spec,
    parse_read_text_spec,
    parse_scroll_until_spec,
    parse_select_option_spec,
    parse_set_toggle_spec,
)
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html
from veripane_brain.wait_conditions import parse_assert_screen_spec, parse_wait_until_spec


def test_v76_spec_parsing_and_71_primitive_wiring() -> None:
    assert len(_SEMANTIC_PARSERS) >= 71
    assert len(_MCP_SEMANTIC_PARSERS) >= 71
    assert "read_windows_session_info" in _SEMANTIC_PARSERS
    assert "read_windows_session_info" in _MCP_SEMANTIC_PARSERS
    assert _READ_ONLY_SPEC_TYPES.count(ReadWindowsSessionInfoSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadWindowsSessionInfoSpec) == 1
    assert "windows_session_info_result" in _STEP_DURATION_KEYS

    schema_titles = [s.get("title") for s in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert schema_titles.count("ReadWindowsSessionInfoAction") == 1

    s0 = parse_read_windows_session_info_spec({"kind": "read_windows_session_info"})
    assert s0.expect_console_session is None
    assert s0.expect_connect_state == ""

    s1 = parse_read_windows_session_info_spec(
        {
            "kind": "read_windows_session_info",
            "expect_console_session": True,
            "expect_not_rdp": True,
            "expect_unlocked": True,
            "expect_interactive_ready": True,
            "expect_connect_state": "ACTIVE",
        },
        index=1,
    )
    assert s1.expect_console_session is True
    assert s1.expect_connect_state == "active"

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_session_info_spec({"kind": "read_windows_session_info", "bad": 1})
    with pytest.raises(ValueError, match="expect_connect_state"):
        parse_read_windows_session_info_spec({"kind": "read_windows_session_info", "expect_connect_state": "bogus"})
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_session_info_spec({"kind": "read_windows_session_info", "expect_unlocked": "no"})


def test_v76_execute_assertions_and_security_shields() -> None:
    sample_console = {
        "current_session_id": 15,
        "active_console_session_id": 15,
        "is_console_session": True,
        "is_rdp_session": False,
        "protocol_type": "console",
        "connect_state": "active",
        "session_locked": False,
        "rdp_client_resolution": [0, 0],
        "total_session_count": 3,
        "active_session_count": 1,
        "disconnected_session_count": 1,
        "interactive_desktop_ready": True,
    }
    sample_locked_rdp = dict(
        sample_console,
        is_console_session=False,
        is_rdp_session=True,
        protocol_type="rdp",
        session_locked=True,
        rdp_client_resolution=[1920, 1080],
        interactive_desktop_ready=False,
    )

    out_ok = asyncio.run(
        execute_read_windows_session_info(
            parse_read_windows_session_info_spec(
                {
                    "kind": "read_windows_session_info",
                    "expect_console_session": True,
                    "expect_not_rdp": True,
                    "expect_unlocked": True,
                    "expect_interactive_ready": True,
                    "expect_connect_state": "active",
                }
            ),
            native_session_info_fn=lambda: sample_console,
        )
    )
    assert out_ok.ok and out_ok.status == "ok"
    pub = out_ok.to_public_dict()
    assert pub["interactive_desktop_ready"] is True
    assert pub["session_locked"] is False

    out_lock = asyncio.run(
        execute_read_windows_session_info(
            parse_read_windows_session_info_spec(
                {"kind": "read_windows_session_info", "expect_unlocked": True}
            ),
            native_session_info_fn=lambda: sample_locked_rdp,
        )
    )
    assert not out_lock.ok and out_lock.error_code == "session_lock_state_mismatch"

    out_rdp = asyncio.run(
        execute_read_windows_session_info(
            parse_read_windows_session_info_spec(
                {"kind": "read_windows_session_info", "expect_not_rdp": True}
            ),
            native_session_info_fn=lambda: sample_locked_rdp,
        )
    )
    assert not out_rdp.ok and out_rdp.error_code == "rdp_session_detected"

    out_es = asyncio.run(
        execute_read_windows_session_info(
            ReadWindowsSessionInfoSpec(),
            is_emergency_stopped=lambda: True,
            native_session_info_fn=lambda: sample_console,
        )
    )
    assert not out_es.ok and out_es.blocked_by_emergency_stop
    assert out_es.status == "blocked_by_emergency_stop"

    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0):
            return SimpleNamespace(
                foreground=ForegroundWindowInfo(
                    hwnd=1, pid=2, process_name="keepass.exe", window_title="KeePass - Vault"
                ),
                elements=[],
            )

    out_t3 = asyncio.run(
        execute_read_windows_session_info(
            ReadWindowsSessionInfoSpec(),
            ipc=_FakeIpc(),
            gatekeeper=PreActionGatekeeper(SafetyConfig(strict_mode=False)),
            native_session_info_fn=lambda: sample_console,
        )
    )
    assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted is True

    out_un = asyncio.run(
        execute_read_windows_session_info(
            ReadWindowsSessionInfoSpec(),
            native_session_info_fn=lambda: None,
        )
    )
    assert not out_un.ok and out_un.status == "unavailable"


def test_v76_playbook_linter_trace_and_native_zero_pii() -> None:
    pb = {
        "version": "1.0",
        "name": "session_readiness_preflight",
        "actions": [
            {
                "kind": "read_windows_session_info",
                "expect_interactive_ready": True,
                "expect_unlocked": True,
            }
        ],
    }
    lint = validate_playbook_payload(pb)
    assert lint["ok"] is True
    assert lint["errors"] == []

    html = render_trace_html(
        "session_readiness_preflight",
        {
            "ok": True,
            "status": "completed",
            "duration_ms": 2.0,
            "requested_count": 1,
            "executed_count": 1,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "executed": True,
                    "action": {"kind": "read_windows_session_info"},
                    "message": "session=15 ready=True",
                    "windows_session_info_result": {"ok": True, "elapsed_ms": 1.55},
                }
            ],
        },
    )
    assert "read_windows_session_info" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_session_info

        raw = read_win32_windows_session_info()
        assert isinstance(raw, dict)
        assert raw["current_session_id"] >= 0
        assert raw["protocol_type"] in ("console", "rdp", "ica", "unknown")
        assert isinstance(raw["interactive_desktop_ready"], bool)
        txt = json.dumps(raw).lower()
        for forbidden in ("username", "domain", "client_name", "client_ip", "winstation", "c:\\"):
            assert forbidden not in txt


def test_v76_fast_7_parsers_parity_and_validation() -> None:
    w = parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "Done"})
    assert w.condition == "uia_text" and w.value == "Done" and w.timeout_ms == 5000
    w2 = parse_wait_until_spec({"kind": "wait_until", "condition": "screen_stable"})
    assert w2.condition == "screen_stable" and w2.value == ""
    with pytest.raises(ValueError, match="unknown field"):
        parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "x", "bad": 1})

    a = parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": "  OK "})
    assert a.value == "OK" and a.negate is False

    h = parse_hover_text_spec({"kind": "hover_text", "text": "  Help "})
    assert h.text == "Help" and h.dwell_ms == 0

    r = parse_read_text_spec({"kind": "read_text"})
    assert r.source == "auto" and r.max_items == 40

    s = parse_scroll_until_spec({"kind": "scroll_until", "value": " Footer "})
    assert s.value == "Footer" and s.max_scrolls == 12

    tg = parse_set_toggle_spec({"kind": "set_toggle", "target": "Dark mode", "state": True})
    assert tg.target == "Dark mode" and tg.state == "on" and tg.verify_state is True

    so = parse_select_option_spec({"kind": "select_option", "target": "Lang", "option": "EN"})
    assert so.target == "Lang" and so.option == "EN" and so.verify_value is True

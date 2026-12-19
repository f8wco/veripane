"""Unit tests for VeriPane v0.75.0 (Round 73 — 70-Primitive Milestone `read_security_and_defender_posture` + fast parsers/tooltips/cursor)."""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadSecurityAndDefenderPostureSpec,
    execute_read_security_and_defender_posture,
    parse_read_security_and_defender_posture_spec,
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
from veripane_brain.text_grounding import parse_click_text_spec, parse_type_into_spec
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html


def test_v75_spec_parsing_and_70_primitive_milestone_wiring() -> None:
    assert len(_SEMANTIC_PARSERS) >= 70
    assert len(_MCP_SEMANTIC_PARSERS) >= 70
    assert "read_security_and_defender_posture" in _SEMANTIC_PARSERS
    assert "read_security_and_defender_posture" in _MCP_SEMANTIC_PARSERS
    assert _READ_ONLY_SPEC_TYPES.count(ReadSecurityAndDefenderPostureSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadSecurityAndDefenderPostureSpec) == 1
    assert "security_posture_result" in _STEP_DURATION_KEYS

    schema_titles = [s.get("title") for s in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert schema_titles.count("ReadSecurityAndDefenderPostureAction") == 1

    s0 = parse_read_security_and_defender_posture_spec({"kind": "read_security_and_defender_posture"})
    assert s0.expect_uac_enabled is None
    assert s0.expect_smart_app_control_state == ""

    s1 = parse_read_security_and_defender_posture_spec(
        {
            "kind": "read_security_and_defender_posture",
            "expect_uac_enabled": True,
            "expect_not_elevated": True,
            "expect_firewall_all_enabled": True,
            "expect_defender_realtime": True,
            "expect_tamper_protection": True,
            "expect_smart_app_control_state": "ENFORCED",
            "expect_rdp_enabled": False,
        },
        index=3,
    )
    assert s1.expect_uac_enabled is True
    assert s1.expect_smart_app_control_state == "enforced"

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_security_and_defender_posture_spec({"kind": "read_security_and_defender_posture", "bad": 1})
    with pytest.raises(ValueError, match="expect_smart_app_control_state"):
        parse_read_security_and_defender_posture_spec(
            {"kind": "read_security_and_defender_posture", "expect_smart_app_control_state": "strict"}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_security_and_defender_posture_spec(
            {"kind": "read_security_and_defender_posture", "expect_not_elevated": "true"}
        )


def test_v75_execute_assertions_and_security_shields() -> None:
    sample_hardened = {
        "uac_enabled": True,
        "uac_secure_desktop_prompts": True,
        "uac_consent_level": "prompt_consent_non_windows",
        "current_process_elevated": False,
        "uipi_admin_windows_isolated": True,
        "firewall_domain_enabled": True,
        "firewall_private_enabled": True,
        "firewall_public_enabled": True,
        "firewall_all_profiles_enabled": True,
        "defender_realtime_enabled": True,
        "defender_tamper_protection_enabled": True,
        "smart_app_control_state": "enforced",
        "rdp_server_enabled": False,
        "developer_mode_enabled": False,
    }
    sample_weak = dict(
        sample_hardened,
        current_process_elevated=True,
        uipi_admin_windows_isolated=False,
        firewall_public_enabled=False,
        firewall_all_profiles_enabled=False,
        smart_app_control_state="off",
    )

    out_ok = asyncio.run(
        execute_read_security_and_defender_posture(
            parse_read_security_and_defender_posture_spec(
                {
                    "kind": "read_security_and_defender_posture",
                    "expect_uac_enabled": True,
                    "expect_not_elevated": True,
                    "expect_firewall_all_enabled": True,
                    "expect_defender_realtime": True,
                    "expect_tamper_protection": True,
                    "expect_smart_app_control_state": "enforced",
                    "expect_rdp_enabled": False,
                }
            ),
            native_security_posture_fn=lambda: sample_hardened,
        )
    )
    assert out_ok.ok and out_ok.status == "ok"
    pub = out_ok.to_public_dict()
    assert pub["uipi_admin_windows_isolated"] is True
    assert pub["smart_app_control_state"] == "enforced"

    out_elev = asyncio.run(
        execute_read_security_and_defender_posture(
            parse_read_security_and_defender_posture_spec(
                {"kind": "read_security_and_defender_posture", "expect_not_elevated": True}
            ),
            native_security_posture_fn=lambda: sample_weak,
        )
    )
    assert not out_elev.ok and out_elev.status == "assertion_failed"
    assert out_elev.error_code == "process_elevation_mismatch"

    out_sac = asyncio.run(
        execute_read_security_and_defender_posture(
            parse_read_security_and_defender_posture_spec(
                {"kind": "read_security_and_defender_posture", "expect_smart_app_control_state": "enforced"}
            ),
            native_security_posture_fn=lambda: sample_weak,
        )
    )
    assert not out_sac.ok and out_sac.error_code == "smart_app_control_state_mismatch"

    out_es = asyncio.run(
        execute_read_security_and_defender_posture(
            ReadSecurityAndDefenderPostureSpec(),
            is_emergency_stopped=lambda: True,
            native_security_posture_fn=lambda: sample_hardened,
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
        execute_read_security_and_defender_posture(
            ReadSecurityAndDefenderPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=PreActionGatekeeper(SafetyConfig(strict_mode=False)),
            native_security_posture_fn=lambda: sample_hardened,
        )
    )
    assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted is True

    out_un = asyncio.run(
        execute_read_security_and_defender_posture(
            ReadSecurityAndDefenderPostureSpec(),
            native_security_posture_fn=lambda: None,
        )
    )
    assert not out_un.ok and out_un.status == "unavailable"


def test_v75_playbook_linter_trace_and_native_zero_pii() -> None:
    pb = {
        "version": "1.0",
        "name": "security_posture_preflight",
        "actions": [
            {
                "kind": "read_security_and_defender_posture",
                "expect_uac_enabled": True,
                "expect_not_elevated": True,
            }
        ],
    }
    lint = validate_playbook_payload(pb)
    assert lint["ok"] is True
    assert lint["errors"] == []

    html = render_trace_html(
        "security_posture_preflight",
        {
            "ok": True,
            "status": "completed",
            "duration_ms": 0.8,
            "requested_count": 1,
            "executed_count": 1,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "executed": True,
                    "action": {"kind": "read_security_and_defender_posture"},
                    "message": "uac=True, sac=enforced",
                    "security_posture_result": {"ok": True, "elapsed_ms": 0.25},
                }
            ],
        },
    )
    assert "read_security_and_defender_posture" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_security_and_defender_posture

        raw = read_win32_security_and_defender_posture()
        assert isinstance(raw, dict)
        assert isinstance(raw["uac_enabled"], bool)
        assert raw["smart_app_control_state"] in ("enforced", "evaluation", "off", "unknown")
        txt = json.dumps(raw).lower()
        for forbidden in ("sid", "s-1-5-", "exclusion", "username", "c:\\", "threat"):
            assert forbidden not in txt


def test_v75_fast_parsers_and_win32_tooltip_cursor_parity() -> None:
    # Fast path & full path parity for parse_click_text_spec and parse_type_into_spec
    c1 = parse_click_text_spec({"kind": "click_text", "text": "  Save  "})
    assert c1.text == "Save" and c1.source == "auto" and c1.clicks == 1
    c2 = parse_click_text_spec({"kind": "click_text", "text": "OK", "clicks": 2, "button": "right", "timeout_ms": 500})
    assert c2.clicks == 2 and c2.button == "right" and c2.timeout_ms == 500
    with pytest.raises(ValueError, match="unknown field"):
        parse_click_text_spec({"kind": "click_text", "text": "OK", "bad": 1})
    with pytest.raises(ValueError, match="integer"):
        parse_click_text_spec({"kind": "click_text", "text": "OK", "clicks": True})

    t1 = parse_type_into_spec({"kind": "type_into", "target": "  Box ", "text": "abc"})
    assert t1.target == "Box" and t1.text == "abc" and t1.clear_first is True and t1.submit is False
    t2 = parse_type_into_spec({"kind": "type_into", "target": "Box", "text": ""})
    assert t2.clear_first is True
    with pytest.raises(ValueError, match="empty text requires"):
        parse_type_into_spec({"kind": "type_into", "target": "Box", "text": "", "clear_first": False, "submit": False})

    if sys.platform == "win32":
        from veripane_brain.window_manager import _get_cursor_pos_px
        from veripane_core_py.dpi import query_monitors
        from veripane_core_py.uia import read_com_uia_tooltips

        pt = _get_cursor_pos_px()
        assert isinstance(pt, tuple) and len(pt) == 2
        tt = read_com_uia_tooltips(0, query_monitors()[0])
        assert isinstance(tt, dict) and "items" in tt

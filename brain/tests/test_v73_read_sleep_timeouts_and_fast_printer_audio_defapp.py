"""Unit tests for VeriPane v0.73.0 (Round 71 — 68th primitive `read_sleep_and_display_timeouts` + fast printer/audio/default_apps)."""

from __future__ import annotations

import asyncio
import json
import sys

from types import SimpleNamespace

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadSleepAndDisplayTimeoutsSpec,
    execute_read_sleep_and_display_timeouts,
    parse_read_sleep_and_display_timeouts_spec,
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
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html


def test_v73_spec_parsing_and_68_primitive_wiring() -> None:
    assert len(_SEMANTIC_PARSERS) == 68
    assert len(_MCP_SEMANTIC_PARSERS) == 68
    assert "read_sleep_and_display_timeouts" in _SEMANTIC_PARSERS
    assert "read_sleep_and_display_timeouts" in _MCP_SEMANTIC_PARSERS
    assert _READ_ONLY_SPEC_TYPES.count(ReadSleepAndDisplayTimeoutsSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadSleepAndDisplayTimeoutsSpec) == 1
    assert "sleep_display_timeouts_result" in _STEP_DURATION_KEYS

    schema_titles = [s.get("title") for s in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert schema_titles.count("ReadSleepAndDisplayTimeoutsAction") == 1

    s0 = parse_read_sleep_and_display_timeouts_spec({"kind": "read_sleep_and_display_timeouts"})
    assert s0.expect_system_never_sleeps is None
    assert s0.min_active_sleep_sec is None

    s1 = parse_read_sleep_and_display_timeouts_spec(
        {
            "kind": "read_sleep_and_display_timeouts",
            "expect_system_never_sleeps": True,
            "expect_display_never_off": True,
            "expect_safe_for_unattended": True,
            "expect_screensaver_inactive": True,
            "min_active_sleep_sec": 3600,
            "min_active_display_off_sec": 1800,
        }
    )
    assert s1.expect_system_never_sleeps is True
    assert s1.min_active_sleep_sec == 3600

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_sleep_and_display_timeouts_spec({"kind": "read_sleep_and_display_timeouts", "bad": 1})
    with pytest.raises(ValueError, match="boolean"):
        parse_read_sleep_and_display_timeouts_spec(
            {"kind": "read_sleep_and_display_timeouts", "expect_safe_for_unattended": "yes"}
        )
    with pytest.raises(ValueError, match="integer"):
        parse_read_sleep_and_display_timeouts_spec(
            {"kind": "read_sleep_and_display_timeouts", "min_active_sleep_sec": -1}
        )
    with pytest.raises(ValueError, match="integer"):
        parse_read_sleep_and_display_timeouts_spec(
            {"kind": "read_sleep_and_display_timeouts", "min_active_display_off_sec": True}
        )


def test_v73_execute_assertions_and_security_shields() -> None:
    sample_never = {
        "on_ac_power": True,
        "display_off_ac_sec": 0,
        "display_off_dc_sec": 180,
        "active_display_off_sec": 0,
        "sleep_ac_sec": 0,
        "sleep_dc_sec": 600,
        "active_sleep_sec": 0,
        "hibernate_ac_sec": 0,
        "hibernate_dc_sec": 0,
        "active_hibernate_sec": 0,
        "wake_timers_ac": "enabled",
        "wake_timers_dc": "disabled",
        "lid_close_ac_action": "sleep",
        "lid_close_dc_action": "sleep",
        "hibernation_supported": True,
        "suspend_supported": True,
        "screensaver_active": False,
        "screensaver_timeout_sec": 0,
        "screensaver_locks_session": False,
        "display_never_turns_off": True,
        "system_never_sleeps": True,
        "safe_for_unattended_run": True,
    }
    sample_short_sleep = dict(
        sample_never,
        active_display_off_sec=300,
        active_sleep_sec=900,
        display_never_turns_off=False,
        system_never_sleeps=False,
        safe_for_unattended_run=False,
        screensaver_active=True,
        screensaver_timeout_sec=120,
        screensaver_locks_session=True,
    )

    # 1. Passing assertions (0 = Never always satisfies min_active_*_sec)
    out_ok = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            parse_read_sleep_and_display_timeouts_spec(
                {
                    "kind": "read_sleep_and_display_timeouts",
                    "expect_system_never_sleeps": True,
                    "expect_display_never_off": True,
                    "expect_safe_for_unattended": True,
                    "expect_screensaver_inactive": True,
                    "min_active_sleep_sec": 3600,
                    "min_active_display_off_sec": 1800,
                }
            ),
            native_sleep_timeouts_fn=lambda: sample_never,
        )
    )
    assert out_ok.ok and out_ok.status == "ok"
    pub = out_ok.to_public_dict()
    assert pub["safe_for_unattended_run"] is True
    assert pub["active_sleep_sec"] == 0

    # 2. Failing min_active_sleep_sec & screensaver assertions
    out_fail_slp = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            parse_read_sleep_and_display_timeouts_spec(
                {"kind": "read_sleep_and_display_timeouts", "min_active_sleep_sec": 3600}
            ),
            native_sleep_timeouts_fn=lambda: sample_short_sleep,
        )
    )
    assert not out_fail_slp.ok
    assert out_fail_slp.status == "assertion_failed"
    assert out_fail_slp.error_code == "active_sleep_below_min"

    out_fail_ss = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            parse_read_sleep_and_display_timeouts_spec(
                {"kind": "read_sleep_and_display_timeouts", "expect_screensaver_inactive": True}
            ),
            native_sleep_timeouts_fn=lambda: sample_short_sleep,
        )
    )
    assert not out_fail_ss.ok and out_fail_ss.error_code == "screensaver_active_mismatch"

    # 3. E-Stop blocks even read-only sentinel
    out_es = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            ReadSleepAndDisplayTimeoutsSpec(),
            is_emergency_stopped=lambda: True,
            native_sleep_timeouts_fn=lambda: sample_never,
        )
    )
    assert not out_es.ok and out_es.blocked_by_emergency_stop
    assert out_es.status == "blocked_by_emergency_stop"

    # 4. Tier-3 password manager blocks
    class _FakeIpc:
        latest_uia = SimpleNamespace(
            ts_ms=1,
            foreground=ForegroundWindowInfo(
                hwnd=1, pid=2, process_name="keepass.exe", window_title="KeePass - Vault"
            ),
            elements=[],
        )

    out_t3 = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            ReadSleepAndDisplayTimeoutsSpec(),
            ipc=_FakeIpc(),
            gatekeeper=PreActionGatekeeper(SafetyConfig(strict_mode=False)),
            native_sleep_timeouts_fn=lambda: sample_never,
        )
    )
    assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted is True

    # 5. Unavailable fallback
    out_un = asyncio.run(
        execute_read_sleep_and_display_timeouts(
            ReadSleepAndDisplayTimeoutsSpec(),
            native_sleep_timeouts_fn=lambda: None,
        )
    )
    assert not out_un.ok and out_un.status == "unavailable"


def test_v73_playbook_linter_trace_and_native_zero_pii() -> None:
    pb = {
        "version": "1.0",
        "name": "unattended-readiness-check",
        "actions": [
            {
                "kind": "read_sleep_and_display_timeouts",
                "expect_safe_for_unattended": True,
                "min_active_sleep_sec": 3600,
            }
        ],
    }
    lint = validate_playbook_payload(pb)
    assert lint["ok"] is True
    assert lint["errors"] == []

    html = render_trace_html(
        "unattended-readiness-check",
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
                    "action": {"kind": "read_sleep_and_display_timeouts"},
                    "message": "safe_unattended=True",
                    "sleep_display_timeouts_result": {"ok": True, "elapsed_ms": 1.6},
                }
            ],
        },
    )
    assert "read_sleep_and_display_timeouts" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_sleep_and_display_timeouts

        raw = read_win32_sleep_and_display_timeouts()
        assert isinstance(raw, dict)
        assert isinstance(raw["display_never_turns_off"], bool)
        assert isinstance(raw["system_never_sleeps"], bool)
        assert isinstance(raw["safe_for_unattended_run"], bool)
        txt = json.dumps(raw).lower()
        for forbidden in ("guid", "381b4222", "8c5e7fda", "a1841308", "scheme_name", "serial", "c:\\"):
            assert forbidden not in txt


def test_v73_fast_printer_audio_and_default_apps_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_core_py.uia import (
        read_win32_audio_state,
        read_win32_default_apps,
        read_win32_printer_status,
    )

    p1 = read_win32_printer_status()
    p2 = read_win32_printer_status()
    assert isinstance(p1, dict) and isinstance(p2, dict)
    assert p1["default_printer_name"] == p2["default_printer_name"]
    assert p1["printer_count"] == p2["printer_count"]

    a1 = read_win32_audio_state()
    a2 = read_win32_audio_state()
    assert isinstance(a1, dict) and isinstance(a2, dict)
    assert a1["has_output_device"] == a2["has_output_device"]
    assert a1["device_name"] == a2["device_name"]

    d1 = read_win32_default_apps()
    d2 = read_win32_default_apps()
    assert isinstance(d1, dict) and isinstance(d2, dict)
    assert d1["checked_count"] == 13
    assert d1["associations"] == d2["associations"]

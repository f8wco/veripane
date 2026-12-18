"""Tests for VeriPane v0.59.0 (Round 57):
- 54th Zero-Coordinate Primitive: `read_system_locale` (read-only safe, zero username/computer/GPS exposure)
- Accelerated `trace_report.py` (2.03x) & `audit_replay.py` (1.71x) with encode-first sanitization parity
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.audit_replay import render_audit_replay_html  # noqa: E402
from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.control_state import (  # noqa: E402
    ReadSystemLocaleSpec,
    execute_read_system_locale,
    parse_read_system_locale_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent  # noqa: E402
from veripane_brain.trace_report import (  # noqa: E402
    _FAST_JSON_ENCODE,
    _STEP_DURATION_KEYS,
    _encode_sanitized_json,
    _extract_step_duration_ms,
    _sanitize_for_trace,
    render_trace_html,
)


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self.emergency_stop = False
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440),
            dry_run=True,
        )
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            window_title="Untitled - Notepad",
        )

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v59", foreground=self._fg, elements=[])


def test_parse_read_system_locale_spec_validation() -> None:
    s0 = parse_read_system_locale_spec({"kind": "read_system_locale"})
    assert s0 == ReadSystemLocaleSpec()

    s1 = parse_read_system_locale_spec(
        {
            "kind": "read_system_locale",
            "expect_ui_language_prefix": "zh-CN",
            "expect_user_locale_prefix": "zh",
            "expect_is_24h_clock": True,
            "expect_decimal_separator": ".",
            "expect_utc_offset_minutes": 540,
        }
    )
    assert s1.expect_ui_language_prefix == "zh-CN" and s1.expect_utc_offset_minutes == 540

    with pytest.raises(ValueError, match="expect_utc_offset_minutes"):
        parse_read_system_locale_spec({"kind": "read_system_locale", "expect_utc_offset_minutes": 999})
    with pytest.raises(ValueError, match="expect_is_24h_clock"):
        parse_read_system_locale_spec({"kind": "read_system_locale", "expect_is_24h_clock": "yes"})
    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_system_locale_spec({"kind": "read_system_locale", "username": True})


def test_execute_read_system_locale_assertions_privacy_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_raw = {
        "ui_language": "zh-CN",
        "user_locale": "zh-CN",
        "system_locale": "zh-CN",
        "short_date_format": "yyyy/M/d",
        "short_time_format": "H:mm",
        "is_24h_clock": True,
        "decimal_separator": ".",
        "list_separator": ",",
        "timezone_name": "Tokyo Standard Time",
        "utc_offset_minutes": 540,
        "is_dst": False,
        "local_date": "2026-12-19",
        "local_time": "06:45:00",
        "local_iso": "2026-12-19T06:45:00+09:00",
        "weekday": "Saturday",
        # Even if injected, PII keys MUST never leak!
        "username": "Alice",
        "computer_name": "CORP-LAPTOP",
        "ip_address": "10.0.0.1",
    }

    async def _run() -> None:
        ok0 = await execute_read_system_locale(
            ReadSystemLocaleSpec(
                expect_ui_language_prefix="zh",
                expect_user_locale_prefix="zh-cn",
                expect_is_24h_clock=True,
                expect_decimal_separator=".",
                expect_utc_offset_minutes=540,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: sample_raw,
        )
        assert ok0.ok is True and ok0.status == "ok"
        assert ok0.ui_language == "zh-CN" and ok0.utc_offset_minutes == 540
        pub = ok0.to_public_dict()
        assert "username" not in pub and "computer_name" not in pub and "ip_address" not in pub

        # Assertion mismatches
        m1 = await execute_read_system_locale(
            ReadSystemLocaleSpec(expect_ui_language_prefix="en"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: sample_raw,
        )
        assert m1.ok is False and m1.error_code == "system_locale_ui_language_mismatch"

        m2 = await execute_read_system_locale(
            ReadSystemLocaleSpec(expect_is_24h_clock=False),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: sample_raw,
        )
        assert m2.ok is False and m2.error_code == "system_locale_clock_format_mismatch"

        m3 = await execute_read_system_locale(
            ReadSystemLocaleSpec(expect_decimal_separator=","),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: sample_raw,
        )
        assert m3.ok is False and m3.error_code == "system_locale_decimal_separator_mismatch"

        m4 = await execute_read_system_locale(
            ReadSystemLocaleSpec(expect_utc_offset_minutes=480),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: sample_raw,
        )
        assert m4.ok is False and m4.error_code == "system_locale_utc_offset_mismatch"

        u0 = await execute_read_system_locale(
            ReadSystemLocaleSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=lambda: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_system_locale(
            ReadSystemLocaleSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never() -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_system_locale(
            ReadSystemLocaleSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_system_locale_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_54_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """VeriPane registers 54+ zero-coordinate semantic primitives including `read_system_locale`."""
    assert len(_SEMANTIC_PARSERS) >= 54
    assert "read_system_locale" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadSystemLocaleAction" in titles
    assert "system_locale_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v59-locale-check",
            "actions": [
                {
                    "kind": "read_system_locale",
                    "expect_decimal_separator": ".",
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = False
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    runtime._ipc = _FakeIpc()  # type: ignore[assignment]

    async def _run() -> None:
        runtime.auth.revoke_one_time(reason="v59_ro_test")
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_system_locale"}],
            verify_after=False,
        )
        assert res["status"] != "read_only_mode"
        step0 = res["results"][0]
        sl = step0["system_locale_result"]
        assert sl["status"] in ("ok", "unavailable")
        if sl["status"] == "ok":
            assert len(sl["local_date"]) == 10
            assert len(sl["ui_language"]) >= 2

    asyncio.run(_run())


def test_fast_trace_report_and_audit_replay_sanitization_xss_parity() -> None:
    """Verifies encode-first `_encode_sanitized_json`, O(1) duration extraction & XSS escaping."""
    clean_obj = {"step": 1, "system_locale_result": {"ok": True, "elapsed_ms": 1.75}}
    assert _encode_sanitized_json(clean_obj) == _FAST_JSON_ENCODE(_sanitize_for_trace(clean_obj))
    assert _extract_step_duration_ms(clean_obj) == 1.75

    dirty_obj = {
        "step": 2,
        "image_base64": "AAAA" * 100,
        "raw_title": "Secret Bank Tab",
        "long_note": "X" * 2500,
        "xss": "<script>alert(1)&</script>",
    }
    encoded_dirty = _encode_sanitized_json(dirty_obj)
    assert encoded_dirty == _FAST_JSON_ENCODE(_sanitize_for_trace(dirty_obj))
    assert "image_base64" not in encoded_dirty
    assert "raw_title" not in encoded_dirty
    assert "[truncated 500 chars]" in encoded_dirty

    html_trace = render_trace_html(
        "xss-test",
        {"ok": True, "duration_ms": 5.0, "results": [dirty_obj]},
    )
    assert "<script>alert(1)" not in html_trace
    assert "&lt;script&gt;alert(1)&amp;&lt;/script&gt;" in html_trace

    html_audit = render_audit_replay_html(
        [
            {
                "timestamp": "2026-12-19T06:45:00",
                "event_type": "perform_actions",
                "tool": "desktop_perform_actions",
                "verdict": "allow<img src=x>",
                "auth_tier": "tier0_default_open",
                "ok": True,
                "duration_ms": 3.5,
                "details": {"image_base64": "BBBB", "msg": "a & b"},
            }
        ]
    )
    assert "<img src=x>" not in html_audit
    assert "image_base64" not in html_audit
    assert "&lt;img src=x&gt;" in html_audit

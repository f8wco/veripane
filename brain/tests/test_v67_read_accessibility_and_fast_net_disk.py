"""Unit tests for VeriPane v0.67.0 (Round 65 — 62 Zero-Coordinate Semantic Primitives!):
1. 62nd Zero-Coordinate Semantic Primitive: `kind: "read_accessibility_settings"`
   (Microsoft-signed `user32.dll` `SystemParametersInfoW` + `winreg`, sub-1ms, zero PII,
    read-only safe, Tier-3 & E-Stop shielded).
2. Accelerated `core_py/veripane_core_py/uia.py`:
   - Single-call TLS `GetIfTable` + `memoryview` `struct.unpack_from` `read_win32_network_state` (~1.92x)
   - Pre-bound DLL + TLS + lowest-set-bit `read_win32_disk_space` (~1.72x)
"""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadAccessibilitySettingsSpec,
    execute_read_accessibility_settings,
    parse_read_accessibility_settings_spec,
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
from veripane_core_py import uia


def _make_ipc(proc: str = "notepad.exe", title: str = "Untitled - Notepad", hwnd: int = 1001) -> Any:
    fg = ForegroundWindowInfo(hwnd=hwnd, pid=4242, process_name=proc, window_title=title)
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0) -> Any:
            return snap

    return _FakeIpc()


def test_parse_read_accessibility_settings_spec_validation() -> None:
    sp = parse_read_accessibility_settings_spec(
        {
            "kind": "read_accessibility_settings",
            "expect_screen_reader_active": False,
            "expect_high_contrast_active": False,
            "expect_sticky_keys_enabled": False,
            "expect_filter_keys_enabled": False,
            "expect_keyboard_assist_active": False,
            "expect_magnifier_running": False,
            "expect_min_text_scale_percent": 100,
            "expect_max_text_scale_percent": 150,
        }
    )
    assert isinstance(sp, ReadAccessibilitySettingsSpec)
    assert sp.expect_min_text_scale_percent == 100
    assert sp.expect_max_text_scale_percent == 150

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings", "dump_braille": True})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_accessibility_settings_spec(
            {"kind": "read_accessibility_settings", "expect_sticky_keys_enabled": 1}  # type: ignore[dict-item]
        )
    with pytest.raises(ValueError, match="integer in \\[100, 225\\]"):
        parse_read_accessibility_settings_spec(
            {"kind": "read_accessibility_settings", "expect_max_text_scale_percent": 90}
        )
    with pytest.raises(ValueError, match="expect_min_text_scale_percent"):
        parse_read_accessibility_settings_spec(
            {
                "kind": "read_accessibility_settings",
                "expect_min_text_scale_percent": 175,
                "expect_max_text_scale_percent": 125,
            }
        )


def test_execute_read_accessibility_settings_happy_assertions_and_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample_default = {
        "screen_reader_active": False,
        "high_contrast_active": False,
        "sticky_keys_enabled": False,
        "filter_keys_enabled": False,
        "toggle_keys_enabled": False,
        "mouse_keys_enabled": False,
        "keyboard_assist_active": False,
        "show_sounds_enabled": False,
        "reduced_motion": False,
        "caret_width_px": 1,
        "text_scale_percent": 100,
        "cursor_size_level": 1,
        "magnifier_running": False,
    }
    sample_assist = {
        "screen_reader_active": True,
        "high_contrast_active": True,
        "sticky_keys_enabled": True,
        "filter_keys_enabled": True,
        "toggle_keys_enabled": False,
        "mouse_keys_enabled": False,
        "keyboard_assist_active": True,
        "show_sounds_enabled": True,
        "reduced_motion": True,
        "caret_width_px": 4,
        "text_scale_percent": 150,
        "cursor_size_level": 5,
        "magnifier_running": True,
    }

    async def _run() -> None:
        # 1. Default desktop happy path
        out = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec(
                {
                    "kind": "read_accessibility_settings",
                    "expect_screen_reader_active": False,
                    "expect_high_contrast_active": False,
                    "expect_sticky_keys_enabled": False,
                    "expect_filter_keys_enabled": False,
                    "expect_keyboard_assist_active": False,
                    "expect_magnifier_running": False,
                    "expect_min_text_scale_percent": 100,
                    "expect_max_text_scale_percent": 125,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_accessibility_fn=lambda: sample_default,
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.text_scale_percent == 100
        pub = out.to_public_dict()
        for forbidden in ("username", "scheme_path", "screen_text", "password"):
            assert forbidden not in pub

        # 2. Accessibility active detection
        out_a = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec(
                {
                    "kind": "read_accessibility_settings",
                    "expect_screen_reader_active": True,
                    "expect_high_contrast_active": True,
                    "expect_sticky_keys_enabled": True,
                    "expect_filter_keys_enabled": True,
                    "expect_keyboard_assist_active": True,
                    "expect_magnifier_running": True,
                    "expect_min_text_scale_percent": 140,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_accessibility_fn=lambda: sample_assist,
        )
        assert out_a.ok is True
        assert out_a.caret_width_px == 4
        assert out_a.cursor_size_level == 5

        # 3. Tier-3 foreground hard block BEFORE native call!
        called = False

        def _should_not_call() -> dict[str, Any]:
            nonlocal called
            called = True
            return sample_default

        out_t3 = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings"}),
            ipc=_make_ipc(proc="1password.exe", title="1Password - Locked"),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_accessibility_fn=_should_not_call,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True
        assert called is False

        # 4. EMERGENCY_STOP hard block
        out_es = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_accessibility_fn=_should_not_call,
        )
        assert out_es.ok is False
        assert out_es.blocked_by_emergency_stop is True
        assert out_es.error_code == "emergency_stop_active"

        # 5. All assertion failure codes
        cases = [
            ({"expect_screen_reader_active": True}, "accessibility_screen_reader_mismatch"),
            ({"expect_high_contrast_active": True}, "accessibility_high_contrast_mismatch"),
            ({"expect_sticky_keys_enabled": True}, "accessibility_sticky_keys_mismatch"),
            ({"expect_filter_keys_enabled": True}, "accessibility_filter_keys_mismatch"),
            ({"expect_keyboard_assist_active": True}, "accessibility_keyboard_assist_mismatch"),
            ({"expect_magnifier_running": True}, "accessibility_magnifier_mismatch"),
            ({"expect_min_text_scale_percent": 125}, "accessibility_text_scale_below_min"),
        ]
        for extra, exp_code in cases:
            r = await execute_read_accessibility_settings(
                parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings", **extra}),
                ipc=_make_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_accessibility_fn=lambda: sample_default,
            )
            assert r.ok is False
            assert r.error_code == exp_code

        r_max = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec(
                {"kind": "read_accessibility_settings", "expect_max_text_scale_percent": 125}
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_accessibility_fn=lambda: sample_assist,
        )
        assert r_max.ok is False
        assert r_max.error_code == "accessibility_text_scale_above_max"

        # 6. Unavailable backend
        out_unav = await execute_read_accessibility_settings(
            parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_accessibility_fn=lambda: None,
        )
        assert out_unav.ok is False
        assert out_unav.status == "unavailable"
        assert out_unav.error_code == "accessibility_settings_unavailable"

    asyncio.run(_run())


def test_mcp_62_primitives_wiring_linter_and_trace_parity() -> None:
    assert len(_SEMANTIC_PARSERS) >= 62
    assert "read_accessibility_settings" in _SEMANTIC_PARSERS
    assert set(_MCP_SEMANTIC_PARSERS.keys()) == set(_SEMANTIC_PARSERS.keys())
    assert ReadAccessibilitySettingsSpec in _READ_ONLY_SPEC_TYPES
    assert ReadAccessibilitySettingsSpec in _SELF_GROUNDING_SPEC_TYPES
    assert _READ_ONLY_SPEC_TYPES.count(ReadAccessibilitySettingsSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadAccessibilitySettingsSpec) == 1
    assert "accessibility_settings_result" in _STEP_DURATION_KEYS

    titles = {
        item.get("title")
        for item in (_ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or [])
    }
    assert "ReadAccessibilitySettingsAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v67-accessibility-check",
            "actions": [
                {
                    "kind": "read_accessibility_settings",
                    "expect_min_text_scale_percent": 100,
                }
            ],
        }
    )
    assert lint["ok"] is True

    html_doc = render_trace_html(
        "v67-trace",
        {
            "ok": True,
            "status": "ok",
            "results": [
                {
                    "step": 1,
                    "action": {"kind": "read_accessibility_settings"},
                    "ok": True,
                    "message": "text_scale=100%, hc=False",
                    "accessibility_settings_result": {"ok": True, "text_scale_percent": 100, "elapsed_ms": 0.72},
                }
            ],
        },
    )
    assert "read_accessibility_settings" in html_doc
    assert "0.7 ms" in html_doc or "0.72" in html_doc


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only native network/disk/accessibility check")
def test_native_windows_fast_net_disk_and_accessibility_live() -> None:
    net = uia.read_win32_network_state()
    assert net is not None
    assert isinstance(net["active_interface_count"], int)
    assert isinstance(net["interface_types"], list)

    dsk = uia.read_win32_disk_space()
    assert dsk is not None
    assert dsk["drive_count"] >= 1
    assert all(d["drive"].endswith(":") for d in dsk["drives"])

    ac = uia.read_win32_accessibility_settings()
    assert ac is not None
    assert 100 <= ac["text_scale_percent"] <= 225
    assert 1 <= ac["cursor_size_level"] <= 15
    assert "password" not in json.dumps(ac).lower()

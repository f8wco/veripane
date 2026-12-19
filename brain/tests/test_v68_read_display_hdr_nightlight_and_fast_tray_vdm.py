"""Unit & integration tests for v0.68.0 (63rd primitive `read_display_hdr_and_nightlight` + fast tray/VDM)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadDisplayHdrAndNightlightSpec,
    execute_read_display_hdr_and_nightlight,
    parse_read_display_hdr_and_nightlight_spec,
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
from veripane_core_py.uia import _parse_night_light_blobs


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=4242, process_name="notepad.exe", window_title="Untitled - Notepad"
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> Any:
        from types import SimpleNamespace

        return SimpleNamespace(foreground=self._fg, elements=[])


def _make_cloudstore_blob(inner_after_cb: bytes) -> bytes:
    header = bytes([0x43, 0x42, 0x01, 0x00, 0x0A, 0x02, 0x01, 0x00, 0x2A, 0x06, 0xFD, 0xE8, 0x93, 0xD9, 0x06, 0x2A, 0x2B, 0x0E, 0x05])
    return header + b"CB\x01\x00" + inner_after_cb


def _encode_leb128_2(val: int) -> bytes:
    return bytes([(val & 0x7F) | 0x80, (val >> 7) & 0x7F])


def test_v68_spec_parsing_and_wiring_integrity() -> None:
    spec = parse_read_display_hdr_and_nightlight_spec({"kind": "read_display_hdr_and_nightlight"})
    assert spec == ReadDisplayHdrAndNightlightSpec(
        max_displays=16,
        expect_hdr_active=None,
        expect_hdr_supported=None,
        expect_night_light_active=None,
        expect_color_shift_active=None,
        expect_min_bits_per_channel=None,
    )

    spec2 = parse_read_display_hdr_and_nightlight_spec(
        {
            "kind": "read_display_hdr_and_nightlight",
            "max_displays": 4,
            "expect_hdr_active": False,
            "expect_hdr_supported": True,
            "expect_night_light_active": False,
            "expect_color_shift_active": False,
            "expect_min_bits_per_channel": 8,
        },
        index=2,
    )
    assert spec2.max_displays == 4
    assert spec2.expect_hdr_supported is True
    assert spec2.expect_min_bits_per_channel == 8

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_display_hdr_and_nightlight", "unknown_field": 1},
        {"kind": "read_display_hdr_and_nightlight", "max_displays": 0},
        {"kind": "read_display_hdr_and_nightlight", "max_displays": True},
        {"kind": "read_display_hdr_and_nightlight", "expect_hdr_active": "yes"},
        {"kind": "read_display_hdr_and_nightlight", "expect_min_bits_per_channel": 4},
        {"kind": "read_display_hdr_and_nightlight", "expect_min_bits_per_channel": 32},
    ):
        with pytest.raises(ValueError):
            parse_read_display_hdr_and_nightlight_spec(bad)

    assert "read_display_hdr_and_nightlight" in _MCP_SEMANTIC_PARSERS
    assert "read_display_hdr_and_nightlight" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 63
    assert _READ_ONLY_SPEC_TYPES.count(ReadDisplayHdrAndNightlightSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadDisplayHdrAndNightlightSpec) == 1
    assert "display_hdr_nightlight_result" in _STEP_DURATION_KEYS

    schema_items = _ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or []
    titles = [item.get("title") for item in schema_items if isinstance(item, dict)]
    assert "ReadDisplayHdrAndNightlightAction" in titles


def test_v68_night_light_cloudstore_blob_parser() -> None:
    # Real Windows 11 OFF blob & unscheduled settings blob
    off_state = _make_cloudstore_blob(b"\x00\x00\x00\x00")
    unsched_settings = _make_cloudstore_blob(b"\xca\x14\x0e\x15\x00\xca\x1e\x0e\x07\x00\xca\x32\x00\xca\x3c\x00")
    assert _parse_night_light_blobs(off_state, unsched_settings) == (False, False, None)

    # ON state + scheduled + 4800K LEB128 color temp
    on_state = _make_cloudstore_blob(b"\x10\x00\xd0\x0a\x02\xc6\x14")
    sched_4800 = _make_cloudstore_blob(b"\x02\x01\xca\x14\x0e\x15\x00\xcf\x28" + _encode_leb128_2(4800) + b"\x00")
    assert _parse_night_light_blobs(on_state, sched_4800) == (True, True, 4800)

    # Boundary Kelvin temperatures: 1200K (warmest) and 6500K (coolest)
    s_1200 = _make_cloudstore_blob(b"\xcf\x28" + _encode_leb128_2(1200))
    s_6500 = _make_cloudstore_blob(b"\xcf\x28" + _encode_leb128_2(6500))
    s_oob = _make_cloudstore_blob(b"\xcf\x28" + _encode_leb128_2(9000))
    assert _parse_night_light_blobs(off_state, s_1200)[2] == 1200
    assert _parse_night_light_blobs(off_state, s_6500)[2] == 6500
    assert _parse_night_light_blobs(off_state, s_oob)[2] is None

    # Corrupt / empty / None safety
    assert _parse_night_light_blobs(None, None) == (False, False, None)
    assert _parse_night_light_blobs(b"short", b"") == (False, False, None)


def test_v68_execute_assertions_and_security_redlines() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    sample = {
        "display_count": 1,
        "any_hdr_supported": True,
        "any_hdr_active": False,
        "any_wide_color_enforced": True,
        "max_bits_per_channel": 10,
        "night_light_active": True,
        "night_light_schedule_enabled": True,
        "night_light_color_temp_kelvin": 4200,
        "color_shift_active": True,
        "displays": [
            {
                "display_device": r"\\.\DISPLAY1",
                "output_technology": "hdmi",
                "refresh_rate_hz": 60.0,
                "advanced_color_supported": True,
                "advanced_color_enabled": False,
                "wide_color_enforced": True,
                "advanced_color_force_disabled": False,
                "color_encoding": "rgb",
                "bits_per_color_channel": 10,
                "sdr_white_level_nits": 80.0,
            }
        ],
    }

    async def _run() -> None:
        ipc = _DummyIpc()
        out_ok = await execute_read_display_hdr_and_nightlight(
            ReadDisplayHdrAndNightlightSpec(
                expect_hdr_active=False,
                expect_hdr_supported=True,
                expect_night_light_active=True,
                expect_color_shift_active=True,
                expect_min_bits_per_channel=8,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_hdr_fn=lambda max_displays=16: sample,
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert out_ok.color_shift_active is True
        assert out_ok.night_light_color_temp_kelvin == 4200
        pub = out_ok.to_public_dict()
        assert pub["display_count"] == 1
        assert pub["max_bits_per_channel"] == 10

        # Assertion mismatch coverage
        for spec_fail, exp_code in (
            (ReadDisplayHdrAndNightlightSpec(expect_hdr_active=True), "display_hdr_active_mismatch"),
            (ReadDisplayHdrAndNightlightSpec(expect_hdr_supported=False), "display_hdr_supported_mismatch"),
            (ReadDisplayHdrAndNightlightSpec(expect_night_light_active=False), "display_night_light_mismatch"),
            (ReadDisplayHdrAndNightlightSpec(expect_color_shift_active=False), "display_color_shift_mismatch"),
            (ReadDisplayHdrAndNightlightSpec(expect_min_bits_per_channel=12), "display_bits_per_channel_below_min"),
        ):
            out_f = await execute_read_display_hdr_and_nightlight(
                spec_fail,
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_hdr_fn=lambda max_displays=16: sample,
            )
            assert out_f.ok is False
            assert out_f.status == "assertion_failed"
            assert out_f.error_code == exp_code

        # Unavailable backend
        out_unav = await execute_read_display_hdr_and_nightlight(
            ReadDisplayHdrAndNightlightSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_hdr_fn=lambda max_displays=16: None,
        )
        assert out_unav.ok is False
        assert out_unav.status == "unavailable"
        assert out_unav.error_code == "display_hdr_nightlight_unavailable"

        # EMERGENCY_STOP hard block
        out_estop = await execute_read_display_hdr_and_nightlight(
            ReadDisplayHdrAndNightlightSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_hdr_fn=lambda max_displays=16: sample,
        )
        assert out_estop.ok is False
        assert out_estop.status == "blocked_by_emergency_stop"
        assert out_estop.blocked_by_emergency_stop is True

        # Tier-3 privacy hard block (password manager foreground)
        ipc_t3 = _DummyIpc(
            ForegroundWindowInfo(hwnd=999, pid=9999, process_name="KeePassXC.exe", window_title="Vault - KeePassXC")
        )
        out_t3 = await execute_read_display_hdr_and_nightlight(
            ReadDisplayHdrAndNightlightSpec(),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_hdr_fn=lambda max_displays=16: sample,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True

    asyncio.run(_run())


def test_v68_playbook_linter_trace_html_and_native_windows() -> None:
    report = validate_playbook_payload(
        {
            "version": "1.0",
            "name": "v68_hdr_check",
            "actions": [{"kind": "read_display_hdr_and_nightlight", "expect_min_bits_per_channel": 8}],
        }
    )
    assert report["ok"] is True
    assert report["errors"] == []

    html = render_trace_html(
        "v68_hdr_trace",
        {
            "ok": True,
            "mode": "dry_run",
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_display_hdr_and_nightlight"},
                    "display_hdr_nightlight_result": {
                        "ok": True,
                        "status": "ok",
                        "display_count": 1,
                        "any_hdr_active": False,
                        "night_light_active": False,
                        "color_shift_active": False,
                        "elapsed_ms": 0.42,
                    },
                }
            ],
        },
    )
    assert "0.42" in html or "read_display_hdr_and_nightlight" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import (
            read_win32_display_hdr_and_nightlight,
            read_win32_tray_icons,
            read_win32_virtual_desktop,
        )

        hdr = read_win32_display_hdr_and_nightlight()
        assert isinstance(hdr, dict)
        assert hdr["display_count"] >= 0
        assert isinstance(hdr["color_shift_active"], bool)
        for d in hdr["displays"]:
            assert "serial" not in d
            assert "edid" not in d

        vdm = read_win32_virtual_desktop()
        assert isinstance(vdm, dict)
        assert vdm["desktop_count"] >= 1
        assert isinstance(vdm["windows"], list)

        tray = read_win32_tray_icons()
        if tray is not None:
            assert tray["tray_hwnd"] > 0
            assert isinstance(tray["items"], list)

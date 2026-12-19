"""Unit tests for VeriPane v0.77.0 (Round 75):
- 72nd Zero-Coordinate Primitive: `read_wireless_and_bluetooth_radios`
- Fast uncached validation parity across all 11 optimized parsers in `window_manager.py` & `control_invoke.py`
"""

from __future__ import annotations

import asyncio
import json

import pytest

from veripane_brain.control_invoke import (
    parse_focus_control_spec,
    parse_invoke_control_spec,
    parse_scroll_control_spec,
    parse_select_list_item_spec,
    parse_set_value_spec,
)
from veripane_brain.control_state import (
    ReadWirelessAndBluetoothRadiosSpec,
    execute_read_wireless_and_bluetooth_radios,
    parse_read_wireless_and_bluetooth_radios_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from types import SimpleNamespace

from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.window_manager import (
    parse_close_window_spec,
    parse_focus_window_spec,
    parse_launch_app_spec,
    parse_read_monitors_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
)


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, *, max_elements: int = 0) -> Any:
        _ = max_elements
        return SimpleNamespace(
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1234, pid=42, process_name="notepad.exe", window_title="Notes"),
            elements=[],
        )


def test_parse_read_wireless_and_bluetooth_radios_spec_validation() -> None:
    s0 = parse_read_wireless_and_bluetooth_radios_spec({"kind": "read_wireless_and_bluetooth_radios"})
    assert isinstance(s0, ReadWirelessAndBluetoothRadiosSpec)
    assert s0.expect_not_airplane_mode is None
    assert s0.expect_wifi_connected is None
    assert s0.expect_bluetooth_present is None

    s1 = parse_read_wireless_and_bluetooth_radios_spec(
        {
            "kind": "read_wireless_and_bluetooth_radios",
            "expect_not_airplane_mode": True,
            "expect_wifi_connected": False,
            "expect_wifi_radio_on": False,
            "expect_bluetooth_present": True,
            "expect_bluetooth_connectable": True,
            "expect_wireless_ready": True,
        },
        index=2,
    )
    assert s1.expect_not_airplane_mode is True
    assert s1.expect_wifi_connected is False
    assert s1.expect_bluetooth_present is True
    assert s1.expect_bluetooth_connectable is True
    assert s1.expect_wireless_ready is True

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_wireless_and_bluetooth_radios_spec(
            {"kind": "read_wireless_and_bluetooth_radios", "ssid": "HomeWiFi"}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_wireless_and_bluetooth_radios_spec(
            {"kind": "read_wireless_and_bluetooth_radios", "expect_wifi_connected": "yes"}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_wireless_and_bluetooth_radios_spec(
            {"kind": "read_wireless_and_bluetooth_radios", "expect_not_airplane_mode": 1}
        )


def test_execute_read_wireless_and_bluetooth_radios_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_laptop = {
        "airplane_mode_enabled": False,
        "wifi_service_running": True,
        "wifi_adapter_count": 1,
        "wifi_connected_count": 1,
        "wifi_connected": True,
        "wifi_radio_on": True,
        "wifi_hardware_off": False,
        "wifi_software_off": False,
        "bluetooth_radio_present": True,
        "bluetooth_radio_count": 1,
        "bluetooth_connectable": True,
        "bluetooth_discoverable": False,
        "any_radio_present": True,
        "wireless_ready": True,
    }

    out = asyncio.run(
        execute_read_wireless_and_bluetooth_radios(
            parse_read_wireless_and_bluetooth_radios_spec(
                {
                    "kind": "read_wireless_and_bluetooth_radios",
                    "expect_not_airplane_mode": True,
                    "expect_wifi_connected": True,
                    "expect_wifi_radio_on": True,
                    "expect_bluetooth_present": True,
                    "expect_bluetooth_connectable": True,
                    "expect_wireless_ready": True,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_wireless_fn=lambda: fake_laptop,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["airplane_mode_enabled"] is False
    assert pub["wifi_connected"] is True
    assert pub["bluetooth_radio_present"] is True
    assert pub["wireless_ready"] is True
    pub_s = json.dumps(pub).lower()
    for pii_tok in ("ssid", "bssid", "mac_address", "device_name", "profile_name"):
        assert pii_tok not in pub_s

    # Assertion failure when Airplane Mode is ON
    fake_airplane = dict(fake_laptop, airplane_mode_enabled=True, wifi_connected=False, wifi_radio_on=False, wireless_ready=False)
    fail_out = asyncio.run(
        execute_read_wireless_and_bluetooth_radios(
            parse_read_wireless_and_bluetooth_radios_spec(
                {"kind": "read_wireless_and_bluetooth_radios", "expect_not_airplane_mode": True}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_wireless_fn=lambda: fake_airplane,
        )
    )
    assert fail_out.ok is False
    assert fail_out.status == "assertion_failed"
    assert fail_out.error_code == "airplane_mode_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_wireless_and_bluetooth_radios(
            ReadWirelessAndBluetoothRadiosSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_wireless_fn=lambda: fake_laptop,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard (e.g. KeePass foreground window)
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_wireless_and_bluetooth_radios(
            ReadWirelessAndBluetoothRadiosSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_wireless_fn=lambda: fake_laptop,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_wireless_radios_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_wireless_and_bluetooth_radios" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 72
    assert ReadWirelessAndBluetoothRadiosSpec in _READ_ONLY_SPEC_TYPES
    assert ReadWirelessAndBluetoothRadiosSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "wireless_radios_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_wireless_and_bluetooth_radios" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v77_wireless_radio_check",
            "actions": [
                {
                    "kind": "read_wireless_and_bluetooth_radios",
                    "expect_not_airplane_mode": True,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_11_window_manager_and_control_invoke_parsers_strict_parity() -> None:
    # window_manager.py 6 parsers
    fw = parse_focus_window_spec({"kind": "focus_window", "process_name": " notepad.exe "})
    assert fw.process_name == "notepad.exe" and fw.restore_minimized is True and fw.timeout_ms == 1500
    with pytest.raises(ValueError, match="unknown field"):
        parse_focus_window_spec({"kind": "focus_window", "process_name": "notepad.exe", "bogus": 1})
    with pytest.raises(ValueError, match="at least one"):
        parse_focus_window_spec({"kind": "focus_window"})

    la = parse_launch_app_spec({"kind": "launch_app", "app": " notepad "})
    assert la.app == "notepad" and la.args == () and la.reuse_existing is True and la.wait_ms == 5000
    la2 = parse_launch_app_spec({"kind": "launch_app", "app": "notepad", "args": ["a.txt"], "wait_ms": 2000})
    assert la2.args == ("a.txt",) and la2.wait_ms == 2000
    with pytest.raises(ValueError, match="wait_ms"):
        parse_launch_app_spec({"kind": "launch_app", "app": "notepad", "wait_ms": True})

    cw = parse_close_window_spec({"kind": "close_window", "title_contains": "Untitled", "allow_missing": True})
    assert cw.title_contains == "Untitled" and cw.allow_missing is True and cw.wait_ms == 2000
    with pytest.raises(ValueError, match="hwnd"):
        parse_close_window_spec({"kind": "close_window", "hwnd": True})

    wa = parse_window_arrange_spec({"kind": "window_arrange", "layout": "move_resize", "process_name": "notepad.exe", "rect_norm": [100, 100, 500, 500]})
    assert wa.rect_norm == (100, 100, 500, 500)
    with pytest.raises(ValueError, match="only valid"):
        parse_window_arrange_spec({"kind": "window_arrange", "layout": "snap_left", "process_name": "notepad.exe", "rect_norm": [0, 0, 500, 500]})

    rwl = parse_read_window_list_spec({"kind": "read_window_list"})
    assert rwl.max_windows == 40 and rwl.include_minimized is True
    with pytest.raises(ValueError, match="max_windows"):
        parse_read_window_list_spec({"kind": "read_window_list", "max_windows": 0})

    rm = parse_read_monitors_spec({"kind": "read_monitors", "primary_only": True})
    assert rm.include_cursor is True and rm.primary_only is True
    with pytest.raises(ValueError, match="boolean"):
        parse_read_monitors_spec({"kind": "read_monitors", "include_cursor": 1})

    # control_invoke.py 5 parsers
    ic = parse_invoke_control_spec({"kind": "invoke_control", "target": "Equals", "match_mode": "regex"})
    assert ic.compiled_regex is not None and ic.allow_pattern_fallback is True
    with pytest.raises(ValueError, match="at least one"):
        parse_invoke_control_spec({"kind": "invoke_control"})

    fc = parse_focus_control_spec({"kind": "focus_control", "automation_id": "SearchBox", "verify_focus": False})
    assert fc.automation_id == "SearchBox" and fc.verify_focus is False
    with pytest.raises(ValueError, match="index"):
        parse_focus_control_spec({"kind": "focus_control", "target": "OK", "index": True})

    sv = parse_set_value_spec({"kind": "set_value", "target": "URL", "value": "https://example.com"})
    assert sv.value == "https://example.com" and sv.verify_value is True
    with pytest.raises(ValueError, match="value"):
        parse_set_value_spec({"kind": "set_value", "target": "URL", "value": 123})

    sc = parse_scroll_control_spec({"kind": "scroll_control", "target": "Doc", "vertical_percent": 50.5})
    assert sc.vertical_percent == 50.5 and sc.direction == ""
    with pytest.raises(ValueError, match="not both"):
        parse_scroll_control_spec({"kind": "scroll_control", "vertical_percent": 10, "direction": "down"})

    sli = parse_select_list_item_spec({"kind": "select_list_item", "target": "Downloads", "mode": "ADD"})
    assert sli.mode == "add" and sli.scroll_into_view is True
    with pytest.raises(ValueError, match="mode"):
        parse_select_list_item_spec({"kind": "select_list_item", "target": "Downloads", "mode": "bad"})

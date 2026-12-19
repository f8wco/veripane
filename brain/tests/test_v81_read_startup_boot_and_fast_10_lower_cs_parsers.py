"""Unit tests for VeriPane v0.81.0 (Round 79 — 76 Primitives):
- 76th Zero-Coordinate Primitive: `read_startup_and_boot_performance`
- Strict validation parity across all 10 optimized lower `control_state.py` parsers
  (`read_process_list` through `read_notification_dnd`)
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.control_state import (
    ReadStartupAndBootPerformanceSpec,
    execute_read_startup_and_boot_performance,
    parse_read_disk_space_spec,
    parse_read_display_theme_spec,
    parse_read_input_devices_spec,
    parse_read_notification_dnd_spec,
    parse_read_power_profile_spec,
    parse_read_process_list_spec,
    parse_read_screen_orientation_spec,
    parse_read_startup_and_boot_performance_spec,
    parse_read_system_locale_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_zorder_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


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


def test_parse_read_startup_and_boot_performance_spec_validation() -> None:
    s0 = parse_read_startup_and_boot_performance_spec({"kind": "read_startup_and_boot_performance"})
    assert isinstance(s0, ReadStartupAndBootPerformanceSpec)
    assert s0.expect_boot_mode == ""
    assert s0.expect_firmware_type == ""
    assert s0.expect_fast_startup_enabled is None
    assert s0.expect_hibernation_enabled is None
    assert s0.expect_min_uptime_seconds is None
    assert s0.expect_ready_for_normal_automation is None

    s1 = parse_read_startup_and_boot_performance_spec(
        {
            "kind": "read_startup_and_boot_performance",
            "expect_boot_mode": "NORMAL",
            "expect_firmware_type": "UEFI",
            "expect_fast_startup_enabled": True,
            "expect_hibernation_enabled": True,
            "expect_min_uptime_seconds": 60,
            "expect_ready_for_normal_automation": True,
        },
        index=1,
    )
    assert s1.expect_boot_mode == "normal"
    assert s1.expect_firmware_type == "uefi"
    assert s1.expect_fast_startup_enabled is True
    assert s1.expect_hibernation_enabled is True
    assert s1.expect_min_uptime_seconds == 60
    assert s1.expect_ready_for_normal_automation is True

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_startup_and_boot_performance_spec(
            {"kind": "read_startup_and_boot_performance", "include_startup_apps": True}
        )
    with pytest.raises(ValueError, match="safe_mode"):
        parse_read_startup_and_boot_performance_spec(
            {"kind": "read_startup_and_boot_performance", "expect_boot_mode": "recovery"}
        )
    with pytest.raises(ValueError, match="uefi"):
        parse_read_startup_and_boot_performance_spec(
            {"kind": "read_startup_and_boot_performance", "expect_firmware_type": "coreboot"}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_startup_and_boot_performance_spec(
            {"kind": "read_startup_and_boot_performance", "expect_fast_startup_enabled": 1}
        )
    with pytest.raises(ValueError, match="315360000"):
        parse_read_startup_and_boot_performance_spec(
            {"kind": "read_startup_and_boot_performance", "expect_min_uptime_seconds": -1}
        )


def test_execute_read_startup_and_boot_performance_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_boot = {
        "boot_mode": "normal",
        "is_normal_boot": True,
        "firmware_type": "uefi",
        "secure_boot_enabled": False,
        "uptime_seconds": 614459,
        "uptime_hours": 170.68,
        "unbiased_active_seconds": 236018,
        "total_sleep_seconds": 378441,
        "last_boot_utc_iso": "2026-12-12T00:00:00Z",
        "has_slept_since_boot": True,
        "seconds_since_last_wake": 95302,
        "fast_startup_supported": True,
        "fast_startup_enabled": True,
        "hibernation_enabled": True,
        "modern_standby_supported": False,
        "sleep_states_supported": ["S3", "S4", "S5"],
        "ready_for_normal_automation": True,
    }

    out = asyncio.run(
        execute_read_startup_and_boot_performance(
            parse_read_startup_and_boot_performance_spec(
                {
                    "kind": "read_startup_and_boot_performance",
                    "expect_boot_mode": "normal",
                    "expect_firmware_type": "uefi",
                    "expect_fast_startup_enabled": True,
                    "expect_hibernation_enabled": True,
                    "expect_min_uptime_seconds": 60,
                    "expect_ready_for_normal_automation": True,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_boot_fn=lambda: fake_boot,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["boot_mode"] == "normal"
    assert pub["firmware_type"] == "uefi"
    assert pub["fast_startup_enabled"] is True
    assert pub["sleep_states_supported"] == ["S3", "S4", "S5"]
    pub_s = json.dumps(pub).lower()
    for forbidden in ("startup_apps", "runonce", "scheduled_task", "username", "c:\\users"):
        assert forbidden not in pub_s

    # Assertion failure: boot mode mismatch
    fail_bm = asyncio.run(
        execute_read_startup_and_boot_performance(
            parse_read_startup_and_boot_performance_spec(
                {"kind": "read_startup_and_boot_performance", "expect_boot_mode": "safe_mode"}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_boot_fn=lambda: fake_boot,
        )
    )
    assert fail_bm.ok is False
    assert fail_bm.status == "assertion_failed"
    assert fail_bm.error_code == "boot_mode_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_startup_and_boot_performance(
            ReadStartupAndBootPerformanceSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_boot_fn=lambda: fake_boot,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_startup_and_boot_performance(
            ReadStartupAndBootPerformanceSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_boot_fn=lambda: fake_boot,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_startup_boot_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_startup_and_boot_performance" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 76
    assert ReadStartupAndBootPerformanceSpec in _READ_ONLY_SPEC_TYPES
    assert ReadStartupAndBootPerformanceSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "startup_boot_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_startup_and_boot_performance" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v81_startup_boot_check",
            "actions": [
                {
                    "kind": "read_startup_and_boot_performance",
                    "expect_boot_mode": "normal",
                    "expect_ready_for_normal_automation": True,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_10_lower_control_state_parsers_strict_parity() -> None:
    pl = parse_read_process_list_spec(
        {"kind": "read_process_list", "name": "notepad", "top_by_memory": True, "max_items": 20}
    )
    assert pl.name == "notepad" and pl.top_by_memory is True and pl.include_memory is True and pl.max_items == 20
    with pytest.raises(ValueError, match="mutually exclusive"):
        parse_read_process_list_spec(
            {"kind": "read_process_list", "require_running": True, "expect_not_running": True}
        )

    ds = parse_read_disk_space_spec({"kind": "read_disk_space", "drive": "c:\\", "expect_min_free_gb": 10})
    assert ds.drive == "C:" and ds.expect_min_free_gb == 10.0
    with pytest.raises(ValueError, match="drive letter"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "drive": "CD"})

    dt = parse_read_display_theme_spec({"kind": "read_display_theme", "expect_apps_theme": "DARK", "expect_high_contrast": False})
    assert dt.expect_apps_theme == "dark" and dt.expect_high_contrast is False
    with pytest.raises(ValueError, match="dark"):
        parse_read_display_theme_spec({"kind": "read_display_theme", "expect_apps_theme": "neon"})

    sl = parse_read_system_locale_spec({"kind": "read_system_locale", "expect_is_24h_clock": True, "expect_utc_offset_minutes": 480})
    assert sl.expect_is_24h_clock is True and sl.expect_utc_offset_minutes == 480
    with pytest.raises(ValueError, match="840"):
        parse_read_system_locale_spec({"kind": "read_system_locale", "expect_utc_offset_minutes": 999})

    idv = parse_read_input_devices_spec({"kind": "read_input_devices", "expect_mouse_present": True, "expect_min_mice": 1})
    assert idv.expect_mouse_present is True and idv.expect_min_mice == 1
    with pytest.raises(ValueError, match="100"):
        parse_read_input_devices_spec({"kind": "read_input_devices", "expect_min_mice": -1})

    so = parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_orientation": "LANDSCAPE", "expect_orientation_degrees": 0})
    assert so.expect_orientation == "landscape" and so.expect_orientation_degrees == 0
    with pytest.raises(ValueError, match="cannot exceed"):
        parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_min_refresh_hz": 144, "expect_max_refresh_hz": 60})

    wz = parse_read_window_zorder_spec({"kind": "read_window_zorder", "at_x": 500, "at_y": 500, "expect_point_process": "notepad.exe"})
    assert wz.at_x == 500 and wz.at_y == 500 and wz.expect_point_process == "notepad.exe"
    with pytest.raises(ValueError, match="requires 'at_x' and 'at_y'"):
        parse_read_window_zorder_spec({"kind": "read_window_zorder", "expect_point_process": "notepad.exe"})

    pp = parse_read_power_profile_spec({"kind": "read_power_profile", "expect_power_plan": "BALANCED", "expect_ac_online": True})
    assert pp.expect_power_plan == "balanced" and pp.expect_ac_online is True
    with pytest.raises(ValueError, match="expect_power_plan"):
        parse_read_power_profile_spec({"kind": "read_power_profile", "expect_power_plan": "turbo"})

    vd = parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", "target_process": "notepad.exe", "expect_target_on_current_desktop": True})
    assert vd.target_process == "notepad.exe" and vd.expect_target_on_current_desktop is True
    with pytest.raises(ValueError, match="requires 'target_process'"):
        parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", "expect_target_on_current_desktop": True})

    nd = parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "expect_focus_assist_mode": "OFF", "expect_dnd_active": False})
    assert nd.expect_focus_assist_mode == "off" and nd.expect_dnd_active is False
    with pytest.raises(ValueError, match="expect_focus_assist_mode"):
        parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "expect_focus_assist_mode": "silent"})

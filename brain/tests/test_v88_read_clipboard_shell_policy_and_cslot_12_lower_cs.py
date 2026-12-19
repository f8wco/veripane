"""Tests for v0.88.0 (Round 86 — 83 Primitives):
- 83rd Zero-Coordinate Primitive: `read_windows_clipboard_and_shell_history_policy`
- C `member_descriptor.__set__` fast slot factories + 1-key fast-exit across the lower 12
  `control_state.py` parsers (`read_input_devices` through `read_default_apps`).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadAccessibilitySettingsSpec,
    ReadDefaultAppsSpec,
    ReadDisplayHdrAndNightlightSpec,
    ReadInputDevicesSpec,
    ReadNotificationDndSpec,
    ReadOsAndHardwareProfileSpec,
    ReadPowerProfileSpec,
    ReadPrinterStatusSpec,
    ReadScreenOrientationSpec,
    ReadVirtualDesktopSpec,
    ReadWindowZOrderSpec,
    ReadWindowsClipboardAndShellHistoryPolicySpec,
    ReadWindowsServicesSpec,
    execute_read_windows_clipboard_and_shell_history_policy,
    parse_read_accessibility_settings_spec,
    parse_read_default_apps_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_input_devices_spec,
    parse_read_notification_dnd_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_power_profile_spec,
    parse_read_printer_status_spec,
    parse_read_screen_orientation_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_zorder_spec,
    parse_read_windows_clipboard_and_shell_history_policy_spec,
    parse_read_windows_services_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


def test_parse_read_clipboard_shell_policy_and_cslot_12_lower_cs_parity() -> None:
    s_def = parse_read_windows_clipboard_and_shell_history_policy_spec(
        {"kind": "read_windows_clipboard_and_shell_history_policy"}
    )
    assert isinstance(s_def, ReadWindowsClipboardAndShellHistoryPolicySpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadWindowsClipboardAndShellHistoryPolicySpec.__dict__
    assert s_def == ReadWindowsClipboardAndShellHistoryPolicySpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_clipboard_cloud_isolated = True  # type: ignore[misc]

    s_full = parse_read_windows_clipboard_and_shell_history_policy_spec(
        {
            "kind": "read_windows_clipboard_and_shell_history_policy",
            "expect_clipboard_history_enabled": False,
            "expect_cloud_clipboard_enabled": False,
            "expect_clipboard_cloud_isolated": True,
            "expect_clipboard_local_ephemeral": True,
            "expect_recall_ai_analysis_disabled": False,
            "expect_recent_docs_tracking_enabled": True,
            "expect_activity_upload_policy_enabled": True,
        }
    )
    assert s_full == ReadWindowsClipboardAndShellHistoryPolicySpec(
        False, False, True, True, False, True, True
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_clipboard_and_shell_history_policy_spec(
            {"kind": "read_windows_clipboard_and_shell_history_policy", "bogus": 1}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_clipboard_and_shell_history_policy_spec(
            {
                "kind": "read_windows_clipboard_and_shell_history_policy",
                "expect_clipboard_cloud_isolated": "yes",
            }
        )

    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (parse_read_input_devices_spec, {"kind": "read_input_devices"}, ReadInputDevicesSpec()),
        (
            parse_read_input_devices_spec,
            {"kind": "read_input_devices", "expect_mouse_present": True, "expect_min_keyboards": 1},
            ReadInputDevicesSpec(True, None, None, 1, None),
        ),
        (parse_read_screen_orientation_spec, {"kind": "read_screen_orientation"}, ReadScreenOrientationSpec()),
        (
            parse_read_screen_orientation_spec,
            {"kind": "read_screen_orientation", "expect_orientation": "landscape", "max_monitors": 8},
            ReadScreenOrientationSpec("landscape", None, None, None, None, None, None, None, None, 8),
        ),
        (parse_read_window_zorder_spec, {"kind": "read_window_zorder"}, ReadWindowZOrderSpec()),
        (
            parse_read_window_zorder_spec,
            {"kind": "read_window_zorder", "target_process": "notepad.exe", "max_windows": 15},
            ReadWindowZOrderSpec("notepad.exe", "", None, None, 15, None, None, None, "", None),
        ),
        (parse_read_power_profile_spec, {"kind": "read_power_profile"}, ReadPowerProfileSpec()),
        (
            parse_read_power_profile_spec,
            {"kind": "read_power_profile", "expect_ac_online": True, "expect_min_uptime_seconds": 60},
            ReadPowerProfileSpec("", True, None, None, None, "", 60),
        ),
        (parse_read_virtual_desktop_spec, {"kind": "read_virtual_desktop"}, ReadVirtualDesktopSpec()),
        (
            parse_read_virtual_desktop_spec,
            {"kind": "read_virtual_desktop", "expect_min_desktop_count": 1, "expect_foreground_on_current_desktop": True},
            ReadVirtualDesktopSpec("", "", 1, None, None, None, True, None, None),
        ),
        (parse_read_notification_dnd_spec, {"kind": "read_notification_dnd"}, ReadNotificationDndSpec()),
        (
            parse_read_notification_dnd_spec,
            {"kind": "read_notification_dnd", "expect_dnd_active": False, "expect_toasts_enabled": True},
            ReadNotificationDndSpec("", "", None, False, None, None, True),
        ),
        (parse_read_printer_status_spec, {"kind": "read_printer_status"}, ReadPrinterStatusSpec()),
        (
            parse_read_printer_status_spec,
            {"kind": "read_printer_status", "max_printers": 10, "expect_no_errors": True},
            ReadPrinterStatusSpec("", 10, None, None, None, None, True, ""),
        ),
        (parse_read_accessibility_settings_spec, {"kind": "read_accessibility_settings"}, ReadAccessibilitySettingsSpec()),
        (
            parse_read_accessibility_settings_spec,
            {"kind": "read_accessibility_settings", "expect_high_contrast_active": False, "expect_min_text_scale_percent": 100},
            ReadAccessibilitySettingsSpec(None, False, None, None, None, None, None, 100),
        ),
        (parse_read_display_hdr_and_nightlight_spec, {"kind": "read_display_hdr_and_nightlight"}, ReadDisplayHdrAndNightlightSpec()),
        (
            parse_read_display_hdr_and_nightlight_spec,
            {"kind": "read_display_hdr_and_nightlight", "max_displays": 4, "expect_min_bits_per_channel": 8},
            ReadDisplayHdrAndNightlightSpec(4, None, None, None, None, 8),
        ),
        (parse_read_windows_services_spec, {"kind": "read_windows_services"}, ReadWindowsServicesSpec()),
        (
            parse_read_windows_services_spec,
            {"kind": "read_windows_services", "expect_audio_ready": True, "expect_firewall_running": True},
            ReadWindowsServicesSpec((), (), (), True, None, True),
        ),
        (parse_read_os_and_hardware_profile_spec, {"kind": "read_os_and_hardware_profile"}, ReadOsAndHardwareProfileSpec()),
        (
            parse_read_os_and_hardware_profile_spec,
            {"kind": "read_os_and_hardware_profile", "expect_os_family": "windows_11", "expect_min_logical_cpus": 4},
            ReadOsAndHardwareProfileSpec("windows_11", None, "", "", None, None, None, 4),
        ),
        (parse_read_default_apps_spec, {"kind": "read_default_apps"}, ReadDefaultAppsSpec()),
        (
            parse_read_default_apps_spec,
            {"kind": "read_default_apps", "targets": ["http"], "expect_browser_contains": "edge"},
            ReadDefaultAppsSpec(("http",), "edge", "", "", ()),
        ),
    ]
    for fn, raw, expected in parity_cases:
        got = fn(raw)
        assert type(got) is type(expected)
        assert dataclasses.is_dataclass(got)
        assert got == expected
        assert hash(got) == hash(expected)
        with pytest.raises(FrozenInstanceError):
            setattr(got, got.__slots__[0], None)

    assert len(_SEMANTIC_PARSERS) >= 83
    assert len(_MCP_SEMANTIC_PARSERS) >= 83
    lint = validate_playbook_payload(
        {
            "name": "v88-clipboard-shell-dlp",
            "actions": [
                {
                    "kind": "read_windows_clipboard_and_shell_history_policy",
                    "expect_clipboard_cloud_isolated": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_windows_clipboard_shell_policy_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "clipboard_history_enabled": False,
        "cloud_clipboard_enabled": False,
        "cloud_clipboard_auto_upload": False,
        "clipboard_history_policy_allowed": True,
        "cross_device_clipboard_policy_allowed": True,
        "clipboard_service_start_type": "automatic",
        "activity_feed_policy_enabled": True,
        "activity_publish_policy_enabled": True,
        "activity_upload_policy_enabled": True,
        "recall_ai_analysis_disabled_by_policy": False,
        "recent_docs_tracking_enabled": True,
        "recent_apps_tracking_enabled": True,
        "snipping_tool_disabled_by_policy": False,
        "tailored_experiences_enabled": False,
        "clipboard_cloud_isolated": True,
        "clipboard_local_ephemeral": True,
    }

    async def _run() -> None:
        out = await execute_read_windows_clipboard_and_shell_history_policy(
            parse_read_windows_clipboard_and_shell_history_policy_spec(
                {
                    "kind": "read_windows_clipboard_and_shell_history_policy",
                    "expect_clipboard_history_enabled": False,
                    "expect_cloud_clipboard_enabled": False,
                    "expect_clipboard_cloud_isolated": True,
                    "expect_clipboard_local_ephemeral": True,
                    "expect_recall_ai_analysis_disabled": False,
                    "expect_recent_docs_tracking_enabled": True,
                    "expect_activity_upload_policy_enabled": True,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_shell_policy_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["clipboard_cloud_isolated"] is True
        assert pub["clipboard_local_ephemeral"] is True
        assert pub["clipboard_service_start_type"] == "automatic"
        pub_s = json.dumps(pub).lower()
        for bad in ("c:\\users", "username", "accountid", "recentdocs", "clipboard_text", "password"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_clipboard_history_enabled": True}, "clipboard_history_mismatch"),
            ({"expect_cloud_clipboard_enabled": True}, "cloud_clipboard_mismatch"),
            ({"expect_clipboard_cloud_isolated": False}, "clipboard_cloud_isolated_mismatch"),
            ({"expect_clipboard_local_ephemeral": False}, "clipboard_local_ephemeral_mismatch"),
            ({"expect_recall_ai_analysis_disabled": True}, "recall_ai_policy_mismatch"),
            ({"expect_recent_docs_tracking_enabled": False}, "recent_docs_tracking_mismatch"),
            ({"expect_activity_upload_policy_enabled": False}, "activity_upload_policy_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_windows_clipboard_and_shell_history_policy(
                parse_read_windows_clipboard_and_shell_history_policy_spec(
                    {"kind": "read_windows_clipboard_and_shell_history_policy", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_clipboard_shell_policy_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_windows_clipboard_and_shell_history_policy(
            ReadWindowsClipboardAndShellHistoryPolicySpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_shell_policy_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "clipboard_shell_policy_unavailable"

    asyncio.run(_run())


def test_execute_read_windows_clipboard_shell_policy_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_windows_clipboard_and_shell_history_policy(
            ReadWindowsClipboardAndShellHistoryPolicySpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_clipboard_shell_policy_fn=_never_called,
        )
        assert es_out.ok is False
        assert es_out.status == "blocked_by_emergency_stop"
        assert es_out.blocked_by_emergency_stop is True
        assert called is False

        class _FakeIpc:
            async def request_uia(self, max_elements: int = 0) -> Any:
                _ = max_elements
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=999,
                        pid=4321,
                        process_name="KeePass.exe",
                        window_title="KeePass - Master Vault",
                    )
                )

        t3_out = await execute_read_windows_clipboard_and_shell_history_policy(
            ReadWindowsClipboardAndShellHistoryPolicySpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_shell_policy_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v88(tmp_path: Any) -> None:
    assert ReadWindowsClipboardAndShellHistoryPolicySpec in _READ_ONLY_SPEC_TYPES
    assert ReadWindowsClipboardAndShellHistoryPolicySpec in _SELF_GROUNDING_SPEC_TYPES
    assert "clipboard_shell_policy_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_windows_clipboard_and_shell_history_policy" in consts

    async def _run() -> None:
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
        try:
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_clipboard_and_shell_history_policy"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            cs = step0["clipboard_shell_policy_result"]
            assert cs["ok"] is True
            assert isinstance(cs["clipboard_cloud_isolated"], bool)
            assert isinstance(cs["clipboard_local_ephemeral"], bool)
            assert cs["clipboard_service_start_type"] in (
                "boot",
                "system",
                "automatic",
                "manual",
                "disabled",
                "unknown",
            )
        finally:
            await rt.shutdown()

    asyncio.run(_run())

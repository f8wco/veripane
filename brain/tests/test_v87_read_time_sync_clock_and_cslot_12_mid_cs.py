"""Tests for v0.87.0 (Round 85 — 82 Primitives):
- 82nd Zero-Coordinate Primitive: `read_windows_time_sync_and_clock_health`
- C `member_descriptor.__set__` fast slot factories across the mid 12 `control_state.py`
  parsers (`read_keyboard_state` through `read_system_locale`).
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
    ReadActiveMenuSpec,
    ReadAudioStateSpec,
    ReadClipboardMetaSpec,
    ReadDiskSpaceSpec,
    ReadDisplayThemeSpec,
    ReadKeyboardStateSpec,
    ReadNetworkStateSpec,
    ReadProcessListSpec,
    ReadSystemLocaleSpec,
    ReadSystemMetricsSpec,
    ReadTrayIconsSpec,
    ReadWindowStateSpec,
    ReadWindowsTimeSyncAndClockHealthSpec,
    execute_read_windows_time_sync_and_clock_health,
    parse_read_active_menu_spec,
    parse_read_audio_state_spec,
    parse_read_clipboard_meta_spec,
    parse_read_disk_space_spec,
    parse_read_display_theme_spec,
    parse_read_keyboard_state_spec,
    parse_read_network_state_spec,
    parse_read_process_list_spec,
    parse_read_system_locale_spec,
    parse_read_system_metrics_spec,
    parse_read_tray_icons_spec,
    parse_read_window_state_spec,
    parse_read_windows_time_sync_and_clock_health_spec,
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


def test_parse_read_time_sync_clock_and_cslot_12_mid_cs_parity() -> None:
    s_def = parse_read_windows_time_sync_and_clock_health_spec(
        {"kind": "read_windows_time_sync_and_clock_health"}
    )
    assert isinstance(s_def, ReadWindowsTimeSyncAndClockHealthSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadWindowsTimeSyncAndClockHealthSpec.__dict__
    assert s_def == ReadWindowsTimeSyncAndClockHealthSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_clock_healthy = True  # type: ignore[misc]

    s_full = parse_read_windows_time_sync_and_clock_health_spec(
        {
            "kind": "read_windows_time_sync_and_clock_health",
            "expect_time_sync_configured": True,
            "expect_time_sync_type": "ntp",
            "expect_w32time_running": False,
            "expect_auto_dst_enabled": True,
            "expect_rtc_is_utc": False,
            "expect_clock_healthy": True,
        }
    )
    assert s_full == ReadWindowsTimeSyncAndClockHealthSpec(True, "ntp", False, True, False, True)

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_time_sync_and_clock_health_spec(
            {"kind": "read_windows_time_sync_and_clock_health", "bogus": 1}
        )
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_windows_time_sync_and_clock_health_spec(
            {"kind": "read_windows_time_sync_and_clock_health", "expect_time_sync_type": "magic"}
        )

    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (parse_read_keyboard_state_spec, {"kind": "read_keyboard_state"}, ReadKeyboardStateSpec()),
        (
            parse_read_keyboard_state_spec,
            {"kind": "read_keyboard_state", "expect_caps_lock": False, "expect_no_modifiers_pressed": True},
            ReadKeyboardStateSpec(False, None, None, True, "", None),
        ),
        (parse_read_system_metrics_spec, {"kind": "read_system_metrics"}, ReadSystemMetricsSpec()),
        (
            parse_read_system_metrics_spec,
            {"kind": "read_system_metrics", "expect_unlocked": True, "expect_max_memory_load_pct": 90},
            ReadSystemMetricsSpec(True, None, 90, None, None),
        ),
        (parse_read_active_menu_spec, {"kind": "read_active_menu"}, ReadActiveMenuSpec()),
        (
            parse_read_active_menu_spec,
            {"kind": "read_active_menu", "require_open": True, "max_items": 40},
            ReadActiveMenuSpec(True, "", None, False, 40),
        ),
        (parse_read_window_state_spec, {"kind": "read_window_state"}, ReadWindowStateSpec()),
        (
            parse_read_window_state_spec,
            {"kind": "read_window_state", "process_name": "notepad.exe", "expect_not_hung": True},
            ReadWindowStateSpec(None, "notepad.exe", "", True, False, "", None, None, False),
        ),
        (parse_read_clipboard_meta_spec, {"kind": "read_clipboard_meta"}, ReadClipboardMetaSpec()),
        (
            parse_read_clipboard_meta_spec,
            {"kind": "read_clipboard_meta", "expect_non_empty": True, "max_files": 10},
            ReadClipboardMetaSpec(True, "", None, None, "", 10),
        ),
        (parse_read_audio_state_spec, {"kind": "read_audio_state"}, ReadAudioStateSpec()),
        (
            parse_read_audio_state_spec,
            {"kind": "read_audio_state", "include_capture": False, "expect_muted": False},
            ReadAudioStateSpec(False, 0.001, False, None, None, None, None, ""),
        ),
        (parse_read_tray_icons_spec, {"kind": "read_tray_icons"}, ReadTrayIconsSpec()),
        (
            parse_read_tray_icons_spec,
            {"kind": "read_tray_icons", "category": "system_tray", "max_items": 20},
            ReadTrayIconsSpec("system_tray", "", "contains", False, True, 20, False, "", None),
        ),
        (parse_read_network_state_spec, {"kind": "read_network_state"}, ReadNetworkStateSpec()),
        (
            parse_read_network_state_spec,
            {"kind": "read_network_state", "expect_online": True, "expect_min_interfaces": 1},
            ReadNetworkStateSpec(True, "", None, 1),
        ),
        (parse_read_process_list_spec, {"kind": "read_process_list"}, ReadProcessListSpec()),
        (
            parse_read_process_list_spec,
            {"kind": "read_process_list", "name": "explorer", "require_running": True, "max_items": 10},
            ReadProcessListSpec("explorer", "contains", False, False, 10, True, False, None, None, None),
        ),
        (parse_read_disk_space_spec, {"kind": "read_disk_space"}, ReadDiskSpaceSpec()),
        (
            parse_read_disk_space_spec,
            {"kind": "read_disk_space", "drive": "C", "expect_min_free_gb": 5.0},
            ReadDiskSpaceSpec("C:", False, False, False, 5.0, None, None),
        ),
        (parse_read_display_theme_spec, {"kind": "read_display_theme"}, ReadDisplayThemeSpec()),
        (
            parse_read_display_theme_spec,
            {"kind": "read_display_theme", "expect_apps_theme": "dark", "expect_high_contrast": False},
            ReadDisplayThemeSpec("dark", "", False, None, None, None),
        ),
        (parse_read_system_locale_spec, {"kind": "read_system_locale"}, ReadSystemLocaleSpec()),
        (
            parse_read_system_locale_spec,
            {"kind": "read_system_locale", "expect_ui_language_prefix": "zh", "expect_is_24h_clock": True},
            ReadSystemLocaleSpec("zh", "", True, "", None),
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

    assert len(_SEMANTIC_PARSERS) >= 82
    assert len(_MCP_SEMANTIC_PARSERS) >= 82
    lint = validate_playbook_payload(
        {
            "name": "v87-time-sync",
            "actions": [
                {
                    "kind": "read_windows_time_sync_and_clock_health",
                    "expect_clock_healthy": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_windows_time_sync_and_clock_health_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "w32time_service_state": "stopped",
        "w32time_start_type": "manual",
        "time_sync_type": "ntp",
        "ntp_client_enabled": True,
        "special_poll_interval_seconds": 16384,
        "time_adjustment_100ns": 156250,
        "time_increment_100ns": 156250,
        "time_increment_ms": 15.625,
        "time_adjustment_disabled": True,
        "clock_drift_ppm": 0.0,
        "auto_dst_enabled": True,
        "rtc_is_utc": False,
        "utc_offset_minutes": 540,
        "time_sync_configured": True,
        "clock_healthy": True,
    }

    async def _run() -> None:
        out = await execute_read_windows_time_sync_and_clock_health(
            parse_read_windows_time_sync_and_clock_health_spec(
                {
                    "kind": "read_windows_time_sync_and_clock_health",
                    "expect_time_sync_configured": True,
                    "expect_time_sync_type": "ntp",
                    "expect_w32time_running": False,
                    "expect_auto_dst_enabled": True,
                    "expect_rtc_is_utc": False,
                    "expect_clock_healthy": True,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_time_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["time_sync_type"] == "ntp"
        assert pub["utc_offset_minutes"] == 540
        assert pub["clock_healthy"] is True
        pub_s = json.dumps(pub).lower()
        for bad in ("time.windows.com", "ntpserver", "pool.ntp", "domain_controller", "username", "192.168."):
            assert bad not in pub_s

        mismatches = [
            ({"expect_time_sync_configured": False}, "time_sync_configured_mismatch"),
            ({"expect_time_sync_type": "nt5ds"}, "time_sync_type_mismatch"),
            ({"expect_w32time_running": True}, "w32time_running_mismatch"),
            ({"expect_auto_dst_enabled": False}, "auto_dst_mismatch"),
            ({"expect_rtc_is_utc": True}, "rtc_utc_mismatch"),
            ({"expect_clock_healthy": False}, "clock_healthy_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_windows_time_sync_and_clock_health(
                parse_read_windows_time_sync_and_clock_health_spec(
                    {"kind": "read_windows_time_sync_and_clock_health", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_time_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_windows_time_sync_and_clock_health(
            ReadWindowsTimeSyncAndClockHealthSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_time_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "time_sync_clock_unavailable"

    asyncio.run(_run())


def test_execute_read_windows_time_sync_and_clock_health_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_windows_time_sync_and_clock_health(
            ReadWindowsTimeSyncAndClockHealthSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_time_fn=_never_called,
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

        t3_out = await execute_read_windows_time_sync_and_clock_health(
            ReadWindowsTimeSyncAndClockHealthSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_time_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v87(tmp_path: Any) -> None:
    assert ReadWindowsTimeSyncAndClockHealthSpec in _READ_ONLY_SPEC_TYPES
    assert ReadWindowsTimeSyncAndClockHealthSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "time_sync_clock_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_windows_time_sync_and_clock_health" in consts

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
                actions=[{"kind": "read_windows_time_sync_and_clock_health"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            ts = step0["time_sync_clock_result"]
            assert ts["ok"] is True
            assert ts["time_sync_type"] in ("ntp", "nt5ds", "allsync", "nosync", "unknown")
            assert isinstance(ts["clock_healthy"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

"""Tests for v0.89.0 (Round 87 Milestone — 84 Primitives · 100% Action *Spec C-Slot Coverage):
- 84th Zero-Coordinate Primitive: `read_windows_filesystem_and_codepage_posture`
- C `member_descriptor.__set__` fast slot factories + 1-key fast-exit across the final 12
  `control_state.py` parsers (`read_media_and_camera_privacy` through
  `read_display_dpi_and_scaling_profile`), completing 100% C-slot factory coverage across
  ALL action `*Spec` dataclasses in the entire `veripane_brain` package!
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import pathlib
import re
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadCpuAndMemoryLoadSpec,
    ReadDisplayDpiAndScalingProfileSpec,
    ReadFontAndClearTypeSettingsSpec,
    ReadGpuAndGraphicsAdaptersSpec,
    ReadMediaAndCameraPrivacySpec,
    ReadSecurityAndDefenderPostureSpec,
    ReadSleepAndDisplayTimeoutsSpec,
    ReadStartupAndBootPerformanceSpec,
    ReadTaskbarAndShellSettingsSpec,
    ReadUsbAndStorageTopologySpec,
    ReadWindowsFilesystemAndCodepagePostureSpec,
    ReadWindowsSessionInfoSpec,
    ReadWirelessAndBluetoothRadiosSpec,
    execute_read_windows_filesystem_and_codepage_posture,
    parse_read_cpu_and_memory_load_spec,
    parse_read_display_dpi_and_scaling_profile_spec,
    parse_read_font_and_cleartype_settings_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_startup_and_boot_performance_spec,
    parse_read_taskbar_and_shell_settings_spec,
    parse_read_usb_and_storage_topology_spec,
    parse_read_windows_filesystem_and_codepage_posture_spec,
    parse_read_windows_session_info_spec,
    parse_read_wireless_and_bluetooth_radios_spec,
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


def test_parse_read_filesystem_codepage_and_100pct_cslot_action_specs_parity() -> None:
    s_def = parse_read_windows_filesystem_and_codepage_posture_spec(
        {"kind": "read_windows_filesystem_and_codepage_posture"}
    )
    assert isinstance(s_def, ReadWindowsFilesystemAndCodepagePostureSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadWindowsFilesystemAndCodepagePostureSpec.__dict__
    assert s_def == ReadWindowsFilesystemAndCodepagePostureSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_long_paths_enabled = True  # type: ignore[misc]

    s_full = parse_read_windows_filesystem_and_codepage_posture_spec(
        {
            "kind": "read_windows_filesystem_and_codepage_posture",
            "expect_utf8_system_beta": False,
            "expect_ansi_codepage": 936,
            "expect_long_paths_enabled": False,
            "expect_developer_mode_enabled": False,
            "expect_powershell_effective_policy": "remotesigned",
            "expect_default_terminal_mode": "system_default",
            "expect_dev_symlink_ready": False,
        }
    )
    assert s_full == ReadWindowsFilesystemAndCodepagePostureSpec(
        False, 936, False, False, "remotesigned", "system_default", False
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_filesystem_and_codepage_posture_spec(
            {"kind": "read_windows_filesystem_and_codepage_posture", "bogus": 1}
        )
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_windows_filesystem_and_codepage_posture_spec(
            {
                "kind": "read_windows_filesystem_and_codepage_posture",
                "expect_powershell_effective_policy": "yolo",
            }
        )
    with pytest.raises(ValueError, match="integer in"):
        parse_read_windows_filesystem_and_codepage_posture_spec(
            {
                "kind": "read_windows_filesystem_and_codepage_posture",
                "expect_ansi_codepage": 99999,
            }
        )

    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (parse_read_media_and_camera_privacy_spec, {"kind": "read_media_and_camera_privacy"}, ReadMediaAndCameraPrivacySpec()),
        (
            parse_read_media_and_camera_privacy_spec,
            {"kind": "read_media_and_camera_privacy", "expect_webcam_in_use": False, "expect_microphone_allowed": True},
            ReadMediaAndCameraPrivacySpec(False, None, None, None, True, None),
        ),
        (parse_read_sleep_and_display_timeouts_spec, {"kind": "read_sleep_and_display_timeouts"}, ReadSleepAndDisplayTimeoutsSpec()),
        (
            parse_read_sleep_and_display_timeouts_spec,
            {"kind": "read_sleep_and_display_timeouts", "expect_safe_for_unattended": True, "min_active_sleep_sec": 300},
            ReadSleepAndDisplayTimeoutsSpec(None, None, True, None, 300, None),
        ),
        (parse_read_gpu_and_graphics_adapters_spec, {"kind": "read_gpu_and_graphics_adapters"}, ReadGpuAndGraphicsAdaptersSpec()),
        (
            parse_read_gpu_and_graphics_adapters_spec,
            {"kind": "read_gpu_and_graphics_adapters", "include_software": False, "expect_hardware_gpu": True},
            ReadGpuAndGraphicsAdaptersSpec(False, True, None, None, "", None, None),
        ),
        (parse_read_security_and_defender_posture_spec, {"kind": "read_security_and_defender_posture"}, ReadSecurityAndDefenderPostureSpec()),
        (
            parse_read_security_and_defender_posture_spec,
            {"kind": "read_security_and_defender_posture", "expect_uac_enabled": True, "expect_not_elevated": True},
            ReadSecurityAndDefenderPostureSpec(True, True, None, None, None, "", None),
        ),
        (parse_read_windows_session_info_spec, {"kind": "read_windows_session_info"}, ReadWindowsSessionInfoSpec()),
        (
            parse_read_windows_session_info_spec,
            {"kind": "read_windows_session_info", "expect_console_session": True, "expect_unlocked": True},
            ReadWindowsSessionInfoSpec(True, None, True, None, ""),
        ),
        (parse_read_wireless_and_bluetooth_radios_spec, {"kind": "read_wireless_and_bluetooth_radios"}, ReadWirelessAndBluetoothRadiosSpec()),
        (
            parse_read_wireless_and_bluetooth_radios_spec,
            {"kind": "read_wireless_and_bluetooth_radios", "expect_not_airplane_mode": True, "expect_wireless_ready": True},
            ReadWirelessAndBluetoothRadiosSpec(True, None, None, None, None, True),
        ),
        (parse_read_font_and_cleartype_settings_spec, {"kind": "read_font_and_cleartype_settings"}, ReadFontAndClearTypeSettingsSpec()),
        (
            parse_read_font_and_cleartype_settings_spec,
            {"kind": "read_font_and_cleartype_settings", "expect_font_smoothing": True, "expect_min_ui_font_pt": 8.0},
            ReadFontAndClearTypeSettingsSpec(True, None, "", None, None, 8.0),
        ),
        (parse_read_taskbar_and_shell_settings_spec, {"kind": "read_taskbar_and_shell_settings"}, ReadTaskbarAndShellSettingsSpec()),
        (
            parse_read_taskbar_and_shell_settings_spec,
            {"kind": "read_taskbar_and_shell_settings", "expect_taskbar_edge": "bottom", "expect_auto_hide": False},
            ReadTaskbarAndShellSettingsSpec("bottom", False, "", None, None),
        ),
        (parse_read_cpu_and_memory_load_spec, {"kind": "read_cpu_and_memory_load"}, ReadCpuAndMemoryLoadSpec()),
        (
            parse_read_cpu_and_memory_load_spec,
            {"kind": "read_cpu_and_memory_load", "sample_window_ms": 0, "expect_max_memory_load_percent": 95},
            ReadCpuAndMemoryLoadSpec(0, None, 95, None, ""),
        ),
        (parse_read_startup_and_boot_performance_spec, {"kind": "read_startup_and_boot_performance"}, ReadStartupAndBootPerformanceSpec()),
        (
            parse_read_startup_and_boot_performance_spec,
            {"kind": "read_startup_and_boot_performance", "expect_boot_mode": "normal", "expect_ready_for_normal_automation": True},
            ReadStartupAndBootPerformanceSpec("normal", "", None, None, None, True),
        ),
        (parse_read_usb_and_storage_topology_spec, {"kind": "read_usb_and_storage_topology"}, ReadUsbAndStorageTopologySpec()),
        (
            parse_read_usb_and_storage_topology_spec,
            {"kind": "read_usb_and_storage_topology", "drive": "C", "expect_system_drive_ssd": True},
            ReadUsbAndStorageTopologySpec("C:", False, True, None, "", "", None),
        ),
        (parse_read_display_dpi_and_scaling_profile_spec, {"kind": "read_display_dpi_and_scaling_profile"}, ReadDisplayDpiAndScalingProfileSpec()),
        (
            parse_read_display_dpi_and_scaling_profile_spec,
            {"kind": "read_display_dpi_and_scaling_profile", "expect_per_monitor_v2": True, "expect_coordinate_mapping_safe": True},
            ReadDisplayDpiAndScalingProfileSpec(True, None, None, None, None, True),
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

    # Milestone invariant: 100% of ALL action *Spec dataclasses across veripane_brain have C-slot factories!
    brain_dir = pathlib.Path(__file__).resolve().parents[1] / "veripane_brain"
    missing_cslot: list[tuple[str, str]] = []
    action_spec_count = 0
    for py_path in sorted(brain_dir.glob("*.py")):
        if py_path.name == "nl_planner.py":
            continue
        txt = py_path.read_text(encoding="utf-8")
        for spec_name in re.findall(r"^class (\w+Spec):", txt, re.M):
            action_spec_count += 1
            after_cls = txt.split(f"class {spec_name}:", 1)[1][:1800]
            if ".__set__" not in after_cls:
                missing_cslot.append((py_path.name, spec_name))
    assert action_spec_count >= 85
    assert missing_cslot == []

    assert len(_SEMANTIC_PARSERS) >= 84
    assert len(_MCP_SEMANTIC_PARSERS) >= 84
    lint = validate_playbook_payload(
        {
            "name": "v89-fs-codepage",
            "actions": [
                {
                    "kind": "read_windows_filesystem_and_codepage_posture",
                    "expect_powershell_effective_policy": "remotesigned",
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_windows_filesystem_codepage_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "ansi_codepage": 936,
        "oem_codepage": 936,
        "utf8_system_beta_enabled": False,
        "long_paths_enabled": False,
        "ntfs_8dot3_mode": "per_volume",
        "ntfs_last_access_disabled": False,
        "symlink_local_to_local": True,
        "symlink_local_to_remote": True,
        "symlink_remote_to_local": False,
        "symlink_remote_to_remote": False,
        "developer_mode_enabled": False,
        "powershell_group_policy": "undefined",
        "powershell_machine_policy": "undefined",
        "powershell_user_policy": "remotesigned",
        "powershell_effective_policy": "remotesigned",
        "default_terminal_mode": "system_default",
        "dev_symlink_ready": False,
    }

    async def _run() -> None:
        out = await execute_read_windows_filesystem_and_codepage_posture(
            parse_read_windows_filesystem_and_codepage_posture_spec(
                {
                    "kind": "read_windows_filesystem_and_codepage_posture",
                    "expect_utf8_system_beta": False,
                    "expect_ansi_codepage": 936,
                    "expect_long_paths_enabled": False,
                    "expect_developer_mode_enabled": False,
                    "expect_powershell_effective_policy": "remotesigned",
                    "expect_default_terminal_mode": "system_default",
                    "expect_dev_symlink_ready": False,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_fs_codepage_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["ansi_codepage"] == 936
        assert pub["powershell_effective_policy"] == "remotesigned"
        assert pub["default_terminal_mode"] == "system_default"
        pub_s = json.dumps(pub).lower()
        for bad in ("c:\\users", "username", "2eaca947", "b23d10c0", "appdata", "systemroot"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_utf8_system_beta": True}, "utf8_system_beta_mismatch"),
            ({"expect_ansi_codepage": 65001}, "ansi_codepage_mismatch"),
            ({"expect_long_paths_enabled": True}, "long_paths_mismatch"),
            ({"expect_developer_mode_enabled": True}, "developer_mode_mismatch"),
            ({"expect_powershell_effective_policy": "bypass"}, "powershell_policy_mismatch"),
            ({"expect_default_terminal_mode": "windows_terminal"}, "default_terminal_mode_mismatch"),
            ({"expect_dev_symlink_ready": True}, "dev_symlink_ready_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_windows_filesystem_and_codepage_posture(
                parse_read_windows_filesystem_and_codepage_posture_spec(
                    {"kind": "read_windows_filesystem_and_codepage_posture", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_fs_codepage_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_windows_filesystem_and_codepage_posture(
            ReadWindowsFilesystemAndCodepagePostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_fs_codepage_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "filesystem_codepage_unavailable"

    asyncio.run(_run())


def test_execute_read_windows_filesystem_codepage_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_windows_filesystem_and_codepage_posture(
            ReadWindowsFilesystemAndCodepagePostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_fs_codepage_fn=_never_called,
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

        t3_out = await execute_read_windows_filesystem_and_codepage_posture(
            ReadWindowsFilesystemAndCodepagePostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_fs_codepage_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v89(tmp_path: Any) -> None:
    assert ReadWindowsFilesystemAndCodepagePostureSpec in _READ_ONLY_SPEC_TYPES
    assert ReadWindowsFilesystemAndCodepagePostureSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "filesystem_codepage_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_windows_filesystem_and_codepage_posture" in consts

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
                actions=[{"kind": "read_windows_filesystem_and_codepage_posture"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            fc = step0["filesystem_codepage_result"]
            assert fc["ok"] is True
            assert fc["ansi_codepage"] >= 1
            assert fc["oem_codepage"] >= 1
            assert fc["powershell_effective_policy"] in (
                "restricted",
                "allsigned",
                "remotesigned",
                "unrestricted",
                "bypass",
                "undefined",
            )
        finally:
            await rt.shutdown()

    asyncio.run(_run())

"""Unit & integration tests for v0.70.0 (65th primitive milestone `read_os_and_hardware_profile` + 4x TLS speedups)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadOsAndHardwareProfileSpec,
    execute_read_os_and_hardware_profile,
    parse_read_os_and_hardware_profile_spec,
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


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=4242, process_name="notepad.exe", window_title="Untitled - Notepad"
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> Any:
        return SimpleNamespace(foreground=self._fg, elements=[])


def test_v70_spec_parsing_and_65_primitive_wiring() -> None:
    sp = parse_read_os_and_hardware_profile_spec({"kind": "read_os_and_hardware_profile"})
    assert sp == ReadOsAndHardwareProfileSpec()

    sp2 = parse_read_os_and_hardware_profile_spec(
        {
            "kind": "read_os_and_hardware_profile",
            "expect_os_family": "Windows_11",
            "expect_min_os_build": 22000,
            "expect_architecture": "X64",
            "expect_smart_app_control_state": "Enforced",
            "expect_reboot_pending": False,
            "expect_safe_mode_boot": False,
            "expect_min_ram_gib": 16,
            "expect_min_logical_cpus": 8,
        }
    )
    assert sp2.expect_os_family == "windows_11"
    assert sp2.expect_architecture == "x64"
    assert sp2.expect_smart_app_control_state == "enforced"
    assert sp2.expect_min_ram_gib == 16.0

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_os_and_hardware_profile", "extra": 1},
        {"kind": "read_os_and_hardware_profile", "expect_os_family": "macos"},
        {"kind": "read_os_and_hardware_profile", "expect_architecture": "mips"},
        {"kind": "read_os_and_hardware_profile", "expect_smart_app_control_state": "disabled"},
        {"kind": "read_os_and_hardware_profile", "expect_min_os_build": 500},
        {"kind": "read_os_and_hardware_profile", "expect_min_os_build": True},
        {"kind": "read_os_and_hardware_profile", "expect_min_ram_gib": 0},
        {"kind": "read_os_and_hardware_profile", "expect_min_logical_cpus": 0},
        {"kind": "read_os_and_hardware_profile", "expect_reboot_pending": "yes"},
    ):
        with pytest.raises(ValueError):
            parse_read_os_and_hardware_profile_spec(bad)

    assert "read_os_and_hardware_profile" in _MCP_SEMANTIC_PARSERS
    assert "read_os_and_hardware_profile" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 65
    assert _READ_ONLY_SPEC_TYPES.count(ReadOsAndHardwareProfileSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadOsAndHardwareProfileSpec) == 1
    assert "os_hardware_profile_result" in _STEP_DURATION_KEYS

    schema_items = _ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or []
    titles = [item.get("title") for item in schema_items if isinstance(item, dict)]
    assert "ReadOsAndHardwareProfileAction" in titles


def test_v70_execute_assertions_and_security_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    sample = {
        "os_family": "windows_11",
        "os_version": "10.0.26300.10248",
        "os_major": 10,
        "os_minor": 0,
        "os_build": 26300,
        "os_ubr": 10248,
        "os_display_version": "26H2",
        "architecture": "x64",
        "logical_cpu_count": 20,
        "total_ram_gib": 32.0,
        "firmware_type": "uefi",
        "boot_mode": "normal",
        "safe_mode_boot": False,
        "virtualization_firmware_enabled": True,
        "smart_app_control_state": "enforced",
        "smart_app_control_enforced": True,
        "reboot_pending": True,
        "windows_update_reboot_required": True,
        "cbs_reboot_pending": False,
    }

    async def _run() -> None:
        ipc = _DummyIpc()
        out_ok = await execute_read_os_and_hardware_profile(
            ReadOsAndHardwareProfileSpec(
                expect_os_family="windows_11",
                expect_min_os_build=22000,
                expect_architecture="x64",
                expect_smart_app_control_state="enforced",
                expect_reboot_pending=True,
                expect_safe_mode_boot=False,
                expect_min_ram_gib=16.0,
                expect_min_logical_cpus=8,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_oshw_fn=lambda: sample,
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert out_ok.smart_app_control_enforced is True
        assert out_ok.reboot_pending is True

        for spec_fail, exp_code in (
            (ReadOsAndHardwareProfileSpec(expect_os_family="windows_10"), "os_family_mismatch"),
            (ReadOsAndHardwareProfileSpec(expect_min_os_build=30000), "os_build_below_min"),
            (ReadOsAndHardwareProfileSpec(expect_architecture="arm64"), "os_architecture_mismatch"),
            (ReadOsAndHardwareProfileSpec(expect_smart_app_control_state="off"), "smart_app_control_state_mismatch"),
            (ReadOsAndHardwareProfileSpec(expect_reboot_pending=False), "reboot_pending_mismatch"),
            (ReadOsAndHardwareProfileSpec(expect_safe_mode_boot=True), "safe_mode_boot_mismatch"),
            (ReadOsAndHardwareProfileSpec(expect_min_ram_gib=64.0), "ram_below_min"),
            (ReadOsAndHardwareProfileSpec(expect_min_logical_cpus=32), "logical_cpus_below_min"),
        ):
            out_f = await execute_read_os_and_hardware_profile(
                spec_fail,
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_oshw_fn=lambda: sample,
            )
            assert out_f.ok is False
            assert out_f.status == "assertion_failed"
            assert out_f.error_code == exp_code

        out_unav = await execute_read_os_and_hardware_profile(
            ReadOsAndHardwareProfileSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_oshw_fn=lambda: None,
        )
        assert out_unav.ok is False
        assert out_unav.error_code == "os_hardware_profile_unavailable"

        out_estop = await execute_read_os_and_hardware_profile(
            ReadOsAndHardwareProfileSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_oshw_fn=lambda: sample,
        )
        assert out_estop.ok is False
        assert out_estop.status == "blocked_by_emergency_stop"

        ipc_t3 = _DummyIpc(
            ForegroundWindowInfo(hwnd=999, pid=9999, process_name="KeePassXC.exe", window_title="Vault - KeePassXC")
        )
        out_t3 = await execute_read_os_and_hardware_profile(
            ReadOsAndHardwareProfileSpec(),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_oshw_fn=lambda: sample,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True

    asyncio.run(_run())


def test_v70_playbook_linter_trace_and_native_zero_pii() -> None:
    report = validate_playbook_payload(
        {
            "version": "1.0",
            "name": "v70_os_hw_check",
            "actions": [
                {
                    "kind": "read_os_and_hardware_profile",
                    "expect_min_logical_cpus": 2,
                    "expect_safe_mode_boot": False,
                }
            ],
        }
    )
    assert report["ok"] is True
    assert report["errors"] == []

    html = render_trace_html(
        "v70_oshw_trace",
        {
            "ok": True,
            "mode": "dry_run",
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_os_and_hardware_profile"},
                    "os_hardware_profile_result": {
                        "ok": True,
                        "status": "ok",
                        "os_family": "windows_11",
                        "os_build": 26300,
                        "smart_app_control_state": "enforced",
                        "elapsed_ms": 0.65,
                    },
                }
            ],
        },
    )
    assert "0.65" in html or "read_os_and_hardware_profile" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_os_and_hardware_profile

        hw = read_win32_os_and_hardware_profile()
        assert isinstance(hw, dict)
        assert hw["os_major"] >= 10
        assert hw["logical_cpu_count"] >= 1
        assert hw["total_ram_gib"] > 0.0
        txt = json.dumps(hw).lower()
        for forbidden in ("hostname", "computername", "username", "serial", "product_key", "mac_address", "sid"):
            assert forbidden not in txt


def test_v70_fast_tls_4_telemetry_repeat_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_core_py.uia import (
        read_win32_accessibility_settings,
        read_win32_display_theme,
        read_win32_power_profile,
        read_win32_system_metrics,
    )

    for fn, keys in (
        (read_win32_system_metrics, ("monitor_count", "primary_dpi", "desktop_name")),
        (read_win32_display_theme, ("apps_theme", "system_theme", "high_contrast_enabled")),
        (read_win32_power_profile, ("power_plan", "ac_line_status", "platform_role")),
        (read_win32_accessibility_settings, ("text_scale_percent", "high_contrast_active", "sticky_keys_enabled")),
    ):
        r1 = fn()
        r2 = fn()
        assert isinstance(r1, dict) and isinstance(r2, dict)
        for k in keys:
            assert r1[k] == r2[k]

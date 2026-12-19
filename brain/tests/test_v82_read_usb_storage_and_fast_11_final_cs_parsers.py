"""Unit tests for VeriPane v0.82.0 (Round 80 — 77 Primitives · 100% Slotted control_state Parsers):
- 77th Zero-Coordinate Primitive: `read_usb_and_storage_topology`
- Strict validation parity across all 11 final optimized `control_state.py` parsers
  (`read_printer_status` through `read_windows_session_info`) + 100% `__slots__` check
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from types import SimpleNamespace
from typing import Any

import pytest

import veripane_brain.control_state as cs_mod
from veripane_brain.control_state import (
    ReadUsbAndStorageTopologySpec,
    execute_read_usb_and_storage_topology,
    parse_read_accessibility_settings_spec,
    parse_read_default_apps_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_printer_status_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_usb_and_storage_topology_spec,
    parse_read_windows_services_spec,
    parse_read_windows_session_info_spec,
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


def test_parse_read_usb_and_storage_topology_spec_validation() -> None:
    s0 = parse_read_usb_and_storage_topology_spec({"kind": "read_usb_and_storage_topology"})
    assert isinstance(s0, ReadUsbAndStorageTopologySpec)
    assert s0.drive == ""
    assert s0.include_network is False
    assert s0.expect_system_drive_ssd is None
    assert s0.expect_has_removable_usb is None
    assert s0.expect_filesystem == ""
    assert s0.expect_bus_type == ""
    assert s0.expect_min_fixed_drives is None

    s1 = parse_read_usb_and_storage_topology_spec(
        {
            "kind": "read_usb_and_storage_topology",
            "drive": "c:\\",
            "include_network": True,
            "expect_system_drive_ssd": True,
            "expect_has_removable_usb": False,
            "expect_filesystem": "NTFS",
            "expect_bus_type": "NVME",
            "expect_min_fixed_drives": 1,
        },
        index=1,
    )
    assert s1.drive == "C:"
    assert s1.include_network is True
    assert s1.expect_system_drive_ssd is True
    assert s1.expect_has_removable_usb is False
    assert s1.expect_filesystem == "ntfs"
    assert s1.expect_bus_type == "nvme"
    assert s1.expect_min_fixed_drives == 1

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_usb_and_storage_topology_spec(
            {"kind": "read_usb_and_storage_topology", "include_serials": True}
        )
    with pytest.raises(ValueError, match="single drive letter"):
        parse_read_usb_and_storage_topology_spec({"kind": "read_usb_and_storage_topology", "drive": "CD"})
    with pytest.raises(ValueError, match="ntfs"):
        parse_read_usb_and_storage_topology_spec(
            {"kind": "read_usb_and_storage_topology", "expect_filesystem": "ext4"}
        )
    with pytest.raises(ValueError, match="nvme"):
        parse_read_usb_and_storage_topology_spec(
            {"kind": "read_usb_and_storage_topology", "expect_bus_type": "floppy"}
        )
    with pytest.raises(ValueError, match="26"):
        parse_read_usb_and_storage_topology_spec(
            {"kind": "read_usb_and_storage_topology", "expect_min_fixed_drives": 99}
        )


def test_execute_read_usb_and_storage_topology_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_topo = {
        "volume_count": 3,
        "fixed_count": 3,
        "removable_count": 0,
        "network_count": 0,
        "ssd_count": 1,
        "hdd_count": 2,
        "nvme_count": 1,
        "usb_storage_count": 0,
        "system_drive": "C:",
        "system_drive_media": "ssd",
        "system_drive_bus": "nvme",
        "system_drive_filesystem": "NTFS",
        "has_removable_usb_drive": False,
        "volumes": [
            {
                "drive": "C:",
                "drive_type": "fixed",
                "filesystem": "NTFS",
                "read_only": False,
                "media_type": "ssd",
                "bus_type": "nvme",
                "removable_media": False,
            },
            {
                "drive": "D:",
                "drive_type": "fixed",
                "filesystem": "NTFS",
                "read_only": False,
                "media_type": "hdd",
                "bus_type": "sata",
                "removable_media": False,
            },
        ],
    }

    out = asyncio.run(
        execute_read_usb_and_storage_topology(
            parse_read_usb_and_storage_topology_spec(
                {
                    "kind": "read_usb_and_storage_topology",
                    "expect_system_drive_ssd": True,
                    "expect_has_removable_usb": False,
                    "expect_filesystem": "ntfs",
                    "expect_bus_type": "nvme",
                    "expect_min_fixed_drives": 2,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_storage_fn=lambda _d, _n: fake_topo,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["system_drive"] == "C:"
    assert pub["system_drive_media"] == "ssd"
    assert pub["system_drive_bus"] == "nvme"
    pub_s = json.dumps(pub).lower()
    for forbidden in ("volume_label", "serial_number", "vendor_id", "product_id", "unc_path", "c:\\users"):
        assert forbidden not in pub_s

    # Assertion failure: bus type mismatch
    fail_bus = asyncio.run(
        execute_read_usb_and_storage_topology(
            parse_read_usb_and_storage_topology_spec(
                {"kind": "read_usb_and_storage_topology", "expect_bus_type": "usb"}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_storage_fn=lambda _d, _n: fake_topo,
        )
    )
    assert fail_bus.ok is False
    assert fail_bus.status == "assertion_failed"
    assert fail_bus.error_code == "storage_bus_type_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_usb_and_storage_topology(
            ReadUsbAndStorageTopologySpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_storage_fn=lambda _d, _n: fake_topo,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_usb_and_storage_topology(
            ReadUsbAndStorageTopologySpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_storage_fn=lambda _d, _n: fake_topo,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_usb_storage_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_usb_and_storage_topology" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 77
    assert ReadUsbAndStorageTopologySpec in _READ_ONLY_SPEC_TYPES
    assert ReadUsbAndStorageTopologySpec in _SELF_GROUNDING_SPEC_TYPES
    assert "storage_topology_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_usb_and_storage_topology" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v82_storage_topology_check",
            "actions": [
                {
                    "kind": "read_usb_and_storage_topology",
                    "expect_filesystem": "ntfs",
                    "expect_min_fixed_drives": 1,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_11_final_control_state_parsers_strict_parity_and_100pct_slotted() -> None:
    # Verify 100% of ALL *Spec dataclasses in control_state.py now use slots=True!
    cs_specs = [
        v
        for k, v in vars(cs_mod).items()
        if isinstance(v, type) and k.endswith("Spec") and dataclasses.is_dataclass(v) and v.__module__ == cs_mod.__name__
    ]
    assert len(cs_specs) >= 47
    for cls in cs_specs:
        assert hasattr(cls, "__slots__"), f"{cls.__name__} missing slots=True"

    ps = parse_read_printer_status_spec({"kind": "read_printer_status", "max_printers": 10, "expect_no_errors": True})
    assert ps.max_printers == 10 and ps.expect_no_errors is True
    with pytest.raises(ValueError, match="max_printers"):
        parse_read_printer_status_spec({"kind": "read_printer_status", "max_printers": 99})

    ac = parse_read_accessibility_settings_spec(
        {"kind": "read_accessibility_settings", "expect_min_text_scale_percent": 100, "expect_max_text_scale_percent": 150}
    )
    assert ac.expect_min_text_scale_percent == 100 and ac.expect_max_text_scale_percent == 150
    with pytest.raises(ValueError, match="expect_min_text_scale_percent"):
        parse_read_accessibility_settings_spec(
            {"kind": "read_accessibility_settings", "expect_min_text_scale_percent": 200, "expect_max_text_scale_percent": 125}
        )

    hd = parse_read_display_hdr_and_nightlight_spec(
        {"kind": "read_display_hdr_and_nightlight", "max_displays": 4, "expect_min_bits_per_channel": 8}
    )
    assert hd.max_displays == 4 and hd.expect_min_bits_per_channel == 8
    with pytest.raises(ValueError, match="16"):
        parse_read_display_hdr_and_nightlight_spec(
            {"kind": "read_display_hdr_and_nightlight", "expect_min_bits_per_channel": 4}
        )

    ws = parse_read_windows_services_spec(
        {"kind": "read_windows_services", "services": ["Spooler", "audiosrv"], "expect_running": ["Audiosrv"]}
    )
    assert ws.services == ("Spooler", "Audiosrv") and ws.expect_running == ("Audiosrv",)
    with pytest.raises(ValueError, match="both"):
        parse_read_windows_services_spec(
            {"kind": "read_windows_services", "expect_running": ["Spooler"], "expect_stopped": ["spooler"]}
        )

    oh = parse_read_os_and_hardware_profile_spec(
        {"kind": "read_os_and_hardware_profile", "expect_os_family": "WINDOWS_11", "expect_min_ram_gib": 8}
    )
    assert oh.expect_os_family == "windows_11" and oh.expect_min_ram_gib == 8.0
    with pytest.raises(ValueError, match="expect_os_family"):
        parse_read_os_and_hardware_profile_spec({"kind": "read_os_and_hardware_profile", "expect_os_family": "linux"})

    da = parse_read_default_apps_spec(
        {"kind": "read_default_apps", "targets": ["HTTP", ".txt"], "expect_browser_contains": "Edge"}
    )
    assert da.targets == ("http", ".txt") and da.expect_browser_contains == "Edge"
    with pytest.raises(ValueError, match="curated"):
        parse_read_default_apps_spec({"kind": "read_default_apps", "targets": [".exe"]})

    mp = parse_read_media_and_camera_privacy_spec(
        {"kind": "read_media_and_camera_privacy", "expect_webcam_in_use": False}
    )
    assert mp.expect_webcam_in_use is False
    with pytest.raises(ValueError, match="boolean"):
        parse_read_media_and_camera_privacy_spec({"kind": "read_media_and_camera_privacy", "expect_webcam_in_use": 0})

    st = parse_read_sleep_and_display_timeouts_spec(
        {"kind": "read_sleep_and_display_timeouts", "min_active_sleep_sec": 300}
    )
    assert st.min_active_sleep_sec == 300
    with pytest.raises(ValueError, match="604800"):
        parse_read_sleep_and_display_timeouts_spec(
            {"kind": "read_sleep_and_display_timeouts", "min_active_sleep_sec": -5}
        )

    gp = parse_read_gpu_and_graphics_adapters_spec(
        {"kind": "read_gpu_and_graphics_adapters", "expect_vendor": "NVIDIA", "min_vram_gb": 4}
    )
    assert gp.expect_vendor == "nvidia" and gp.min_vram_gb == 4.0
    with pytest.raises(ValueError, match="expect_vendor"):
        parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters", "expect_vendor": "3dfx"})

    sp = parse_read_security_and_defender_posture_spec(
        {"kind": "read_security_and_defender_posture", "expect_smart_app_control_state": "ENFORCED"}
    )
    assert sp.expect_smart_app_control_state == "enforced"
    with pytest.raises(ValueError, match="enforced"):
        parse_read_security_and_defender_posture_spec(
            {"kind": "read_security_and_defender_posture", "expect_smart_app_control_state": "bypassed"}
        )

    si = parse_read_windows_session_info_spec(
        {"kind": "read_windows_session_info", "expect_connect_state": "ACTIVE", "expect_console_session": True}
    )
    assert si.expect_connect_state == "active" and si.expect_console_session is True
    with pytest.raises(ValueError, match="expect_connect_state"):
        parse_read_windows_session_info_spec(
            {"kind": "read_windows_session_info", "expect_connect_state": "hibernated"}
        )

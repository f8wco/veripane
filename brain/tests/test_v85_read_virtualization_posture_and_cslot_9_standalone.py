"""Tests for v0.85.0 (Round 83 — 80-Primitive Milestone!):
- 80th Zero-Coordinate Primitive: `read_virtualization_and_sandbox_posture`
- C `member_descriptor.__set__` fast slot factories across ALL 9 standalone semantic action
  modules (`form_filler`, `menu_bar`, `tree_control`, `slider_control`, `tab_control`,
  `context_menu`, `file_dialog`, `clipboard_ops`, `table_reader` — 10 Spec classes total!).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.clipboard_ops import ClipboardOpsSpec, parse_clipboard_ops_spec
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.context_menu import ContextMenuSpec, parse_context_menu_spec
from veripane_brain.control_state import (
    ReadVirtualizationAndSandboxPostureSpec,
    execute_read_virtualization_and_sandbox_posture,
    parse_read_virtualization_and_sandbox_posture_spec,
)
from veripane_brain.file_dialog import FileDialogSpec, parse_file_dialog_spec
from veripane_brain.form_filler import FillFormSpec, FormFieldSpec, parse_fill_form_spec
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
    VeriPanePluginRuntime,
)
from veripane_brain.menu_bar import MenuBarSpec, parse_menu_bar_spec
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.slider_control import SetSliderSpec, parse_set_slider_spec
from veripane_brain.tab_control import SelectTabSpec, parse_select_tab_spec
from veripane_brain.table_reader import ReadTableSpec, parse_read_table_spec
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.tree_control import ExpandTreeSpec, parse_expand_tree_spec


def test_parse_read_virtualization_posture_and_cslot_9_standalone_parity() -> None:
    # 1. 80th primitive spec + C-slot immutability + validation
    s_def = parse_read_virtualization_and_sandbox_posture_spec(
        {"kind": "read_virtualization_and_sandbox_posture"}
    )
    assert isinstance(s_def, ReadVirtualizationAndSandboxPostureSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadVirtualizationAndSandboxPostureSpec.__dict__
    assert s_def == ReadVirtualizationAndSandboxPostureSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_vbs_enabled = True  # type: ignore[misc]

    s_full = parse_read_virtualization_and_sandbox_posture_spec(
        {
            "kind": "read_virtualization_and_sandbox_posture",
            "expect_is_virtual_machine": False,
            "expect_vbs_enabled": True,
            "expect_hvci_enabled": False,
            "expect_hypervisor_active": True,
            "expect_sandbox_capable": True,
            "expect_wsl_installed": True,
            "expect_environment_category": "physical_hardware",
        }
    )
    assert s_full == ReadVirtualizationAndSandboxPostureSpec(
        expect_is_virtual_machine=False,
        expect_vbs_enabled=True,
        expect_hvci_enabled=False,
        expect_hypervisor_active=True,
        expect_sandbox_capable=True,
        expect_wsl_installed=True,
        expect_environment_category="physical_hardware",
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_virtualization_and_sandbox_posture_spec(
            {"kind": "read_virtualization_and_sandbox_posture", "bogus": 1}
        )
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_virtualization_and_sandbox_posture_spec(
            {"kind": "read_virtualization_and_sandbox_posture", "expect_environment_category": "invalid_vm"}
        )

    # 2. All 9 standalone modules (10 Spec classes!) C-slot parity + FrozenInstanceError
    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (
            parse_fill_form_spec,
            {"kind": "fill_form", "fields": [{"target": "Name", "value": "VeriPane"}]},
            FillFormSpec((FormFieldSpec("Name", "VeriPane"),)),
        ),
        (
            parse_fill_form_spec,
            {
                "kind": "fill_form",
                "fields": [{"target": "Agree", "value": True, "field_type": "toggle", "clear_first": False, "index": 1}],
                "submit_button": "Save",
                "source": "uia",
                "timeout_ms": 3000,
                "stop_on_error": False,
            },
            FillFormSpec((FormFieldSpec("Agree", True, "toggle", False, "contains", 1),), "Save", "contains", "uia", 3000, False),
        ),
        (
            parse_menu_bar_spec,
            {"kind": "invoke_menu_bar", "path": ["File", "Save"]},
            MenuBarSpec(("File", "Save"), "auto", "contains", False, False, 2000, 220, True, (None, None)),
        ),
        (
            parse_menu_bar_spec,
            {"kind": "invoke_menu_bar", "menu_path": ["Edit"], "open_only": True, "include_system_menu": True, "timeout_ms": 1500},
            MenuBarSpec(("Edit",), "auto", "contains", True, True, 1500, 220, True, (None,)),
        ),
        (
            parse_expand_tree_spec,
            {"kind": "expand_tree", "path": ["Desktop", "Docs"]},
            ExpandTreeSpec(("Desktop", "Docs"), "expand", False, "contains", 0, 80, (None, None)),
        ),
        (
            parse_expand_tree_spec,
            {"kind": "expand_tree", "target": "Src", "state": "collapse", "select_target": True, "step_delay_ms": 50},
            ExpandTreeSpec(("Src",), "collapse", True, "contains", 0, 50, (None,)),
        ),
        (
            parse_set_slider_spec,
            {"kind": "set_slider", "target": "Volume", "value": 50},
            SetSliderSpec("Volume", 50.0, None, "contains", 0, 0.01, True, None),
        ),
        (
            parse_set_slider_spec,
            {"kind": "set_slider", "target": "Zoom", "percent": 75, "tolerance": 0.5, "clamp": False},
            SetSliderSpec("Zoom", None, 75.0, "contains", 0, 0.5, False, None),
        ),
        (
            parse_select_tab_spec,
            {"kind": "select_tab", "target": "General"},
            SelectTabSpec("General", 0, "contains", None),
        ),
        (
            parse_select_tab_spec,
            {"kind": "select_tab", "target": "View", "index": 2, "match_mode": "exact"},
            SelectTabSpec("View", 2, "exact", None),
        ),
        (
            parse_context_menu_spec,
            {"kind": "context_menu", "target": "File", "item": "Copy"},
            ContextMenuSpec(("Copy",), "File", "auto", "contains", 0, 2000, 220, True, None, (None,)),
        ),
        (
            parse_context_menu_spec,
            {"kind": "context_menu", "menu_path": ["Send to", "Zip"], "source": "uia", "dismiss_on_miss": False},
            ContextMenuSpec(("Send to", "Zip"), "", "uia", "contains", 0, 2000, 220, False, None, (None, None)),
        ),
        (
            parse_file_dialog_spec,
            {"kind": "file_dialog", "mode": "open", "path": r"C:\Temp\demo.txt"},
            FileDialogSpec(r"C:\Temp\demo.txt", "open", False, 4000, True),
        ),
        (
            parse_file_dialog_spec,
            {"kind": "file_dialog", "mode": "save", "path": r"C:\Temp\out.txt", "overwrite": True, "timeout_ms": 6000, "verify_file": False},
            FileDialogSpec(r"C:\Temp\out.txt", "save", True, 6000, False),
        ),
        (
            parse_clipboard_ops_spec,
            {"kind": "clipboard_ops", "op": "read"},
            ClipboardOpsSpec("read", "", 8000, 600, False),
        ),
        (
            parse_clipboard_ops_spec,
            {"kind": "clipboard_ops", "op": "write", "text": "hello", "max_chars": 1000, "restore_clipboard": True},
            ClipboardOpsSpec("write", "hello", 1000, 600, True),
        ),
        (parse_read_table_spec, {"kind": "read_table"}, ReadTableSpec()),
        (parse_read_table_spec, {"kind": "read_table", "max_rows": 50}, ReadTableSpec(max_rows=50)),
        (
            parse_read_table_spec,
            {"kind": "read_table", "source": "uia", "filter": "Total", "include_headers": False, "require_match": True},
            ReadTableSpec("uia", 50, 10, "Total", "contains", False, True, None),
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

    # Also verify inner FormFieldSpec frozen check!
    ff = parse_fill_form_spec({"kind": "fill_form", "fields": [{"target": "A", "value": "1"}]}).fields[0]
    with pytest.raises(FrozenInstanceError):
        ff.target = "B"  # type: ignore[misc]

    # 80-Primitive Milestone!
    assert len(_SEMANTIC_PARSERS) >= 80
    assert len(_MCP_SEMANTIC_PARSERS) >= 80
    lint = validate_playbook_payload(
        {
            "name": "v85-virt-milestone",
            "actions": [
                {
                    "kind": "read_virtualization_and_sandbox_posture",
                    "expect_sandbox_capable": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_virtualization_posture_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "host_environment_category": "physical_hardware",
        "is_virtual_machine": False,
        "virt_firmware_exposed_to_os": False,
        "slat_supported": True,
        "nx_dep_enabled": True,
        "hypervisor_active": True,
        "vbs_enabled": True,
        "hvci_memory_integrity_enabled": False,
        "credential_guard_configured": False,
        "hyper_v_role_installed": True,
        "host_compute_service_installed": True,
        "wsl_installed": True,
        "sandbox_capable": True,
    }

    async def _run() -> None:
        out = await execute_read_virtualization_and_sandbox_posture(
            parse_read_virtualization_and_sandbox_posture_spec(
                {
                    "kind": "read_virtualization_and_sandbox_posture",
                    "expect_is_virtual_machine": False,
                    "expect_vbs_enabled": True,
                    "expect_hvci_enabled": False,
                    "expect_hypervisor_active": True,
                    "expect_sandbox_capable": True,
                    "expect_wsl_installed": True,
                    "expect_environment_category": "physical_hardware",
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virt_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["host_environment_category"] == "physical_hardware"
        assert pub["is_virtual_machine"] is False
        assert pub["vbs_enabled"] is True
        assert pub["sandbox_capable"] is True
        # Strict zero PII audit
        pub_s = json.dumps(pub).lower()
        for bad in ("serial", "uuid", "mac_", "bios_vendor", "distro", "c:\\users"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_is_virtual_machine": True}, "virtual_machine_mismatch"),
            ({"expect_vbs_enabled": False}, "vbs_enabled_mismatch"),
            ({"expect_hvci_enabled": True}, "hvci_enabled_mismatch"),
            ({"expect_hypervisor_active": False}, "hypervisor_active_mismatch"),
            ({"expect_sandbox_capable": False}, "sandbox_capable_mismatch"),
            ({"expect_wsl_installed": False}, "wsl_installed_mismatch"),
            ({"expect_environment_category": "vmware"}, "environment_category_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_virtualization_and_sandbox_posture(
                parse_read_virtualization_and_sandbox_posture_spec(
                    {"kind": "read_virtualization_and_sandbox_posture", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_virt_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_virtualization_and_sandbox_posture(
            ReadVirtualizationAndSandboxPostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virt_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "virtualization_posture_unavailable"

    asyncio.run(_run())


def test_execute_read_virtualization_posture_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_virtualization_and_sandbox_posture(
            ReadVirtualizationAndSandboxPostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_virt_fn=_never_called,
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

        t3_out = await execute_read_virtualization_and_sandbox_posture(
            ReadVirtualizationAndSandboxPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virt_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v85(tmp_path: Any) -> None:
    assert ReadVirtualizationAndSandboxPostureSpec in _READ_ONLY_SPEC_TYPES
    assert ReadVirtualizationAndSandboxPostureSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "virtualization_posture_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_virtualization_and_sandbox_posture" in consts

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
                actions=[{"kind": "read_virtualization_and_sandbox_posture"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            vs = step0["virtualization_posture_result"]
            assert vs["ok"] is True
            assert vs["host_environment_category"] in (
                "physical_hardware",
                "hyper_v",
                "vmware",
                "virtualbox",
                "kvm_qemu",
                "xen",
                "parallels",
                "unknown",
            )
            assert isinstance(vs["is_virtual_machine"], bool)
            assert isinstance(vs["sandbox_capable"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

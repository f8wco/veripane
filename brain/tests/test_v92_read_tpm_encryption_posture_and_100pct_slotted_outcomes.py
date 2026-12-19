"""Unit tests for VeriPane v0.92.0 (Round 90 Milestone):
- 87th Zero-Coordinate Primitive: `kind: "read_windows_device_encryption_and_tpm_posture"`
- 100% (86/86) `@dataclass(slots=True)` `*Outcome` dataclasses & 100% (88/88) slotted `*Spec`
  dataclasses across the entire `veripane_brain` package!
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import inspect
import json
import pkgutil
import sys

import pytest

import veripane_brain
from veripane_brain import control_state as cs
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsDeviceEncryptionAndTpmPostureOutcome,
    ReadWindowsDeviceEncryptionAndTpmPostureSpec,
    execute_read_windows_device_encryption_and_tpm_posture,
    parse_read_windows_device_encryption_and_tpm_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEY_SET


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        _ = max_elements
        return UiaSnapshotEvent(
            request_id="req-v92",
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1, pid=100, process_name="notepad.exe", window_title="Untitled - Notepad"),
            elements=[],
        )


def test_parse_read_tpm_encryption_posture_and_100pct_slotted_outcomes_invariants() -> None:
    # 1-key fast-exit
    s0 = parse_read_windows_device_encryption_and_tpm_posture_spec(
        {"kind": "read_windows_device_encryption_and_tpm_posture"}
    )
    assert isinstance(s0, ReadWindowsDeviceEncryptionAndTpmPostureSpec)
    assert s0.expect_tpm_present is None
    assert s0.expect_tpm_version == ""
    assert s0.expect_hardware_root_of_trust_ready is None

    # Full assertions happy path
    s1 = parse_read_windows_device_encryption_and_tpm_posture_spec(
        {
            "kind": "read_windows_device_encryption_and_tpm_posture",
            "expect_tpm_present": True,
            "expect_tpm_version": " 2.0 ",
            "expect_secure_boot_enabled": True,
            "expect_vbs_enabled": True,
            "expect_auto_device_encryption_prevented": False,
            "expect_hardware_root_of_trust_ready": True,
        }
    )
    assert s1.expect_tpm_present is True
    assert s1.expect_tpm_version == "2.0"
    assert s1.expect_secure_boot_enabled is True
    assert s1.expect_vbs_enabled is True
    assert s1.expect_auto_device_encryption_prevented is False
    assert s1.expect_hardware_root_of_trust_ready is True

    # Strict validation rejects bad kind, unknown fields, non-bool, invalid version enum
    with pytest.raises(ValueError, match="kind"):
        parse_read_windows_device_encryption_and_tpm_posture_spec({"kind": "other"})
    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_device_encryption_and_tpm_posture_spec(
            {"kind": "read_windows_device_encryption_and_tpm_posture", "bad_field": 1}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_device_encryption_and_tpm_posture_spec(
            {"kind": "read_windows_device_encryption_and_tpm_posture", "expect_tpm_present": "yes"}
        )
    with pytest.raises(ValueError, match="expect_tpm_version"):
        parse_read_windows_device_encryption_and_tpm_posture_spec(
            {"kind": "read_windows_device_encryption_and_tpm_posture", "expect_tpm_version": "3.0"}
        )

    # Package-wide 100% invariant: EVERY *Outcome and *Spec dataclass across veripane_brain has slots=True!
    slotted_outcomes: list[str] = []
    unslotted_outcomes: list[str] = []
    slotted_specs: list[str] = []
    unslotted_specs: list[str] = []
    for m in pkgutil.iter_modules(veripane_brain.__path__):
        mod = importlib.import_module(f"veripane_brain.{m.name}")
        for name, obj in inspect.getmembers(mod, inspect.isclass):
            if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                continue
            if name.endswith("Outcome"):
                (slotted_outcomes if "__slots__" in obj.__dict__ else unslotted_outcomes).append(f"{m.name}.{name}")
            elif name.endswith("Spec"):
                (slotted_specs if "__slots__" in obj.__dict__ else unslotted_specs).append(f"{m.name}.{name}")

    assert unslotted_outcomes == [], f"Found unslotted Outcome dataclasses: {unslotted_outcomes}"
    assert unslotted_specs == [], f"Found unslotted Spec dataclasses: {unslotted_specs}"
    assert len(slotted_outcomes) >= 86
    assert len(slotted_specs) >= 88


def test_execute_read_tpm_encryption_posture_assertions_and_estop_and_tier3() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fake_raw = {
        "tpm_present": True,
        "tpm_version": "2.0",
        "tpm_interface_type": "crb_or_hw",
        "tpm_service_start_type": "manual",
        "bdesvc_start_type": "manual",
        "secure_boot_enabled": True,
        "vbs_enabled": True,
        "hvci_enabled": True,
        "credential_guard_mode": "uefi_lock",
        "kernel_dma_protection_policy": "block_all",
        "auto_device_encryption_prevented": False,
        "bitlocker_fve_policy_configured": True,
        "biometrics_policy_allowed": True,
        "windows_hello_for_business_policy_configured": False,
        "hardware_root_of_trust_ready": True,
    }

    # Happy path + all assertions pass
    spec_ok = parse_read_windows_device_encryption_and_tpm_posture_spec(
        {
            "kind": "read_windows_device_encryption_and_tpm_posture",
            "expect_tpm_present": True,
            "expect_tpm_version": "2.0",
            "expect_secure_boot_enabled": True,
            "expect_vbs_enabled": True,
            "expect_auto_device_encryption_prevented": False,
            "expect_hardware_root_of_trust_ready": True,
        }
    )
    out_ok = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tpm_encryption_fn=lambda: fake_raw,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert not hasattr(out_ok, "__dict__")
    pub = out_ok.to_public_dict()
    assert pub["tpm_present"] is True
    assert pub["tpm_version"] == "2.0"
    assert pub["tpm_interface_type"] == "crb_or_hw"
    assert pub["hardware_root_of_trust_ready"] is True
    assert pub["credential_guard_mode"] == "uefi_lock"

    # Assertion failure: expect_tpm_version mismatch
    spec_bad = parse_read_windows_device_encryption_and_tpm_posture_spec(
        {"kind": "read_windows_device_encryption_and_tpm_posture", "expect_tpm_version": "1.2"}
    )
    out_bad = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_bad,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tpm_encryption_fn=lambda: fake_raw,
        )
    )
    assert out_bad.ok is False
    assert out_bad.status == "assertion_failed"
    assert out_bad.error_code == "tpm_version_mismatch"

    # Assertion failure: expect_secure_boot_enabled mismatch
    spec_bad_sb = parse_read_windows_device_encryption_and_tpm_posture_spec(
        {"kind": "read_windows_device_encryption_and_tpm_posture", "expect_secure_boot_enabled": False}
    )
    out_bad_sb = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_bad_sb,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tpm_encryption_fn=lambda: fake_raw,
        )
    )
    assert out_bad_sb.ok is False
    assert out_bad_sb.error_code == "secure_boot_mismatch"

    # EMERGENCY_STOP hard block
    out_es = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_tpm_encryption_fn=lambda: fake_raw,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert out_es.blocked_by_emergency_stop is True

    # Tier-3 KeePass privacy redaction
    fg_kp = ForegroundWindowInfo(hwnd=99, pid=999, process_name="KeePass.exe", window_title="KeePass - Vault")
    out_t3 = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_ok,
            ipc=_FakeIpc(fg_kp),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tpm_encryption_fn=lambda: fake_raw,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True

    # Unavailable fallback
    out_un = asyncio.run(
        execute_read_windows_device_encryption_and_tpm_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tpm_encryption_fn=lambda: None,
        )
    )
    assert out_un.ok is False
    assert out_un.status == "unavailable"
    assert out_un.error_code == "tpm_encryption_posture_unavailable"


def test_execute_read_tpm_encryption_posture_live_win32_zero_pii() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only native tbs.dll/HKLM probe")
    from veripane_core_py.uia import read_win32_windows_device_encryption_and_tpm_posture

    raw = read_win32_windows_device_encryption_and_tpm_posture()
    assert isinstance(raw, dict)
    assert isinstance(raw["tpm_present"], bool)
    assert raw["tpm_version"] in ("2.0", "1.2", "none", "unknown")
    assert raw["tpm_interface_type"] in ("tis_1_2", "trustzone", "crb_or_hw", "emulator", "spb", "none", "unknown")
    assert raw["tpm_service_start_type"] in ("boot", "system", "auto", "manual", "disabled", "unknown")
    assert raw["bdesvc_start_type"] in ("boot", "system", "auto", "manual", "disabled", "unknown")
    assert raw["secure_boot_enabled"] in (True, False, None)
    assert isinstance(raw["vbs_enabled"], bool)
    assert isinstance(raw["hvci_enabled"], bool)
    assert raw["credential_guard_mode"] in ("disabled", "uefi_lock", "without_uefi_lock", "default")
    assert raw["kernel_dma_protection_policy"] in ("block_all", "only_while_logged_in", "allow_all", "default")
    assert isinstance(raw["auto_device_encryption_prevented"], bool)
    assert isinstance(raw["bitlocker_fve_policy_configured"], bool)
    assert isinstance(raw["biometrics_policy_allowed"], bool)
    assert isinstance(raw["windows_hello_for_business_policy_configured"], bool)
    assert isinstance(raw["hardware_root_of_trust_ready"], bool)

    serialized = json.dumps(raw).lower()
    for forbidden in ("recovery", "password", "endorsement", "volume_guid", "serial", "c:\\users\\", "username"):
        assert forbidden not in serialized


def test_mcp_and_linter_and_trace_wire_read_tpm_encryption_posture(tmp_path) -> None:
    assert "read_windows_device_encryption_and_tpm_posture" in _MCP_SEMANTIC_PARSERS
    assert "read_windows_device_encryption_and_tpm_posture" in _SEMANTIC_PARSERS
    assert len(_MCP_SEMANTIC_PARSERS) >= 87
    assert len(_SEMANTIC_PARSERS) >= 87
    assert ReadWindowsDeviceEncryptionAndTpmPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsDeviceEncryptionAndTpmPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert ReadWindowsDeviceEncryptionAndTpmPostureSpec in _UNIFORM_READ_DISPATCH
    assert len(_UNIFORM_READ_DISPATCH) >= 57
    assert "tpm_encryption_posture_result" in _STEP_DURATION_KEY_SET

    lint = validate_playbook_payload(
        {
            "name": "tpm-posture-check",
            "actions": [
                {
                    "kind": "read_windows_device_encryption_and_tpm_posture",
                    "expect_tpm_present": True,
                    "expect_tpm_version": "2.0",
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    if sys.platform == "win32":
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
        async def _run_rt() -> None:
            try:
                res = await rt.tool_desktop_perform_actions(
                    actions=[{"kind": "read_windows_device_encryption_and_tpm_posture"}],
                    verify_after=False,
                )
                assert res["ok"] is True
                step_res = (res.get("results") or [{}])[0].get("tpm_encryption_posture_result") or {}
                assert step_res.get("ok") is True
                assert step_res.get("status") == "ok"
            finally:
                await rt.shutdown()

        asyncio.run(_run_rt())


def test_upgraded_29_outcomes_memory_and_public_dict_contracts() -> None:
    """Proves all 14 newly slotted modules enforce __slots__ (zero __dict__) and valid to_public_dict()."""
    from veripane_brain.clipboard_ops import ClipboardOpsOutcome
    from veripane_brain.context_menu import ContextMenuOutcome
    from veripane_brain.control_invoke import (
        FocusControlOutcome,
        InvokeControlOutcome,
        ScrollControlOutcome,
        SelectListItemOutcome,
        SetValueOutcome,
    )
    from veripane_brain.fast_path import SubTaskOutcome
    from veripane_brain.file_dialog import FileDialogOutcome
    from veripane_brain.form_filler import FillFormOutcome
    from veripane_brain.menu_bar import MenuBarOutcome
    from veripane_brain.slider_control import SetSliderOutcome
    from veripane_brain.tab_control import SelectTabOutcome
    from veripane_brain.table_reader import ReadTableOutcome
    from veripane_brain.text_grounding import (
        DragTextOutcome,
        ReadTextOutcome,
        ScrollUntilOutcome,
        SelectOptionOutcome,
        SetToggleOutcome,
        TextTargetOutcome,
    )
    from veripane_brain.tree_control import ExpandTreeOutcome
    from veripane_brain.wait_conditions import AssertScreenOutcome, WaitUntilOutcome
    from veripane_brain.window_manager import (
        CloseWindowOutcome,
        FocusWindowOutcome,
        LaunchAppOutcome,
        ReadMonitorsOutcome,
        ReadWindowListOutcome,
        WindowArrangeOutcome,
    )

    upgraded_29 = (
        ClipboardOpsOutcome,
        ContextMenuOutcome,
        FocusControlOutcome,
        InvokeControlOutcome,
        ScrollControlOutcome,
        SelectListItemOutcome,
        SetValueOutcome,
        SubTaskOutcome,
        FileDialogOutcome,
        FillFormOutcome,
        MenuBarOutcome,
        SetSliderOutcome,
        SelectTabOutcome,
        ReadTableOutcome,
        DragTextOutcome,
        ReadTextOutcome,
        ScrollUntilOutcome,
        SelectOptionOutcome,
        SetToggleOutcome,
        TextTargetOutcome,
        ExpandTreeOutcome,
        AssertScreenOutcome,
        WaitUntilOutcome,
        CloseWindowOutcome,
        FocusWindowOutcome,
        LaunchAppOutcome,
        ReadMonitorsOutcome,
        ReadWindowListOutcome,
        WindowArrangeOutcome,
    )
    assert len(upgraded_29) == 29

    def _dummy_val(f: dataclasses.Field) -> object:
        t = str(f.type)
        if "tuple" in t or "Tuple" in t:
            return ()
        if "list" in t or "List" in t:
            return []
        if "dict" in t or "Dict" in t:
            return {}
        if "bool" in t:
            return True
        if "float" in t:
            return 1.0
        if "int" in t:
            return 1
        return "ok"

    for cls in upgraded_29:
        assert "__slots__" in cls.__dict__, f"{cls.__name__} missing __slots__"
        kw = {f.name: _dummy_val(f) for f in dataclasses.fields(cls)}
        inst = cls(**kw)
        assert not hasattr(inst, "__dict__"), f"{cls.__name__} instance unexpectedly has __dict__"
        with pytest.raises(AttributeError):
            setattr(inst, "_unexpected_dynamic_attr", 123)
        if hasattr(inst, "to_public_dict"):
            pub = inst.to_public_dict()
            assert isinstance(pub, dict)
            assert len(pub) >= 3

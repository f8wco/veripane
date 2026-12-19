"""Unit tests for VeriPane v0.97.0 (Round 95):
- 92nd zero-coordinate primitive `read_windows_remote_access_and_smb_posture`
- Optimized ProgID-first + intra-call ProgID dedup + non-indirect HKCR lookup in `read_win32_default_apps`
- Repo-wide 100.0% (`>= 209`, `0` unslotted) slotted dataclass invariant
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import inspect
import json
import os
import pkgutil
import sys
from pathlib import Path
from typing import Any

import pytest

import veripane_brain
import veripane_core_py
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsRemoteAccessAndSmbPostureOutcome,
    ReadWindowsRemoteAccessAndSmbPostureSpec,
    execute_read_windows_remote_access_and_smb_posture,
    parse_read_windows_remote_access_and_smb_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
    create_mcp_server,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import (
    ActionResultEvent,
    ForegroundWindowInfo,
    HelloEvent,
    MonitorInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.trace_report import _STEP_DURATION_KEY_SET


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self.emergency_stop = False
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=True,
            dpi_aware=True,
            capture_backend="gdi",
            monitor=MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96, is_primary=True),
            virtual_desktop=VirtualDesktopInfo(left=0, top=0, width=2560, height=1440),
            emergency_stop=False,
        )
        self._fg = fg or ForegroundWindowInfo(hwnd=3030, pid=111, process_name="notepad.exe", window_title="Notes")

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v97", foreground=self._fg, elements=[])

    async def execute_action(self, act: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="req-v97-act",
            ok=True,
            dry_run=True,
            blocked_by_emergency_stop=False,
            message="dry_run",
        )

    async def close(self) -> None:
        pass


def test_parse_read_windows_remote_access_and_smb_posture_spec_validation() -> None:
    s0 = parse_read_windows_remote_access_and_smb_posture_spec(
        {"kind": "read_windows_remote_access_and_smb_posture"}
    )
    assert isinstance(s0, ReadWindowsRemoteAccessAndSmbPostureSpec)
    assert not hasattr(s0, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        s0.expect_smb1_disabled = True  # type: ignore[misc]

    s1 = parse_read_windows_remote_access_and_smb_posture_spec(
        {
            "kind": "read_windows_remote_access_and_smb_posture",
            "expect_rdp_disabled": False,
            "expect_rdp_hardened_or_disabled": True,
            "expect_smb1_disabled": True,
            "expect_no_insecure_smb_guest": True,
            "expect_no_remote_shell_running": False,
            "expect_remote_assistance_disabled": True,
            "expect_remote_access_hardened": True,
        }
    )
    assert s1.expect_rdp_disabled is False
    assert s1.expect_rdp_hardened_or_disabled is True
    assert s1.expect_smb1_disabled is True
    assert s1.expect_no_insecure_smb_guest is True
    assert s1.expect_no_remote_shell_running is False
    assert s1.expect_remote_assistance_disabled is True
    assert s1.expect_remote_access_hardened is True

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_windows_remote_access_and_smb_posture", "extra": True},
        {"kind": "read_windows_remote_access_and_smb_posture", "expect_smb1_disabled": "yes"},
        {"kind": "read_windows_remote_access_and_smb_posture", "expect_rdp_disabled": 1},
        {"kind": "read_windows_remote_access_and_smb_posture", "expect_remote_access_hardened": "true"},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_remote_access_and_smb_posture_spec(bad)


def test_execute_read_windows_remote_access_and_smb_posture_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    hardened_raw = {
        "rdp_enabled": True,
        "rdp_nla_required": True,
        "rdp_service_state": "running",
        "remote_assistance_enabled": False,
        "winrm_service_state": "stopped",
        "winrm_start_type": "manual",
        "openssh_server_installed": False,
        "openssh_server_service_state": "not_installed",
        "smb_server_service_state": "running",
        "smb1_protocol_enabled": False,
        "smb_server_require_signing": True,
        "smb_client_require_signing": True,
        "smb_insecure_guest_auth_allowed": False,
        "any_remote_shell_running": False,
        "rdp_hardened_or_disabled": True,
        "remote_access_posture_hardened": True,
    }

    async def _run() -> None:
        spec_ok = parse_read_windows_remote_access_and_smb_posture_spec(
            {
                "kind": "read_windows_remote_access_and_smb_posture",
                "expect_rdp_hardened_or_disabled": True,
                "expect_smb1_disabled": True,
                "expect_no_insecure_smb_guest": True,
                "expect_no_remote_shell_running": True,
                "expect_remote_assistance_disabled": True,
                "expect_remote_access_hardened": True,
            }
        )
        out = await execute_read_windows_remote_access_and_smb_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_remote_smb_fn=lambda: hardened_raw,
        )
        assert isinstance(out, ReadWindowsRemoteAccessAndSmbPostureOutcome)
        assert not hasattr(out, "__dict__")
        assert out.ok and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["remote_access_posture_hardened"] is True
        assert pub["smb1_protocol_enabled"] is False

        # Failure cases: SMBv1 enabled, insecure guest enabled, remote shell running
        weak_raw = dict(
            hardened_raw,
            smb1_protocol_enabled=True,
            smb_insecure_guest_auth_allowed=True,
            winrm_service_state="running",
            any_remote_shell_running=True,
            remote_access_posture_hardened=False,
        )
        for field, err in (
            ("expect_smb1_disabled", "smb1_enabled_unexpected"),
            ("expect_no_insecure_smb_guest", "smb_insecure_guest_allowed"),
            ("expect_no_remote_shell_running", "remote_shell_running_unexpected"),
            ("expect_remote_access_hardened", "remote_access_posture_not_hardened"),
        ):
            sp = parse_read_windows_remote_access_and_smb_posture_spec(
                {"kind": "read_windows_remote_access_and_smb_posture", field: True}
            )
            res = await execute_read_windows_remote_access_and_smb_posture(
                sp, ipc=_FakeIpc(), gatekeeper=gk, is_emergency_stopped=lambda: False, native_remote_smb_fn=lambda: weak_raw
            )
            assert not res.ok and res.error_code == err

        # Unavailable + E-STOP + Tier-3 KeePass redaction
        out_unav = await execute_read_windows_remote_access_and_smb_posture(
            ReadWindowsRemoteAccessAndSmbPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_remote_smb_fn=lambda: None,
        )
        assert not out_unav.ok and out_unav.status == "unavailable"

        out_es = await execute_read_windows_remote_access_and_smb_posture(
            ReadWindowsRemoteAccessAndSmbPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_remote_smb_fn=lambda: hardened_raw,
        )
        assert not out_es.ok and out_es.blocked_by_emergency_stop

        kp_ipc = _FakeIpc(
            ForegroundWindowInfo(hwnd=444, pid=88, process_name="KeePass.exe", window_title="KeePass - Vault")
        )
        out_t3 = await execute_read_windows_remote_access_and_smb_posture(
            ReadWindowsRemoteAccessAndSmbPostureSpec(),
            ipc=kp_ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_remote_smb_fn=lambda: hardened_raw,
        )
        assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted

    asyncio.run(_run())


def test_live_win32_remote_access_smb_zero_pii_and_wiring_counts() -> None:
    assert len(_MCP_SEMANTIC_PARSERS) >= 92
    assert len(_SEMANTIC_PARSERS) >= 92
    assert len(_UNIFORM_READ_DISPATCH) >= 62
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 99
    assert ReadWindowsRemoteAccessAndSmbPostureSpec in _UNIFORM_READ_DISPATCH
    assert ReadWindowsRemoteAccessAndSmbPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsRemoteAccessAndSmbPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert "remote_access_smb_posture_result" in _STEP_DURATION_KEY_SET

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_remote_access_and_smb_posture

        raw = read_win32_windows_remote_access_and_smb_posture()
        assert isinstance(raw, dict)
        valid_states = {
            "running",
            "stopped",
            "start_pending",
            "stop_pending",
            "paused",
            "pause_pending",
            "continue_pending",
            "not_installed",
            "access_denied",
            "unknown",
        }
        assert raw["rdp_service_state"] in valid_states
        assert raw["winrm_service_state"] in valid_states
        assert raw["openssh_server_service_state"] in valid_states
        assert raw["smb_server_service_state"] in valid_states
        assert isinstance(raw["rdp_enabled"], bool)
        assert isinstance(raw["smb1_protocol_enabled"], bool)
        assert isinstance(raw["remote_access_posture_hardened"], bool)
        # Strict zero-PII: no ports, IPs, UNC paths, share names, SSH keys, usernames, hostnames
        serialized_all = json.dumps(raw).lower()
        serialized_vals = json.dumps(list(raw.values())).lower()
        for tok in ("3389", "5985", "5986", "445", "\\\\", "127.0.", "192.168.", "ssh-rsa", "c:\\"):
            assert tok not in serialized_all
        for envk in ("USERNAME", "COMPUTERNAME"):
            ev = (os.environ.get(envk) or "").strip().lower()
            if len(ev) >= 4:
                assert ev not in serialized_vals

    async def _check_tools() -> None:
        rt = VeriPanePluginRuntime(config=BrainConfig(), embedded_core=False, enable_hud=False)
        srv = create_mcp_server(rt)
        tools = await srv.list_tools()
        assert len(tools) == 11

    asyncio.run(_check_tools())


def test_fast_default_apps_parity_and_linter_and_readonly_rt(tmp_path: Path) -> None:
    rep = validate_playbook_payload(
        {
            "name": "v97-posture",
            "actions": [
                {"kind": "read_windows_remote_access_and_smb_posture", "expect_smb1_disabled": True},
                {"kind": "read_default_apps", "targets": ["http", "https", ".html"]},
            ],
        },
        strict=True,
    )
    assert rep["ok"] and rep["error_count"] == 0 and rep["warning_count"] == 0

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_default_apps

        r_all = read_win32_default_apps()
        assert isinstance(r_all, dict) and r_all["checked_count"] == 13
        r_web = read_win32_default_apps(targets=("http", "https", ".html"))
        assert isinstance(r_web, dict) and r_web["checked_count"] == 3
        # Intra-call ProgID dedup must preserve exact equality with individual single-target queries
        by_t = {e["target"]: e for e in r_web["associations"]}
        for t in ("http", "https", ".html"):
            r_single = read_win32_default_apps(targets=(t,))
            assert isinstance(r_single, dict)
            assert r_single["associations"][0] == by_t[t]

        async def _run_ro() -> None:
            cfg = BrainConfig()
            cfg.safety.require_local_session_approval = False
            rt = VeriPanePluginRuntime(
                config=cfg, embedded_core=False, enable_hud=False, audit_log_path=tmp_path / "audit.jsonl"
            )
            rt._ipc = _FakeIpc()
            rt.auth.revoke_one_time(reason="ro_v97")
            ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_remote_access_and_smb_posture"}],
                verify_after=False,
            )
            assert ro["ok"] and ro["results"][0]["remote_access_smb_posture_result"]["ok"]

        asyncio.run(_run_ro())


def test_repo_wide_100pct_slotted_dataclasses_preserved_v97() -> None:
    slotted: list[str] = []
    unslotted: list[str] = []
    for pkg in (veripane_core_py, veripane_brain):
        for modinfo in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{modinfo.name}")
            for cname, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                fq = f"{mod.__name__}.{cname}"
                if "__slots__" in obj.__dict__:
                    slotted.append(fq)
                else:
                    unslotted.append(fq)
    assert unslotted == [], f"Unslotted dataclasses detected: {unslotted}"
    assert len(slotted) >= 209

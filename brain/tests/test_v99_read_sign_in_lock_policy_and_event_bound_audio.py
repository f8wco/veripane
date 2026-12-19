"""Unit tests for VeriPane v0.99.0 (Round 97):
- 94th zero-coordinate primitive `read_windows_sign_in_and_lock_policy_posture` (101st JSON-schema action!)
- OS-event-invalidated `IMMNotificationClient` persistent live COM proxies for `read_win32_audio_state` (~11.6x faster!)
- Repo-wide 100.0% (`>= 213`, `0` unslotted) slotted dataclass invariant
"""

from __future__ import annotations

import asyncio
import concurrent.futures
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
    ReadWindowsSignInAndLockPolicyPostureOutcome,
    ReadWindowsSignInAndLockPolicyPostureSpec,
    execute_read_windows_sign_in_and_lock_policy_posture,
    parse_read_windows_sign_in_and_lock_policy_posture_spec,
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
        self._fg = fg or ForegroundWindowInfo(hwnd=3099, pid=197, process_name="notepad.exe", window_title="Notes")

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v99", foreground=self._fg, elements=[])

    async def execute_action(self, act: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="req-v99-act",
            ok=True,
            dry_run=True,
            blocked_by_emergency_stop=False,
            message="dry_run",
        )

    async def close(self) -> None:
        pass


def test_parse_read_windows_sign_in_and_lock_policy_posture_spec_validation() -> None:
    s0 = parse_read_windows_sign_in_and_lock_policy_posture_spec(
        {"kind": "read_windows_sign_in_and_lock_policy_posture"}
    )
    assert isinstance(s0, ReadWindowsSignInAndLockPolicyPostureSpec)
    assert not hasattr(s0, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        s0.expect_auto_admin_logon_disabled = True  # type: ignore[misc]

    s1 = parse_read_windows_sign_in_and_lock_policy_posture_spec(
        {
            "kind": "read_windows_sign_in_and_lock_policy_posture",
            "expect_auto_admin_logon_disabled": True,
            "expect_account_lockout_enabled": True,
            "expect_no_inactivity_lock_timeout": True,
            "expect_dynamic_lock_disabled": True,
            "expect_no_legal_notice_banner": True,
            "expect_passwordless_hello_only": False,
            "expect_unattended_lock_policy_safe": True,
        }
    )
    assert s1.expect_auto_admin_logon_disabled is True
    assert s1.expect_account_lockout_enabled is True
    assert s1.expect_no_inactivity_lock_timeout is True
    assert s1.expect_dynamic_lock_disabled is True
    assert s1.expect_no_legal_notice_banner is True
    assert s1.expect_passwordless_hello_only is False
    assert s1.expect_unattended_lock_policy_safe is True

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_windows_sign_in_and_lock_policy_posture", "extra": True},
        {"kind": "read_windows_sign_in_and_lock_policy_posture", "expect_auto_admin_logon_disabled": "yes"},
        {"kind": "read_windows_sign_in_and_lock_policy_posture", "expect_account_lockout_enabled": 1},
        {"kind": "read_windows_sign_in_and_lock_policy_posture", "expect_unattended_lock_policy_safe": "true"},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_sign_in_and_lock_policy_posture_spec(bad)


def test_execute_read_windows_sign_in_and_lock_policy_posture_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    safe_raw = {
        "auto_admin_logon_enabled": False,
        "cached_logons_count": 10,
        "inactivity_lock_timeout_secs": 0,
        "dynamic_lock_enabled": False,
        "require_ctrl_alt_del_logon": False,
        "hide_last_signed_in_user": False,
        "legal_notice_banner_present": False,
        "lock_screen_disabled_by_policy": False,
        "passwordless_windows_hello_only": True,
        "min_password_length": 0,
        "max_password_age_days": 42,
        "password_history_length": 0,
        "account_lockout_enabled": True,
        "lockout_threshold": 10,
        "lockout_duration_minutes": 10,
        "lockout_observation_window_minutes": 10,
        "unattended_lock_policy_safe": True,
    }

    async def _run() -> None:
        spec_ok = parse_read_windows_sign_in_and_lock_policy_posture_spec(
            {
                "kind": "read_windows_sign_in_and_lock_policy_posture",
                "expect_auto_admin_logon_disabled": True,
                "expect_account_lockout_enabled": True,
                "expect_no_inactivity_lock_timeout": True,
                "expect_dynamic_lock_disabled": True,
                "expect_no_legal_notice_banner": True,
                "expect_passwordless_hello_only": True,
                "expect_unattended_lock_policy_safe": True,
            }
        )
        out = await execute_read_windows_sign_in_and_lock_policy_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_sign_in_lock_fn=lambda: safe_raw,
        )
        assert isinstance(out, ReadWindowsSignInAndLockPolicyPostureOutcome)
        assert not hasattr(out, "__dict__")
        assert out.ok and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["account_lockout_enabled"] is True
        assert pub["lockout_threshold"] == 10
        assert pub["unattended_lock_policy_safe"] is True

        # Assertion failure coverage
        risky_raw = dict(
            safe_raw,
            auto_admin_logon_enabled=True,
            inactivity_lock_timeout_secs=300,
            dynamic_lock_enabled=True,
            legal_notice_banner_present=True,
            passwordless_windows_hello_only=False,
            account_lockout_enabled=False,
            lockout_threshold=0,
            unattended_lock_policy_safe=False,
        )
        for field, err in (
            ("expect_auto_admin_logon_disabled", "auto_admin_logon_enabled_unexpected"),
            ("expect_account_lockout_enabled", "account_lockout_mismatch"),
            ("expect_no_inactivity_lock_timeout", "inactivity_lock_timeout_configured"),
            ("expect_dynamic_lock_disabled", "dynamic_lock_enabled_unexpected"),
            ("expect_no_legal_notice_banner", "legal_notice_banner_present"),
            ("expect_passwordless_hello_only", "passwordless_hello_mismatch"),
            ("expect_unattended_lock_policy_safe", "unattended_lock_policy_unsafe"),
        ):
            sp = parse_read_windows_sign_in_and_lock_policy_posture_spec(
                {"kind": "read_windows_sign_in_and_lock_policy_posture", field: True}
            )
            res = await execute_read_windows_sign_in_and_lock_policy_posture(
                sp,
                ipc=_FakeIpc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_sign_in_lock_fn=lambda: risky_raw,
            )
            assert not res.ok and res.error_code == err

        # Unavailable + E-STOP + Tier-3 KeePass redaction
        out_unav = await execute_read_windows_sign_in_and_lock_policy_posture(
            ReadWindowsSignInAndLockPolicyPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_sign_in_lock_fn=lambda: None,
        )
        assert not out_unav.ok and out_unav.status == "unavailable"

        out_es = await execute_read_windows_sign_in_and_lock_policy_posture(
            ReadWindowsSignInAndLockPolicyPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_sign_in_lock_fn=lambda: safe_raw,
        )
        assert not out_es.ok and out_es.blocked_by_emergency_stop

        kp_ipc = _FakeIpc(
            ForegroundWindowInfo(hwnd=444, pid=88, process_name="KeePass.exe", window_title="KeePass - Vault")
        )
        out_t3 = await execute_read_windows_sign_in_and_lock_policy_posture(
            ReadWindowsSignInAndLockPolicyPostureSpec(),
            ipc=kp_ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_sign_in_lock_fn=lambda: safe_raw,
        )
        assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted

    asyncio.run(_run())


def test_live_win32_sign_in_lock_policy_zero_pii_and_101_action_wiring() -> None:
    assert len(_MCP_SEMANTIC_PARSERS) >= 94
    assert len(_SEMANTIC_PARSERS) >= 94
    assert len(_UNIFORM_READ_DISPATCH) >= 64
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 101
    assert ReadWindowsSignInAndLockPolicyPostureSpec in _UNIFORM_READ_DISPATCH
    assert ReadWindowsSignInAndLockPolicyPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsSignInAndLockPolicyPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert "sign_in_lock_policy_result" in _STEP_DURATION_KEY_SET

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_sign_in_and_lock_policy_posture

        raw = read_win32_windows_sign_in_and_lock_policy_posture()
        assert isinstance(raw, dict)
        assert isinstance(raw["auto_admin_logon_enabled"], bool)
        assert isinstance(raw["cached_logons_count"], int) and raw["cached_logons_count"] >= 0
        assert isinstance(raw["inactivity_lock_timeout_secs"], int) and raw["inactivity_lock_timeout_secs"] >= 0
        assert isinstance(raw["dynamic_lock_enabled"], bool)
        assert isinstance(raw["legal_notice_banner_present"], bool)
        assert isinstance(raw["account_lockout_enabled"], bool)
        assert isinstance(raw["lockout_threshold"], int) and raw["lockout_threshold"] >= 0
        assert isinstance(raw["unattended_lock_policy_safe"], bool)

        # Strict zero-PII: zero usernames, hostnames, SIDs, paths, or banner text
        serialized_vals = json.dumps(list(raw.values())).lower()
        for tok in ("c:\\", "\\\\", "s-1-5-", "@", "users\\"):
            assert tok not in serialized_vals
        for envk in ("USERNAME", "COMPUTERNAME", "USERDOMAIN"):
            ev = (os.environ.get(envk) or "").strip().lower()
            if len(ev) >= 4:
                assert ev not in serialized_vals

    async def _check_tools() -> None:
        rt = VeriPanePluginRuntime(config=BrainConfig(), embedded_core=False, enable_hud=False)
        srv = create_mcp_server(rt)
        tools = await srv.list_tools()
        assert len(tools) == 11

    asyncio.run(_check_tools())


def test_event_bound_audio_parity_invalidation_and_linter_readonly_rt(tmp_path: Path) -> None:
    rep = validate_playbook_payload(
        {
            "name": "v99-posture",
            "actions": [
                {"kind": "read_windows_sign_in_and_lock_policy_posture", "expect_auto_admin_logon_disabled": True},
                {"kind": "read_audio_state"},
            ],
        },
        strict=True,
    )
    assert rep["ok"] and rep["error_count"] == 0 and rep["warning_count"] == 0

    if sys.platform == "win32":
        import veripane_core_py.uia as uia

        a1 = uia.read_win32_audio_state()
        assert isinstance(a1, dict)
        # Forced epoch invalidation must re-bind cleanly with identical endpoint metadata
        ep_next = uia.invalidate_audio_endpoint_proxies()
        assert ep_next >= 2
        a2 = uia.read_win32_audio_state()
        assert isinstance(a2, dict)
        assert a2["has_output_device"] == a1["has_output_device"]
        assert a2["device_name"] == a1["device_name"]
        assert a2["channels"] == a1["channels"]
        # Cross-thread MTA safety
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            res = [f.result() for f in (ex.submit(uia.read_win32_audio_state) for _ in range(4))]
            assert all(isinstance(r, dict) and r["has_output_device"] == a1["has_output_device"] for r in res)

        async def _run_ro() -> None:
            cfg = BrainConfig()
            cfg.safety.require_local_session_approval = False
            rt = VeriPanePluginRuntime(
                config=cfg, embedded_core=False, enable_hud=False, audit_log_path=tmp_path / "audit.jsonl"
            )
            rt._ipc = _FakeIpc()
            rt.auth.revoke_one_time(reason="ro_v99")
            ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_sign_in_and_lock_policy_posture"}],
                verify_after=False,
            )
            assert ro["ok"]
            item = ro["results"][0]["sign_in_lock_policy_result"]
            assert item["ok"] and isinstance(item["unattended_lock_policy_safe"], bool)

        asyncio.run(_run_ro())


def test_repo_wide_100_percent_slotted_dataclasses_v99() -> None:
    total_slotted = 0
    unslotted: list[str] = []
    for pkg in (veripane_core_py, veripane_brain):
        for m in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
            for cname, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    unslotted.append(f"{mod.__name__}.{cname}")
    assert unslotted == [], f"Found unslotted dataclasses: {unslotted}"
    assert total_slotted >= 213

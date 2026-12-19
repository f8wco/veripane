"""Unit tests for VeriPane v0.96.0 (Round 94):
- 91st zero-coordinate primitive `read_windows_certificate_store_and_trust_posture`
- Lossless C-speed post-encode secret gate in `AuditLogger.record()`
- Direct Rust `ACTION_VALIDATOR` + O(1) `_LOW_LEVEL_ACTION_TYPES` dispatch + `_RISK_AUDIT_KINDS` linter guard
- Repo-wide 100.0% (`>= 207`, `0` unslotted) slotted dataclass invariant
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
from pydantic import ValidationError

import veripane_brain
import veripane_core_py
from veripane_brain.audit import AuditLogger
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsCertificateStoreAndTrustPostureOutcome,
    ReadWindowsCertificateStoreAndTrustPostureSpec,
    execute_read_windows_certificate_store_and_trust_posture,
    parse_read_windows_certificate_store_and_trust_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _LOW_LEVEL_ACTION_TYPES,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
    create_mcp_server,
)
from veripane_brain.playbook_linter import _RISK_AUDIT_KINDS, _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import (
    ACTION_ADAPTER,
    ACTION_VALIDATOR,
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
        self._fg = fg or ForegroundWindowInfo(hwnd=2024, pid=99, process_name="notepad.exe", window_title="Notes")

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v96", foreground=self._fg, elements=[])

    async def execute_action(self, act: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="req-v96-act",
            ok=True,
            dry_run=True,
            blocked_by_emergency_stop=False,
            message="dry_run",
        )

    async def close(self) -> None:
        pass


def test_parse_read_windows_certificate_store_and_trust_posture_spec_validation() -> None:
    s0 = parse_read_windows_certificate_store_and_trust_posture_spec(
        {"kind": "read_windows_certificate_store_and_trust_posture"}
    )
    assert isinstance(s0, ReadWindowsCertificateStoreAndTrustPostureSpec)
    assert not hasattr(s0, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        s0.expect_trust_store_healthy = True  # type: ignore[misc]

    s1 = parse_read_windows_certificate_store_and_trust_posture_spec(
        {
            "kind": "read_windows_certificate_store_and_trust_posture",
            "expect_trust_store_healthy": True,
            "expect_cryptsvc_running": True,
            "expect_root_auto_update_enabled": True,
            "expect_no_user_custom_root_cas": True,
            "expect_min_lm_root_ca_count": 20,
            "expect_max_disallowed_certs": 5,
            "expect_strict_padding_check": False,
        }
    )
    assert s1.expect_trust_store_healthy is True
    assert s1.expect_min_lm_root_ca_count == 20
    assert s1.expect_max_disallowed_certs == 5
    assert s1.expect_strict_padding_check is False

    for bad in (
        {"kind": "wrong_kind"},
        {"kind": "read_windows_certificate_store_and_trust_posture", "unknown_field": 1},
        {"kind": "read_windows_certificate_store_and_trust_posture", "expect_trust_store_healthy": "yes"},
        {"kind": "read_windows_certificate_store_and_trust_posture", "expect_min_lm_root_ca_count": True},
        {"kind": "read_windows_certificate_store_and_trust_posture", "expect_min_lm_root_ca_count": -1},
        {"kind": "read_windows_certificate_store_and_trust_posture", "expect_max_disallowed_certs": 20000},
        {"kind": "read_windows_certificate_store_and_trust_posture", "expect_strict_padding_check": 1},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_certificate_store_and_trust_posture_spec(bad)


def test_execute_read_windows_certificate_store_and_trust_posture_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    healthy_raw = {
        "cryptsvc_service_state": "running",
        "cryptsvc_start_type": "auto",
        "lm_root_ca_count": 39,
        "lm_intermediate_ca_count": 6,
        "lm_trusted_publisher_count": 0,
        "lm_disallowed_cert_count": 0,
        "user_custom_root_ca_count": 0,
        "user_personal_cert_count": 1,
        "root_auto_update_enabled": True,
        "disallowed_cert_auto_update_enabled": True,
        "strict_authenticode_padding_check_enabled": False,
        "has_user_custom_root_cas": False,
        "has_disallowed_certs": False,
        "has_trusted_publishers": False,
        "trust_store_healthy": True,
    }

    async def _run() -> None:
        # 1. Passing all assertions
        spec_ok = parse_read_windows_certificate_store_and_trust_posture_spec(
            {
                "kind": "read_windows_certificate_store_and_trust_posture",
                "expect_trust_store_healthy": True,
                "expect_cryptsvc_running": True,
                "expect_root_auto_update_enabled": True,
                "expect_no_user_custom_root_cas": True,
                "expect_min_lm_root_ca_count": 10,
                "expect_max_disallowed_certs": 0,
                "expect_strict_padding_check": False,
            }
        )
        out = await execute_read_windows_certificate_store_and_trust_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cert_trust_fn=lambda: healthy_raw,
        )
        assert isinstance(out, ReadWindowsCertificateStoreAndTrustPostureOutcome)
        assert not hasattr(out, "__dict__")
        assert out.ok and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["lm_root_ca_count"] == 39
        assert pub["trust_store_healthy"] is True

        # 2. Assertion failures (min roots, custom user roots, disallowed > max)
        spec_min = parse_read_windows_certificate_store_and_trust_posture_spec(
            {"kind": "read_windows_certificate_store_and_trust_posture", "expect_min_lm_root_ca_count": 50}
        )
        out_min = await execute_read_windows_certificate_store_and_trust_posture(
            spec_min, ipc=_FakeIpc(), gatekeeper=gk, is_emergency_stopped=lambda: False, native_cert_trust_fn=lambda: healthy_raw
        )
        assert not out_min.ok and out_min.error_code == "lm_root_ca_count_below_min"

        mitm_raw = dict(healthy_raw, user_custom_root_ca_count=2, has_user_custom_root_cas=True, lm_disallowed_cert_count=3, has_disallowed_certs=True)
        spec_cu = parse_read_windows_certificate_store_and_trust_posture_spec(
            {"kind": "read_windows_certificate_store_and_trust_posture", "expect_no_user_custom_root_cas": True}
        )
        out_cu = await execute_read_windows_certificate_store_and_trust_posture(
            spec_cu, ipc=_FakeIpc(), gatekeeper=gk, is_emergency_stopped=lambda: False, native_cert_trust_fn=lambda: mitm_raw
        )
        assert not out_cu.ok and out_cu.error_code == "user_custom_root_cas_present"

        spec_dis = parse_read_windows_certificate_store_and_trust_posture_spec(
            {"kind": "read_windows_certificate_store_and_trust_posture", "expect_max_disallowed_certs": 1}
        )
        out_dis = await execute_read_windows_certificate_store_and_trust_posture(
            spec_dis, ipc=_FakeIpc(), gatekeeper=gk, is_emergency_stopped=lambda: False, native_cert_trust_fn=lambda: mitm_raw
        )
        assert not out_dis.ok and out_dis.error_code == "disallowed_certs_above_max"

        # 3. Unavailable + E-STOP + Tier-3 password manager redaction
        out_unav = await execute_read_windows_certificate_store_and_trust_posture(
            ReadWindowsCertificateStoreAndTrustPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cert_trust_fn=lambda: None,
        )
        assert not out_unav.ok and out_unav.status == "unavailable"

        out_es = await execute_read_windows_certificate_store_and_trust_posture(
            ReadWindowsCertificateStoreAndTrustPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_cert_trust_fn=lambda: healthy_raw,
        )
        assert not out_es.ok and out_es.blocked_by_emergency_stop

        pw_ipc = _FakeIpc(
            ForegroundWindowInfo(hwnd=333, pid=77, process_name="1password.exe", window_title="1Password Vault")
        )
        out_t3 = await execute_read_windows_certificate_store_and_trust_posture(
            ReadWindowsCertificateStoreAndTrustPostureSpec(),
            ipc=pw_ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cert_trust_fn=lambda: healthy_raw,
        )
        assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted

    asyncio.run(_run())


def test_live_win32_cert_store_zero_pii_and_wiring_counts() -> None:
    assert len(_MCP_SEMANTIC_PARSERS) >= 91
    assert len(_SEMANTIC_PARSERS) >= 91
    assert len(_UNIFORM_READ_DISPATCH) >= 61
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 98
    assert ReadWindowsCertificateStoreAndTrustPostureSpec in _UNIFORM_READ_DISPATCH
    assert ReadWindowsCertificateStoreAndTrustPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsCertificateStoreAndTrustPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert "certificate_trust_posture_result" in _STEP_DURATION_KEY_SET

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_certificate_store_and_trust_posture

        raw = read_win32_windows_certificate_store_and_trust_posture()
        assert isinstance(raw, dict)
        assert isinstance(raw["lm_root_ca_count"], int) and raw["lm_root_ca_count"] >= 1
        assert raw["cryptsvc_service_state"] in (
            "running",
            "stopped",
            "start_pending",
            "stop_pending",
            "paused",
            "unknown",
        )
        assert isinstance(raw["root_auto_update_enabled"], bool)
        assert isinstance(raw["trust_store_healthy"], bool)
        # Strict zero-PII check: no cert CN, subject, issuer, thumbprint, serial, email, or user name
        serialized = json.dumps(raw).lower()
        values_serialized = json.dumps(list(raw.values())).lower()
        user_low = (os.environ.get("USERNAME") or "").strip().lower()
        for forbidden in ("cn=", "ou=", "thumbprint", "serial", "digicert", "globalsign", "verisign", "@", "c:\\"):
            assert forbidden not in serialized
        if len(user_low) >= 4:
            assert user_low not in values_serialized

    # Verify all 11 MCP tools remain intact
    async def _check_tools() -> None:
        rt = VeriPanePluginRuntime(config=BrainConfig(), embedded_core=False, enable_hud=False)
        srv = create_mcp_server(rt)
        tools = await srv.list_tools()
        assert len(tools) == 11

    asyncio.run(_check_tools())


def test_audit_post_encode_secret_gate_and_o1_dispatch_and_linter(tmp_path: Path) -> None:
    # 1. AuditLogger post-encode C-speed secret gate: lossless redaction across all 4 families
    log_file = tmp_path / "audit.jsonl"
    al = AuditLogger(log_file)
    clean_ent = al.record(event_type="test", tool="t", details={"step": 1, "ok": True, "msg": "clean payload"})
    assert clean_ent["details"]["msg"] == "clean payload"

    secrets = [
        "sk-" + "AbCdEf12345678901234",
        "AIza" + "0123456789abcdefghij0123456789ab",
        "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1",
        "github_pat_" + "1234567890_abcdefghij_1234",
    ]
    for s in secrets:
        ent = al.record(event_type="sec", tool="t", details={"nested": [{"val": f"tok={s}"}]})
        assert s not in json.dumps(ent)
        assert "[REDACTED]" in ent["details"]["nested"][0]["val"]
    disk_text = log_file.read_text(encoding="utf-8")
    for s in secrets:
        assert s not in disk_text

    # 2. Direct Rust ACTION_VALIDATOR parity with ACTION_ADAPTER
    valid_click = {"kind": "click", "x": 250, "y": 750, "button": "left", "clicks": 2}
    assert ACTION_VALIDATOR(valid_click) == ACTION_ADAPTER.validate_python(valid_click)
    with pytest.raises(ValidationError):
        ACTION_VALIDATOR({"kind": "click", "x": 9999, "y": 0})
    assert len(_LOW_LEVEL_ACTION_TYPES) == 8

    # 3. Playbook linter O(1) _RISK_AUDIT_KINDS guard preserves every Tier-2/Tier-3 check
    assert len(_RISK_AUDIT_KINDS) == 9
    rep_ok = validate_playbook_payload(
        {
            "name": "v96-clean",
            "actions": [
                {"kind": "read_windows_certificate_store_and_trust_posture", "expect_trust_store_healthy": True},
                {"kind": "click", "x": 500, "y": 500},
                {"kind": "hotkey", "keys": ["ctrl", "c"]},
                {"kind": "wait", "ms": 20},
            ],
        },
        strict=True,
    )
    assert rep_ok["ok"] and rep_ok["error_count"] == 0 and rep_ok["warning_count"] == 0

    rep_risk = validate_playbook_payload(
        {
            "name": "v96-risks",
            "actions": [
                {"kind": "launch_app", "app": "regedit"},
                {"kind": "file_dialog", "mode": "open", "path": r"C:\Users\demo\.ssh\id_ed25519"},
                {"kind": "hotkey", "keys": ["Shift", "Delete"]},
                {"kind": "focus_control", "target": "Pwd", "control_type": "PasswordBox"},
            ],
        }
    )
    err_codes = {e["code"] for e in rep_risk["errors"]}
    warn_codes = {w["code"] for w in rep_risk["warnings"]}
    assert "tier3_blocked_target" in err_codes
    assert "tier3_sensitive_path" in err_codes
    assert "tier3_password_control" in err_codes
    assert "tier2_dangerous_hotkey" in warn_codes

    # 4. Runtime O(1) low-level fast path + read_only_mode 91st primitive
    async def _run_rt() -> None:
        cfg = BrainConfig()
        cfg.safety.require_local_session_approval = False
        rt = VeriPanePluginRuntime(
            config=cfg, embedded_core=False, enable_hud=False, audit_log_path=tmp_path / "rt_audit.jsonl"
        )
        rt._ipc = _FakeIpc()
        rt.auth.grant_one_time(scope="all", duration_mode="session", client_name="test")
        res = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click", "x": 500, "y": 500},
                {"kind": "type_text", "text": "hello"},
                {"kind": "hotkey", "keys": ["ctrl", "s"]},
                {"kind": "wait", "ms": 10},
            ],
            verify_after=False,
        )
        assert res["ok"] and res["executed_count"] == 4
        if sys.platform == "win32":
            rt.auth.revoke_one_time(reason="ro_test")
            ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_certificate_store_and_trust_posture"}],
                verify_after=False,
            )
            assert ro["ok"] and ro["results"][0]["certificate_trust_posture_result"]["ok"]

    asyncio.run(_run_rt())


def test_repo_wide_100pct_slotted_dataclasses_preserved_v96() -> None:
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
    assert len(slotted) >= 207

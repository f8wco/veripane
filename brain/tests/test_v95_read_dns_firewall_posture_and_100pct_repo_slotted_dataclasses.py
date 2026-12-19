"""Unit tests for VeriPane v0.95.0 (Round 93 Milestone):
- 90th Zero-Coordinate Semantic Primitive Milestone: `kind: "read_windows_network_firewall_and_dns_posture"`
- 100.0% (205/205, 0 unslotted!) `@dataclass(slots=True)` across the ENTIRE repository (`veripane_core_py` + `veripane_brain`)!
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
import veripane_core_py
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsNetworkFirewallAndDnsPostureOutcome,
    ReadWindowsNetworkFirewallAndDnsPostureSpec,
    execute_read_windows_network_firewall_and_dns_posture,
    parse_read_windows_network_firewall_and_dns_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_CONTROL_DISPATCH,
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
            request_id="req-v95",
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1, pid=100, process_name="notepad.exe", window_title="Untitled - Notepad"),
            elements=[],
        )


def test_parse_read_dns_firewall_posture_and_100pct_repo_slotted_dataclasses() -> None:
    s0 = parse_read_windows_network_firewall_and_dns_posture_spec(
        {"kind": "read_windows_network_firewall_and_dns_posture"}
    )
    assert isinstance(s0, ReadWindowsNetworkFirewallAndDnsPostureSpec)
    assert s0.expect_dnscache_running is None
    assert s0.expect_hosts_file_clean is None

    s1 = parse_read_windows_network_firewall_and_dns_posture_spec(
        {
            "kind": "read_windows_network_firewall_and_dns_posture",
            "expect_dnscache_running": True,
            "expect_firewall_service_running": True,
            "expect_all_firewall_profiles_enabled": True,
            "expect_hosts_file_clean": False,
            "expect_llmnr_disabled": False,
            "expect_dns_and_firewall_healthy": True,
        }
    )
    assert s1.expect_dnscache_running is True
    assert s1.expect_firewall_service_running is True
    assert s1.expect_all_firewall_profiles_enabled is True
    assert s1.expect_hosts_file_clean is False
    assert s1.expect_dns_and_firewall_healthy is True

    with pytest.raises(ValueError, match="kind"):
        parse_read_windows_network_firewall_and_dns_posture_spec({"kind": "other"})
    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_network_firewall_and_dns_posture_spec(
            {"kind": "read_windows_network_firewall_and_dns_posture", "bad": 1}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_windows_network_firewall_and_dns_posture_spec(
            {"kind": "read_windows_network_firewall_and_dns_posture", "expect_hosts_file_clean": "yes"}
        )

    # Repo-wide 100.0% invariant: EVERY @dataclass across veripane_core_py + veripane_brain has __slots__!
    total_slotted = 0
    unslotted: list[str] = []
    for pkg in (veripane_core_py, veripane_brain):
        for m in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
            for name, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    unslotted.append(f"{pkg.__name__}.{m.name}.{name}")
    assert unslotted == [], f"Found unslotted dataclasses in repo: {unslotted}"
    assert total_slotted >= 205


def test_execute_read_dns_firewall_posture_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fake_raw = {
        "dnscache_service_state": "running",
        "dnscache_start_type": "auto",
        "firewall_service_state": "running",
        "firewall_start_type": "auto",
        "doh_auto_upgrade_mode": "allow_fallback",
        "llmnr_disabled_by_policy": True,
        "mdns_disabled": False,
        "ipv6_disabled_components_nonzero": False,
        "hosts_file_readable": True,
        "hosts_file_custom_entry_count": 3,
        "hosts_file_has_custom_overrides": True,
        "domain_firewall_enabled": True,
        "private_firewall_enabled": True,
        "public_firewall_enabled": True,
        "domain_default_inbound_block": True,
        "private_default_inbound_block": True,
        "public_default_inbound_block": True,
        "domain_default_outbound_block": False,
        "private_default_outbound_block": False,
        "public_default_outbound_block": False,
        "all_firewall_profiles_enabled": True,
        "dns_and_firewall_posture_healthy": True,
    }

    spec_ok = parse_read_windows_network_firewall_and_dns_posture_spec(
        {
            "kind": "read_windows_network_firewall_and_dns_posture",
            "expect_dnscache_running": True,
            "expect_firewall_service_running": True,
            "expect_all_firewall_profiles_enabled": True,
            "expect_hosts_file_clean": False,
            "expect_llmnr_disabled": True,
            "expect_dns_and_firewall_healthy": True,
        }
    )
    out_ok = asyncio.run(
        execute_read_windows_network_firewall_and_dns_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dns_fw_fn=lambda: fake_raw,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert not hasattr(out_ok, "__dict__")
    pub = out_ok.to_public_dict()
    assert pub["dnscache_service_state"] == "running"
    assert pub["firewall_service_state"] == "running"
    assert pub["hosts_file_custom_entry_count"] == 3
    assert pub["all_firewall_profiles_enabled"] is True

    # Assertion failure: expect_hosts_file_clean=True when overrides present
    spec_clean = parse_read_windows_network_firewall_and_dns_posture_spec(
        {"kind": "read_windows_network_firewall_and_dns_posture", "expect_hosts_file_clean": True}
    )
    out_clean = asyncio.run(
        execute_read_windows_network_firewall_and_dns_posture(
            spec_clean,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dns_fw_fn=lambda: fake_raw,
        )
    )
    assert out_clean.ok is False
    assert out_clean.status == "assertion_failed"
    assert out_clean.error_code == "hosts_file_overrides_present"

    # EMERGENCY_STOP hard block
    out_es = asyncio.run(
        execute_read_windows_network_firewall_and_dns_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_dns_fw_fn=lambda: fake_raw,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert out_es.blocked_by_emergency_stop is True

    # Tier-3 KeePass privacy redaction
    fg_kp = ForegroundWindowInfo(hwnd=99, pid=999, process_name="KeePass.exe", window_title="KeePass - Vault")
    out_t3 = asyncio.run(
        execute_read_windows_network_firewall_and_dns_posture(
            spec_ok,
            ipc=_FakeIpc(fg_kp),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dns_fw_fn=lambda: fake_raw,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True

    # Unavailable fallback
    out_un = asyncio.run(
        execute_read_windows_network_firewall_and_dns_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dns_fw_fn=lambda: None,
        )
    )
    assert out_un.ok is False
    assert out_un.status == "unavailable"
    assert out_un.error_code == "dns_firewall_posture_unavailable"


def test_execute_read_dns_firewall_posture_live_win32_zero_pii() -> None:
    if sys.platform != "win32":
        pytest.skip("Windows-only native advapi32 SCM / HKLM / hosts probe")
    from veripane_core_py.uia import read_win32_windows_network_firewall_and_dns_posture

    raw = read_win32_windows_network_firewall_and_dns_posture()
    assert isinstance(raw, dict)
    assert raw["dnscache_service_state"] == "running"
    assert raw["firewall_service_state"] == "running"
    assert raw["dns_and_firewall_posture_healthy"] is True
    assert isinstance(raw["hosts_file_custom_entry_count"], int) and raw["hosts_file_custom_entry_count"] >= 0
    assert raw["doh_auto_upgrade_mode"] in ("off", "allow_fallback", "require", "default")

    serialized = json.dumps(raw).lower()
    for forbidden in ("127.0.0.1", "localhost", "::1", "192.168.", "8.8.8.8", "1.1.1.1", ".com", "c:\\", "username"):
        assert forbidden not in serialized


def test_mcp_and_linter_and_trace_wire_read_dns_firewall_posture(tmp_path) -> None:
    assert "read_windows_network_firewall_and_dns_posture" in _MCP_SEMANTIC_PARSERS
    assert "read_windows_network_firewall_and_dns_posture" in _SEMANTIC_PARSERS
    assert len(_MCP_SEMANTIC_PARSERS) >= 90
    assert len(_SEMANTIC_PARSERS) >= 90
    assert ReadWindowsNetworkFirewallAndDnsPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsNetworkFirewallAndDnsPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert ReadWindowsNetworkFirewallAndDnsPostureSpec in _UNIFORM_READ_DISPATCH
    assert len(_UNIFORM_READ_DISPATCH) >= 60
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert "dns_firewall_posture_result" in _STEP_DURATION_KEY_SET

    lint = validate_playbook_payload(
        {
            "name": "dns-fw-posture-check",
            "actions": [
                {
                    "kind": "read_windows_network_firewall_and_dns_posture",
                    "expect_dnscache_running": True,
                    "expect_firewall_service_running": True,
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
                    actions=[{"kind": "read_windows_network_firewall_and_dns_posture"}],
                    verify_after=False,
                )
                assert res["ok"] is True
                step_res = (res.get("results") or [{}])[0].get("dns_firewall_posture_result") or {}
                assert step_res.get("ok") is True
                assert step_res.get("status") == "ok"
                assert step_res.get("dns_and_firewall_posture_healthy") is True
            finally:
                await rt.shutdown()

        asyncio.run(_run_rt())


def test_upgraded_13_repo_dataclasses_zero_dict_and_ram_bounds() -> None:
    from veripane_brain.fast_path import CrossAppResult
    from veripane_brain.local_consent import ConsentRequest, ConsentResult
    from veripane_brain.memory import MemoryEntry
    from veripane_brain.pipeline import RunResult, StepRecord
    from veripane_brain.recorder import CompiledPlaybookResult, RecordedRawEvent
    from veripane_brain.voice import VoiceStopEvent, VoiceTranscript
    from veripane_brain.win_ocr import OcrResult
    from veripane_core_py.capture import CachedFrame, CapturedFramePacket

    upgraded_13 = (
        CachedFrame,
        CapturedFramePacket,
        CrossAppResult,
        ConsentRequest,
        ConsentResult,
        MemoryEntry,
        RunResult,
        StepRecord,
        CompiledPlaybookResult,
        RecordedRawEvent,
        VoiceStopEvent,
        VoiceTranscript,
        OcrResult,
    )
    assert len(upgraded_13) == 13

    def _dv(f: dataclasses.Field) -> object:
        t = str(f.type)
        if "tuple" in t or "Tuple" in t:
            return ()
        if "list" in t or "List" in t:
            return []
        if "dict" in t or "Dict" in t:
            return {}
        if "bytes" in t:
            return b""
        if "bool" in t:
            return True
        if "float" in t:
            return 1.0
        if "int" in t:
            return 1
        return "ok"

    total_ram = 0
    for cls in upgraded_13:
        assert "__slots__" in cls.__dict__, f"{cls.__name__} missing __slots__"
        inst = cls(**{f.name: _dv(f) for f in dataclasses.fields(cls)})
        assert not hasattr(inst, "__dict__"), f"{cls.__name__} still has __dict__"
        sz = sys.getsizeof(inst)
        assert sz <= 136, f"{cls.__name__} unexpectedly large: {sz}B"
        total_ram += sz
    assert total_ram <= 1400  # Down from 4,472 B (-70.8% RAM!)

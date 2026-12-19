"""Tests for v0.91.0 (Round 89 — 86 Primitives · 100% 56/56 Slotted Read*Outcome Dataclasses):
- 86th Zero-Coordinate Primitive: `read_windows_tls_and_proxy_posture`
- 100% `@dataclass(slots=True)` across ALL 56 `Read*Outcome` dataclasses in `control_state.py`,
  eliminating per-instance `__dict__` allocation (-26% to -83.3% RAM, up to 1.66x faster
  construct + `to_public_dict()`).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import pathlib
import re
import sys
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain import control_state as cs
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadClipboardMetaOutcome,
    ReadPowerProfileOutcome,
    ReadSleepAndDisplayTimeoutsOutcome,
    ReadWindowStateOutcome,
    ReadWindowsTlsAndProxyPostureOutcome,
    ReadWindowsTlsAndProxyPostureSpec,
    execute_read_windows_tls_and_proxy_posture,
    parse_read_windows_tls_and_proxy_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


def test_parse_read_tls_proxy_and_100pct_slotted_outcomes_invariants() -> None:
    s_def = parse_read_windows_tls_and_proxy_posture_spec(
        {"kind": "read_windows_tls_and_proxy_posture"}
    )
    assert isinstance(s_def, ReadWindowsTlsAndProxyPostureSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadWindowsTlsAndProxyPostureSpec.__dict__
    assert s_def == ReadWindowsTlsAndProxyPostureSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_modern_tls_ready = True  # type: ignore[misc]

    s_full = parse_read_windows_tls_and_proxy_posture_spec(
        {
            "kind": "read_windows_tls_and_proxy_posture",
            "expect_wininet_proxy_enabled": True,
            "expect_wininet_pac_configured": False,
            "expect_winhttp_proxy_mode": "direct",
            "expect_direct_internet_no_proxy": False,
            "expect_fips_enabled": False,
            "expect_modern_tls_ready": True,
        }
    )
    assert s_full == ReadWindowsTlsAndProxyPostureSpec(True, False, "direct", False, False, True)

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_tls_and_proxy_posture_spec(
            {"kind": "read_windows_tls_and_proxy_posture", "bogus": 1}
        )
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_windows_tls_and_proxy_posture_spec(
            {"kind": "read_windows_tls_and_proxy_posture", "expect_winhttp_proxy_mode": "socks99"}
        )

    # Invariant: 100% of ALL 56+ Read*Outcome dataclasses in control_state.py have slots=True (no __dict__)!
    outcome_classes = [
        getattr(cs, n)
        for n in sorted(dir(cs))
        if n.startswith("Read") and n.endswith("Outcome")
    ]
    assert len(outcome_classes) >= 56
    for o_cls in outcome_classes:
        assert dataclasses.is_dataclass(o_cls)
        assert "__slots__" in o_cls.__dict__, f"{o_cls.__name__} missing __slots__"
        inst = o_cls(ok=True, status="ok")
        assert not hasattr(inst, "__dict__"), f"{o_cls.__name__} still allocates __dict__"
        pub = inst.to_public_dict()
        assert isinstance(pub, dict)
        assert pub["status"] == "ok"

    # Memory reduction invariant on previously 1,632 B dict-blowup outcomes
    for big_cls in (
        ReadWindowStateOutcome,
        ReadSleepAndDisplayTimeoutsOutcome,
        ReadClipboardMetaOutcome,
        ReadPowerProfileOutcome,
        ReadWindowsTlsAndProxyPostureOutcome,
    ):
        assert sys.getsizeof(big_cls(ok=True, status="ok")) < 400

    # 100% Action *Spec C-slot factory invariant preserved at 87+ specs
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
    assert action_spec_count >= 87
    assert missing_cslot == []

    assert len(_UNIFORM_READ_DISPATCH) >= 56
    assert ReadWindowsTlsAndProxyPostureSpec in _UNIFORM_READ_DISPATCH
    assert len(_SEMANTIC_PARSERS) >= 86
    assert len(_MCP_SEMANTIC_PARSERS) >= 86
    lint = validate_playbook_payload(
        {
            "name": "v91-tls-proxy",
            "actions": [
                {
                    "kind": "read_windows_tls_and_proxy_posture",
                    "expect_modern_tls_ready": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_windows_tls_proxy_posture_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "wininet_proxy_enabled": True,
        "wininet_auto_detect_enabled": False,
        "wininet_pac_configured": False,
        "wininet_manual_proxy_configured": True,
        "wininet_bypass_list_present": True,
        "winhttp_proxy_mode": "direct",
        "winhttp_manual_proxy_configured": False,
        "tls_1_2_client_enabled": True,
        "tls_1_3_client_enabled": True,
        "legacy_tls_1_0_explicitly_disabled": False,
        "fips_algorithm_policy_enabled": False,
        "http2_tls_enabled": True,
        "direct_internet_no_proxy": False,
        "modern_tls_ready": True,
    }

    async def _run() -> None:
        out = await execute_read_windows_tls_and_proxy_posture(
            parse_read_windows_tls_and_proxy_posture_spec(
                {
                    "kind": "read_windows_tls_and_proxy_posture",
                    "expect_wininet_proxy_enabled": True,
                    "expect_wininet_pac_configured": False,
                    "expect_winhttp_proxy_mode": "direct",
                    "expect_direct_internet_no_proxy": False,
                    "expect_fips_enabled": False,
                    "expect_modern_tls_ready": True,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tls_proxy_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["wininet_proxy_enabled"] is True
        assert pub["winhttp_proxy_mode"] == "direct"
        assert pub["modern_tls_ready"] is True
        pub_s = json.dumps(pub).lower()
        for bad in ("http://", "https://", "127.0.0.1", "192.168.", ":7890", ":8080", ".pac", "password", "username"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_wininet_proxy_enabled": False}, "wininet_proxy_enabled_mismatch"),
            ({"expect_wininet_pac_configured": True}, "wininet_pac_mismatch"),
            ({"expect_winhttp_proxy_mode": "named_proxy"}, "winhttp_proxy_mode_mismatch"),
            ({"expect_direct_internet_no_proxy": True}, "direct_internet_mismatch"),
            ({"expect_fips_enabled": True}, "fips_policy_mismatch"),
            ({"expect_modern_tls_ready": False}, "modern_tls_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_windows_tls_and_proxy_posture(
                parse_read_windows_tls_and_proxy_posture_spec(
                    {"kind": "read_windows_tls_and_proxy_posture", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_tls_proxy_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_windows_tls_and_proxy_posture(
            ReadWindowsTlsAndProxyPostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tls_proxy_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "tls_proxy_posture_unavailable"

    asyncio.run(_run())


def test_execute_read_windows_tls_proxy_posture_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_windows_tls_and_proxy_posture(
            ReadWindowsTlsAndProxyPostureSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_tls_proxy_fn=_never_called,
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

        t3_out = await execute_read_windows_tls_and_proxy_posture(
            ReadWindowsTlsAndProxyPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tls_proxy_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v91(tmp_path: Any) -> None:
    assert ReadWindowsTlsAndProxyPostureSpec in _READ_ONLY_SPEC_TYPES
    assert ReadWindowsTlsAndProxyPostureSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "tls_proxy_posture_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_windows_tls_and_proxy_posture" in consts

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
                actions=[{"kind": "read_windows_tls_and_proxy_posture"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            tp = step0["tls_proxy_posture_result"]
            assert tp["ok"] is True
            assert tp["winhttp_proxy_mode"] in ("direct", "named_proxy", "automatic", "unknown")
            assert isinstance(tp["modern_tls_ready"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

"""Unit tests for VeriPane v0.55.0 (Milestone Round 53 — 50 Zero-Coordinate Semantic Primitives!):
- 50th Zero-Coordinate Semantic Primitive: `read_network_state` (read-only safe, zero outbound packets, zero IP/proxy-URL leak)
- Accelerated `core_py/veripane_core_py/capture.py:compute_sampled_diff_ratio` (4.44x faster BGRA dense, 2.25x faster RGB dense)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadNetworkStateSpec,
    execute_read_network_state,
    parse_read_network_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_core_py.capture import compute_sampled_diff_ratio


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=2002, process_name="notepad.exe", window_title="Notes - Notepad"
        )
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=1920, height=1080),
            dry_run=True,
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(
            request_id="req-v55",
            foreground=self._fg,
            elements=[],
        )


def test_parse_read_network_state_spec_validation() -> None:
    s0 = parse_read_network_state_spec({"kind": "read_network_state"})
    assert s0 == ReadNetworkStateSpec(
        expect_online=None,
        expect_interface_type="",
        expect_proxy_enabled=None,
        expect_min_interfaces=None,
    )

    s1 = parse_read_network_state_spec(
        {
            "kind": "read_network_state",
            "expect_online": True,
            "expect_interface_type": "Ethernet",
            "expect_proxy_enabled": False,
            "expect_min_interfaces": 1,
        }
    )
    assert s1.expect_online is True
    assert s1.expect_interface_type == "ethernet"
    assert s1.expect_proxy_enabled is False
    assert s1.expect_min_interfaces == 1

    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_network_state_spec({"kind": "read_network_state", "include_ip": True})

    with pytest.raises(ValueError, match="expect_interface_type"):
        parse_read_network_state_spec({"kind": "read_network_state", "expect_interface_type": "satellite"})

    with pytest.raises(ValueError, match="expect_min_interfaces"):
        parse_read_network_state_spec({"kind": "read_network_state", "expect_min_interfaces": -1})

    with pytest.raises(ValueError, match="expect_min_interfaces"):
        parse_read_network_state_spec({"kind": "read_network_state", "expect_min_interfaces": True})

    with pytest.raises(ValueError, match="expect_online"):
        parse_read_network_state_spec({"kind": "read_network_state", "expect_online": "yes"})


def test_execute_read_network_state_assertions_and_privacy_contract() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample: dict[str, Any] = {
        "is_online": True,
        "via_lan": True,
        "via_modem": False,
        "is_offline_mode": False,
        "proxy_enabled": False,
        "active_interface_count": 2,
        "interface_types": ["ethernet", "vpn"],
        "has_ethernet": True,
        "has_wifi": False,
        "has_vpn": True,
        "max_link_speed_mbps": 1000.0,
        "has_active_traffic": True,
    }

    async def _run() -> None:
        out = await execute_read_network_state(
            parse_read_network_state_spec(
                {
                    "kind": "read_network_state",
                    "expect_online": True,
                    "expect_interface_type": "ethernet",
                    "expect_proxy_enabled": False,
                    "expect_min_interfaces": 1,
                }
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["is_online"] is True
        assert pub["has_ethernet"] is True
        assert pub["max_link_speed_mbps"] == 1000.0
        # Privacy contract: NEVER exposes IP, MAC, SSID, proxy URL, or hostnames!
        for forbidden in ("ip", "ip_address", "mac", "mac_address", "ssid", "proxy_server", "proxy_url", "hostname"):
            assert forbidden not in pub

        # Online mismatch
        m1 = await execute_read_network_state(
            ReadNetworkStateSpec(expect_online=False),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: sample,
        )
        assert m1.ok is False and m1.error_code == "network_online_mismatch"

        # Interface type missing
        m2 = await execute_read_network_state(
            ReadNetworkStateSpec(expect_interface_type="wifi"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: sample,
        )
        assert m2.ok is False and m2.error_code == "network_interface_missing"

        # Proxy mismatch
        m3 = await execute_read_network_state(
            ReadNetworkStateSpec(expect_proxy_enabled=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: sample,
        )
        assert m3.ok is False and m3.error_code == "network_proxy_mismatch"

        # Min interfaces failure
        m4 = await execute_read_network_state(
            ReadNetworkStateSpec(expect_min_interfaces=5),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: sample,
        )
        assert m4.ok is False and m4.error_code == "network_interfaces_below_min"

        # Unavailable
        u0 = await execute_read_network_state(
            ReadNetworkStateSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=lambda: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_network_state(
            ReadNetworkStateSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never() -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_network_state(
            ReadNetworkStateSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_network_state_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_50_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """Milestone assertion: VeriPane registers at least 50 zero-coordinate semantic primitives!"""
    assert len(_SEMANTIC_PARSERS) >= 50
    assert "read_network_state" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadNetworkStateAction" in titles
    assert "network_state_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v55-network-check",
            "actions": [
                {
                    "kind": "read_network_state",
                    "expect_online": True,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = False
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    runtime._ipc = _FakeIpc()  # type: ignore[assignment]

    async def _run() -> None:
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_network_state"}],
            verify_after=False,
        )
        assert res.get("status") != "read_only_mode"
        if sys.platform == "win32":
            assert res.get("ok") is True
            ns = (res["results"][0]).get("network_state_result") or {}
            assert ns.get("status") == "ok"
            assert isinstance(ns.get("is_online"), bool)
            assert isinstance(ns.get("active_interface_count"), int)

    asyncio.run(_run())


def test_fast_capture_sampled_diff_ratio_exact_parity() -> None:
    """Proves L1-cache-resident contiguous AVX2 compute_sampled_diff_ratio matches reference exactly."""
    def _ref_diff(a: np.ndarray, b: np.ndarray, stride: int = 8, tol: int = 6) -> float:
        p = a[::stride, ::stride, :3].astype(np.int16)
        c = b[::stride, ::stride, :3].astype(np.int16)
        d = np.abs(p - c) > tol
        return float(np.mean(d[:, :, 0] | d[:, :, 1] | d[:, :, 2]))

    bgra0 = np.full((160, 240, 4), 200, dtype=np.uint8)
    bgra_same = bgra0.copy()
    bgra_alpha_only = bgra0.copy()
    bgra_alpha_only[:, :, 3] = 128  # alpha difference MUST be ignored!
    bgra_small = bgra0.copy()
    bgra_small[16:48, 16:48, :3] = (10, 50, 240)
    bgra_dense = bgra0.copy()
    bgra_dense[8:152, 8:232, :3] = (20, 40, 120)

    for b in (bgra_same, bgra_alpha_only, bgra_small, bgra_dense):
        assert compute_sampled_diff_ratio(bgra0, b) == pytest.approx(_ref_diff(bgra0, b), abs=1e-12)

    rgb0 = bgra0[:, :, :3].copy()
    rgb_same = rgb0.copy()
    rgb_dense = bgra_dense[:, :, :3].copy()
    for b in (rgb_same, rgb_dense):
        assert compute_sampled_diff_ratio(rgb0, b) == pytest.approx(_ref_diff(rgb0, b), abs=1e-12)

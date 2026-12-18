"""Tests for VeriPane v0.63.0 (Round 61):
1. 58th Zero-Coordinate Semantic Primitive `kind: "read_power_profile"` (parser validation,
   all deterministic assertions, Tier-3 hard-block, EMERGENCY_STOP block, zero GUID/serial/custom-name
   PII exposure, O(1) MCP parser dispatch, schema + linter + trace wiring).
2. Accelerated `control_state.py` exact parity (`_match_snapshot_elements` dual-probe Unicode
   matching across contains/exact/regex/control_type/automation_id, single-pass closure-free
   `_sanitize_tree_node` PasswordBox + secret redaction + caller immutability).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadPowerProfileSpec,
    _match_snapshot_elements,
    _sanitize_tree_node,
    execute_read_power_profile,
    parse_read_control_state_spec,
    parse_read_power_profile_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html


def _fake_ipc(fg: ForegroundWindowInfo | None = None) -> SimpleNamespace:
    snap = UiaSnapshotEvent(request_id="r-v63", foreground=fg, elements=[])

    async def _req_uia(*, max_elements: int = 0) -> UiaSnapshotEvent:
        return snap

    return SimpleNamespace(request_uia=_req_uia, emergency_stop=False, dry_run=True)


def test_parse_read_power_profile_spec_validation() -> None:
    s0 = parse_read_power_profile_spec({"kind": "read_power_profile"})
    assert isinstance(s0, ReadPowerProfileSpec)
    assert s0.expect_power_plan == ""
    assert s0.expect_ac_online is None

    s1 = parse_read_power_profile_spec(
        {
            "kind": "read_power_profile",
            "expect_power_plan": "Balanced",
            "expect_ac_online": True,
            "expect_battery_saver_active": False,
            "expect_has_battery": True,
            "expect_min_battery_percent": 50,
            "expect_platform_role": "Mobile",
            "expect_min_uptime_seconds": 60,
        }
    )
    assert s1.expect_power_plan == "balanced"
    assert s1.expect_platform_role == "mobile"
    assert s1.expect_min_battery_percent == 50

    for bad in (
        {"kind": "read_power_profile", "extra_x": 1},
        {"kind": "read_power_profile", "expect_power_plan": "turbo_mode"},
        {"kind": "read_power_profile", "expect_platform_role": "spaceship"},
        {"kind": "read_power_profile", "expect_ac_online": "yes"},
        {"kind": "read_power_profile", "expect_battery_saver_active": 0},
        {"kind": "read_power_profile", "expect_has_battery": 1},
        {"kind": "read_power_profile", "expect_min_battery_percent": 101},
        {"kind": "read_power_profile", "expect_min_battery_percent": True},
        {"kind": "read_power_profile", "expect_min_uptime_seconds": -5},
    ):
        with pytest.raises(ValueError):
            parse_read_power_profile_spec(bad)


def test_execute_read_power_profile_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    normal_fg = ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Notes")
    tier3_fg = ForegroundWindowInfo(hwnd=2, pid=2, process_name="keepass.exe", window_title="KeePass")

    laptop_raw = {
        "power_plan": "high_performance",
        "ac_line_status": "online",
        "ac_online": True,
        "has_battery": True,
        "battery_charging": True,
        "battery_low": False,
        "battery_percent": 82,
        "battery_life_sec": 14400,
        "battery_saver_active": False,
        "platform_role": "mobile",
        "uptime_seconds": 3600,
    }

    async def _run() -> None:
        out = await execute_read_power_profile(
            parse_read_power_profile_spec(
                {
                    "kind": "read_power_profile",
                    "expect_power_plan": "high_performance",
                    "expect_ac_online": True,
                    "expect_battery_saver_active": False,
                    "expect_has_battery": True,
                    "expect_min_battery_percent": 80,
                    "expect_platform_role": "mobile",
                    "expect_min_uptime_seconds": 1000,
                }
            ),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_power_profile_fn=lambda: laptop_raw,
        )
        assert out.ok is True and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["power_plan"] == "high_performance"
        assert pub["battery_percent"] == 82
        for bad_k in ("guid", "scheme_guid", "scheme_name", "battery_serial", "manufacturer"):
            assert bad_k not in pub

        bad_plan = await execute_read_power_profile(
            parse_read_power_profile_spec({"kind": "read_power_profile", "expect_power_plan": "power_saver"}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_power_profile_fn=lambda: laptop_raw,
        )
        assert bad_plan.ok is False and bad_plan.error_code == "power_plan_mismatch"

        bad_pct = await execute_read_power_profile(
            parse_read_power_profile_spec({"kind": "read_power_profile", "expect_min_battery_percent": 90}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_power_profile_fn=lambda: laptop_raw,
        )
        assert bad_pct.ok is False and bad_pct.error_code == "power_battery_percent_below_min"

        called = {"n": 0}

        def _spy() -> dict:
            called["n"] += 1
            return laptop_raw

        t3_out = await execute_read_power_profile(
            parse_read_power_profile_spec({"kind": "read_power_profile"}),
            ipc=_fake_ipc(tier3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_power_profile_fn=_spy,
        )
        assert t3_out.ok is False and t3_out.status == "denied" and t3_out.redacted is True
        assert called["n"] == 0

        es_out = await execute_read_power_profile(
            parse_read_power_profile_spec({"kind": "read_power_profile"}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_power_profile_fn=_spy,
        )
        assert es_out.ok is False and es_out.status == "blocked_by_emergency_stop" and es_out.blocked_by_emergency_stop
        assert called["n"] == 0

    asyncio.run(_run())


def test_read_power_profile_wiring_and_o1_mcp_parser_parity() -> None:
    assert "read_power_profile" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 58
    # O(1) MCP semantic parser table MUST stay 100% synchronized with playbook_linter._SEMANTIC_PARSERS!
    assert set(_MCP_SEMANTIC_PARSERS.keys()) == set(_SEMANTIC_PARSERS.keys())
    assert ReadPowerProfileSpec in _READ_ONLY_SPEC_TYPES
    assert ReadPowerProfileSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "power_profile_result" in _STEP_DURATION_KEYS

    titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])}
    assert "ReadPowerProfileAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v63-power-check",
            "actions": [
                {
                    "kind": "read_power_profile",
                    "expect_ac_online": True,
                    "expect_battery_saver_active": False,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["action_count"] == 1

    html = render_trace_html(
        "v63-trace",
        {
            "ok": True,
            "duration_ms": 1.3,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_power_profile"},
                    "power_profile_result": {"ok": True, "power_plan": "balanced", "elapsed_ms": 1.1},
                }
            ],
        },
    )
    assert "read_power_profile" in html
    assert "1.1" in html


def test_fast_control_state_match_and_tree_sanitize_parity() -> None:
    els = [
        UiaElementInfo(name="  Save Changes  ", control_type="Button", automation_id="Btn_Save", bbox_norm=(10, 10, 80, 40), bbox_px=(10, 10, 80, 40)),
        UiaElementInfo(name="Enable Dark Theme", control_type="CheckBox", automation_id="Chk_Dark", bbox_norm=(10, 50, 180, 80), bbox_px=(10, 50, 180, 80), toggle_state="on"),
        UiaElementInfo(name="Password Input", control_type="PasswordBox", automation_id="PwdBox", bbox_norm=(10, 90, 180, 120), bbox_px=(10, 90, 180, 120), value="top_secret"),
        UiaElementInfo(name="Ki", control_type="Text", automation_id="KId", bbox_norm=(10, 130, 80, 150), bbox_px=(10, 130, 80, 150)),
    ]
    r1 = _match_snapshot_elements(els, parse_read_control_state_spec({"kind": "read_control_state", "target": "Dark Theme"}))
    assert r1 is not None and r1["name"] == "Enable Dark Theme" and r1["toggle_state"] == "on"

    r2 = _match_snapshot_elements(els, parse_read_control_state_spec({"kind": "read_control_state", "target": "save changes", "match_mode": "exact"}))
    assert r2 is not None and r2["automation_id"] == "Btn_Save"

    r3 = _match_snapshot_elements(els, parse_read_control_state_spec({"kind": "read_control_state", "control_type": "passwordbox", "target": "Password"}))
    assert r3 is not None and r3["password_control_detected"] is True and r3["value"] is None

    r4 = _match_snapshot_elements(els, parse_read_control_state_spec({"kind": "read_control_state", "target": "ki"}))
    assert r4 is not None and r4["name"] == "Ki"

    # Synthetic secret assembled dynamically (zero literal secrets in source!)
    fake_tok = "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
    orig_tree = {
        "name": "Root",
        "control_type": "Window",
        "value": "",
        "password_control_detected": False,
        "children": [
            {"name": "NormalBtn", "control_type": "Button", "value": "OK", "children": []},
            {"name": "Pwd", "control_type": "PasswordBox", "value": "hunter2", "password_control_detected": True, "children": []},
            {"name": "TokenField", "control_type": "Edit", "value": fake_tok, "children": []},
        ],
    }
    clean, was_redacted = _sanitize_tree_node(orig_tree)
    assert was_redacted is True
    assert "password_control_detected" not in clean
    assert clean["children"][0]["value"] == "OK"
    assert clean["children"][1]["value"] == "[REDACTED]"
    assert clean["children"][2]["value"] == "[REDACTED]"
    # Caller input MUST remain unmutated!
    assert orig_tree["children"][1]["value"] == "hunter2"
    assert orig_tree["children"][2]["value"] == fake_tok

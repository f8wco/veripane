from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    execute_read_control_state,
    parse_read_control_state_spec,
)
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    MonitorInfo,
    TypeTextAction,
    UiaElementInfo,
    UiaSnapshotEvent,
)
from veripane_brain.trace_report import _extract_step_duration_ms


@dataclass
class _FakeIpc:
    fg: ForegroundWindowInfo
    elements: list[UiaElementInfo] = field(default_factory=list)
    emergency_stop: bool = False
    hello: Any = field(
        default_factory=lambda: type(
            "_Hello",
            (),
            {"monitor": MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96)},
        )()
    )

    async def request_uia(self, max_elements: int = 120) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-cs", foreground=self.fg, elements=list(self.elements))


def test_parse_read_control_state_spec_validation() -> None:
    s1 = parse_read_control_state_spec(
        {
            "kind": "read_control_state",
            "target": "硬件资源",
            "control_type": "TreeItem",
            "expect_enabled": True,
            "expect_expand_state": "collapsed",
        }
    )
    assert s1.target == "硬件资源"
    assert s1.control_type == "TreeItem"
    assert s1.expect_enabled is True
    assert s1.expect_expand_state == "collapsed"

    s2 = parse_read_control_state_spec(
        {
            "kind": "read_control_state",
            "control_type": "Slider",
            "expect_range_min": 1,
            "expect_range_max": 100,
            "require_match": False,
        }
    )
    assert s2.require_match is False and s2.expect_range_min == 1.0 and s2.expect_range_max == 100.0

    for bad in (
        {"kind": "read_control_state"},
        {"kind": "read_control_state", "target": "x", "unknown": 1},
        {"kind": "read_control_state", "target": "x", "expect_toggle": "maybe"},
        {"kind": "read_control_state", "target": "x", "expect_expand_state": "open"},
        {"kind": "read_control_state", "target": "x", "expect_range_min": 50, "expect_range_max": 10},
        {"kind": "read_control_state", "target": "[", "match_mode": "regex"},
    ):
        with pytest.raises(ValueError):
            parse_read_control_state_spec(bad)


def test_execute_read_control_state_patterns_assertions_and_privacy() -> None:
    async def _run() -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        fg = ForegroundWindowInfo(hwnd=3333, pid=111, process_name="mspaint.exe", window_title="画图")
        ipc = _FakeIpc(fg=fg)

        mock_slider = {
            "found": True,
            "source_used": "com_uia_patterns",
            "matched_count": 1,
            "name": "大小",
            "control_type": "Slider",
            "automation_id": "SizeSlider",
            "bbox_norm": [10, 200, 35, 380],
            "center_norm": [22, 290],
            "is_enabled": True,
            "is_offscreen": False,
            "is_read_only": False,
            "value": None,
            "toggle_state": None,
            "is_selected": None,
            "expand_state": None,
            "range_value": 45.0,
            "range_min": 1.0,
            "range_max": 100.0,
            "supported_patterns": ["RangeValuePattern"],
            "password_control_detected": False,
        }

        # 1. Passing multi-assertion read
        out_ok = await execute_read_control_state(
            parse_read_control_state_spec(
                {
                    "kind": "read_control_state",
                    "target": "大小",
                    "control_type": "Slider",
                    "expect_enabled": True,
                    "expect_range_min": 10,
                    "expect_range_max": 60,
                }
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_inspect_fn=lambda _h, _m, _s: dict(mock_slider),
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert out_ok.control_state["range_value"] == 45.0
        assert out_ok.redacted is False

        # 2. Failing assertion reports exact reason
        out_fail = await execute_read_control_state(
            parse_read_control_state_spec(
                {"kind": "read_control_state", "target": "大小", "expect_range_min": 80}
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_inspect_fn=lambda _h, _m, _s: dict(mock_slider),
        )
        assert out_fail.ok is False
        assert out_fail.status == "assertion_failed"
        assert out_fail.assertion_failures

        # 3. Not found with require_match=False returns ok=True, found=False
        out_nf = await execute_read_control_state(
            parse_read_control_state_spec({"kind": "read_control_state", "target": "Missing", "require_match": False}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_inspect_fn=lambda _h, _m, _s: None,
        )
        assert out_nf.ok is True and out_nf.found is False and out_nf.status == "not_found"

        # 4. Synthetic secret inside Edit value is masked to [REDACTED]
        synth_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
        mock_edit = dict(mock_slider, name="TokenField", control_type="Edit", value=synth_secret, range_value=None)
        out_sec = await execute_read_control_state(
            parse_read_control_state_spec({"kind": "read_control_state", "target": "TokenField"}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_inspect_fn=lambda _h, _m, _s: dict(mock_edit),
        )
        assert out_sec.ok is True
        assert out_sec.redacted is True
        assert out_sec.control_state["value"] == "[REDACTED]"

        # 5. Tier-3 protected window (keepass.exe) denied & redacted before inspecting
        ipc_t3 = _FakeIpc(fg=ForegroundWindowInfo(hwnd=99, pid=9, process_name="keepass.exe", window_title="KeePass"))
        called = False

        def _never(_h: int, _m: Any, _s: Any) -> Any:
            nonlocal called
            called = True
            return mock_slider

        out_t3 = await execute_read_control_state(
            parse_read_control_state_spec({"kind": "read_control_state", "target": "Master"}),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_inspect_fn=_never,
        )
        assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False

        # 6. EMERGENCY_STOP aborts immediately
        out_es = await execute_read_control_state(
            parse_read_control_state_spec({"kind": "read_control_state", "target": "大小"}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_inspect_fn=_never,
        )
        assert out_es.ok is False and out_es.status == "blocked_by_emergency_stop" and called is False

    asyncio.run(_run())


def test_mcp_schema_11_tools_works_in_readonly_mode_and_linter(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True

        runtime = VeriPanePluginRuntime(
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
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            assert "ReadControlStateAction" in schema_str
            assert "read_control_state" in schema_str

            # Revoke One-Time Auth into read_only_mode -> read_control_state MUST STILL BE ALLOWED!
            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_readonly")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "read_control_state", "target": "NonExistentControl", "require_match": False}]
            )
            assert res_ro["status"] != "read_only_mode"
            assert res_ro["ok"] is True
            assert _extract_step_duration_ms({"control_state_result": {"elapsed_ms": 14.7}}) == 14.7
        finally:
            await runtime.shutdown()

    asyncio.run(_run())

    rep = validate_playbook_payload(
        {
            "name": "inspect_pb",
            "actions": [
                {"kind": "read_control_state", "target": "大小", "control_type": "Slider", "expect_enabled": True}
            ],
        },
        strict=True,
    )
    assert rep["ok"] is True and rep["semantic_ratio"] == 1.0


def test_fast_gatekeeper_bitmap_and_unrolled_prefilter_parity() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_safe = ForegroundWindowInfo(hwnd=1, pid=2, process_name="notepad.exe", window_title="记事本")
    fg_bank = ForegroundWindowInfo(hwnd=2, pid=3, process_name="msedge.exe", window_title="网上银行 - 转账")

    # Tier-3 title blacklist
    assert gk.evaluate(action=ClickAction(x=50, y=50), foreground=fg_bank).verdict == GateVerdict.DENY
    # Tier-3 CAPTCHA in screen_uia
    cap_uia = [UiaElementInfo(name="请完成图形验证码", control_type="Text", automation_id="", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 0, 0), is_enabled=True)]
    assert gk.evaluate(action=ClickAction(x=50, y=50), foreground=fg_safe, screen_uia=cap_uia).rule_id == "never_touch_captcha"
    # Tier-3 PasswordBox in screen_uia
    pwd_uia = [UiaElementInfo(name="", control_type="PasswordBox", automation_id="pwd", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 0, 0), is_enabled=True)]
    assert gk.evaluate(action=ClickAction(x=50, y=50), foreground=fg_safe, screen_uia=pwd_uia).rule_id == "never_touch_password"
    # Tier-2 dangerous click & read-only history exclusion
    assert gk.evaluate(action=ClickAction(x=50, y=50), foreground=fg_safe, target_text="永久删除").verdict == GateVerdict.REQUIRE_CONFIRMATION
    assert gk.evaluate(action=ClickAction(x=50, y=50), foreground=fg_safe, target_text="查看已删除项目").verdict == GateVerdict.ALLOW
    # Tier-2 dangerous typed command & safe typing
    assert gk.evaluate(action=TypeTextAction(text="rm -rf /tmp/x"), foreground=fg_safe).verdict == GateVerdict.REQUIRE_CONFIRMATION
    assert gk.evaluate(action=TypeTextAction(text="正常办公文本 2026"), foreground=fg_safe).verdict == GateVerdict.ALLOW

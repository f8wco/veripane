"""Round 34 (v0.36.0) tests: 31st Zero-Coordinate Primitive `read_focused_control` & Fast NL Planner."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    execute_read_focused_control,
    parse_read_focused_control_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.nl_planner import extract_math_expression, parse_natural_goal
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo


def _fake_ipc(fg: ForegroundWindowInfo | None) -> Any:
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440))
        emergency_stop = False

        async def request_uia(self, max_elements: int = 80) -> Any:
            return snap

    return _FakeIpc()


def test_parse_read_focused_control_spec_valid_and_invalid() -> None:
    s1 = parse_read_focused_control_spec({"kind": "read_focused_control"})
    assert s1.include_value is True
    assert s1.require_focused is True
    assert s1.expect_control_type == ""

    s2 = parse_read_focused_control_spec(
        {
            "kind": "read_focused_control",
            "include_value": False,
            "require_focused": False,
            "expect_control_type": "Edit",
            "expect_name_contains": "Search",
            "expect_automation_id": "search_box",
            "expect_value_contains": "hello",
        }
    )
    assert s2.include_value is False
    assert s2.require_focused is False
    assert s2.expect_control_type == "Edit"
    assert s2.expect_name_contains == "Search"
    assert s2.expect_automation_id == "search_box"
    assert s2.expect_value_contains == "hello"

    for bad in [
        {"kind": "read_focused_control", "include_value": "yes"},
        {"kind": "read_focused_control", "require_focused": 1},
        {"kind": "read_focused_control", "expect_control_type": 123},
        {"kind": "read_focused_control", "expect_name_contains": 99},
        {"kind": "read_focused_control", "unknown_flag": True},
    ]:
        with pytest.raises(ValueError):
            parse_read_focused_control_spec(bad)


def test_execute_read_focused_control_assertions_redaction_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    fg_ok = ForegroundWindowInfo(hwnd=333, pid=10, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _fake_ipc(fg_ok)

    def _mock_edit(_mon: Any, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "source_used": "com_uia_get_focused_element",
            "name": "查找什么",
            "control_type": "Edit",
            "automation_id": "204",
            "bbox_norm": [100, 800, 400, 840],
            "center_norm": [250, 820],
            "is_enabled": True,
            "is_offscreen": False,
            "has_keyboard_focus": True,
            "is_keyboard_focusable": True,
            "is_read_only": False,
            "value": "VeriPaneV36",
            "supported_patterns": ["ValuePattern"],
            "password_control_detected": False,
        }

    # 1. Passing read + inline assertions
    spec_ok = parse_read_focused_control_spec(
        {
            "kind": "read_focused_control",
            "expect_control_type": "edit",
            "expect_name_contains": "查找",
            "expect_automation_id": "204",
            "expect_value_contains": "VeriPane",
        }
    )
    out_ok = asyncio.run(
        execute_read_focused_control(
            spec_ok, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_focused_fn=_mock_edit
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert out_ok.found is True
    assert out_ok.redacted is False
    assert out_ok.focused_control["value"] == "VeriPaneV36"
    assert out_ok.foreground["process_name"] == "msinfo32.exe"

    # 2. Assertion failure reported clearly
    spec_bad = parse_read_focused_control_spec(
        {"kind": "read_focused_control", "expect_control_type": "Button", "expect_value_contains": "NOPE"}
    )
    out_fail = asyncio.run(
        execute_read_focused_control(
            spec_bad, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_focused_fn=_mock_edit
        )
    )
    assert out_fail.ok is False
    assert out_fail.status == "assertion_failed"
    assert len(out_fail.assertion_failures) == 2

    # 3. PasswordBox & API-key secret redaction
    syn_key = "sk-" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"

    def _mock_pwd(_mon: Any, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "name": "Password",
            "control_type": "PasswordBox",
            "automation_id": "pwd",
            "bbox_norm": [10, 10, 100, 30],
            "is_enabled": True,
            "value": "supersecret",
            "password_control_detected": True,
        }

    def _mock_secret_val(_mon: Any, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "name": "Notes",
            "control_type": "Edit",
            "automation_id": "ed",
            "bbox_norm": [10, 10, 100, 30],
            "is_enabled": True,
            "value": syn_key,
            "password_control_detected": False,
        }

    base_spec = parse_read_focused_control_spec({"kind": "read_focused_control"})
    out_pwd = asyncio.run(
        execute_read_focused_control(
            base_spec, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_focused_fn=_mock_pwd
        )
    )
    assert out_pwd.ok is True and out_pwd.redacted is True and out_pwd.focused_control["value"] == "[REDACTED]"

    out_sec = asyncio.run(
        execute_read_focused_control(
            base_spec, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_focused_fn=_mock_secret_val
        )
    )
    assert out_sec.ok is True and out_sec.redacted is True and out_sec.focused_control["value"] == "[REDACTED]"
    assert syn_key not in str(out_sec.to_public_dict())

    # 4. Tier-3 foreground (KeePass) hard deny — native reader NEVER invoked!
    called = False

    def _never(_mon: Any, _spec: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    fg_t3 = ForegroundWindowInfo(hwnd=999, pid=99, process_name="keepass.exe", window_title="KeePass")
    out_t3 = asyncio.run(
        execute_read_focused_control(
            base_spec, ipc=_fake_ipc(fg_t3), gatekeeper=gk, is_emergency_stopped=lambda: False, native_focused_fn=_never
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False

    # 5. EMERGENCY_STOP blocks immediately
    out_es = asyncio.run(
        execute_read_focused_control(
            base_spec, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: True, native_focused_fn=_never
        )
    )
    assert out_es.ok is False and out_es.blocked_by_emergency_stop is True and called is False


def test_mcp_schema_read_only_allowed_and_linter_for_read_focused_control(tmp_path: Path) -> None:
    lint = validate_playbook_payload(
        {
            "name": "focus_inspect",
            "actions": [
                {"kind": "read_focused_control", "expect_control_type": "Edit", "require_focused": False},
            ],
        }
    )
    assert lint["ok"] is True and lint["semantic_action_count"] == 1

    async def _check() -> None:
        async def _deny(_req: Any) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="ro")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        cfg.safety.auto_prompt_one_time_auth = True
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=True,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_deny,
        )
        try:
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11  # Backward-compatible 11 MCP tools
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            titles = {opt.get("title") for opt in perf.input_schema["properties"]["actions"]["items"]["oneOf"]}
            assert "ReadFocusedControlAction" in titles

            # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_focused_control!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro_allowed")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_focused_control", "require_focused": False}],
                verify_after=False,
            )
            # Must NOT be blocked by read_only_mode!
            assert res.get("status") != "read_only_mode"
            assert res.get("error_code") != "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())


def test_fast_nl_planner_and_then_fix_and_spoken_math() -> None:
    specs = parse_natural_goal(
        "jot down buy milk and then search for python ctypes uia and calculate 99 times 11"
    )
    assert specs[0].kind == "notepad_write"
    assert specs[0].params["text"] == "buy milk"  # Fixed zero-width lookahead "buy milkand" bug!
    assert specs[1].kind == "edge_search"

    specs_cn = parse_natural_goal("先在技术本里机一句测试一下，再用流览器搜北京美食，最后记算器算一千分成四份")
    assert [s.kind for s in specs_cn] == ["notepad_write", "edge_search", "calculator_eval"]
    assert specs_cn[2].params["expr"] == "1000/4"
    assert extract_math_expression("括号十五加二十五括号乘以四") == "(15+25)*4"
    assert extract_math_expression("三百零五乘以十二点五") == "305*12.5"

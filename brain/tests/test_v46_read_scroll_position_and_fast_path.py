"""Round 44 (v0.46.0 — 41 Zero-Coordinate Primitives!) unit tests:
- 41st Zero-Coordinate Primitive: `read_scroll_position` (COM UIA ScrollPattern 10004 + Win32 GetScrollInfo)
- `brain/veripane_brain/fast_path.py` bit-exact parity across Calculator display parser, Edge search verifier, and Win32 helper cache.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadScrollPositionSpec,
    execute_read_scroll_position,
    parse_read_scroll_position_spec,
)
from veripane_brain.fast_path import (
    _win32_helpers,
    is_edge_search_verified,
    parse_calculator_display_number,
    parse_calculator_raw_text,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.trace_report import _extract_step_duration_ms


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_secret() -> str:
    return "gh" + "p_" + ("K1j2H3g4F5" * 4)


def test_parse_read_scroll_position_spec_validation() -> None:
    s0 = parse_read_scroll_position_spec({"kind": "read_scroll_position"})
    assert s0 == ReadScrollPositionSpec()

    s1 = parse_read_scroll_position_spec(
        {
            "kind": "read_scroll_position",
            "target": "Main List",
            "control_type": "List",
            "automation_id": "LbRows",
            "match_mode": "exact",
            "index": 1,
            "require_scrollable": True,
            "expect_at_top": False,
            "expect_at_bottom": True,
            "expect_min_vertical_percent": 50.0,
            "expect_max_vertical_percent": 100,
        }
    )
    assert s1.target == "Main List"
    assert s1.control_type == "List"
    assert s1.automation_id == "LbRows"
    assert s1.require_scrollable is True
    assert s1.expect_at_top is False
    assert s1.expect_at_bottom is True
    assert s1.expect_min_vertical_percent == 50.0
    assert s1.expect_max_vertical_percent == 100.0

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_scroll_position_spec({"kind": "read_scroll_position", "extra": 1})
    with pytest.raises(ValueError, match="integer in \\[0, 30\\]"):
        parse_read_scroll_position_spec({"kind": "read_scroll_position", "index": 31})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_scroll_position_spec({"kind": "read_scroll_position", "target": "[bad", "match_mode": "regex"})
    with pytest.raises(ValueError, match="number in \\[0, 100\\]"):
        parse_read_scroll_position_spec({"kind": "read_scroll_position", "expect_min_vertical_percent": -1})
    with pytest.raises(ValueError, match="expect_min_vertical_percent must be <= expect_max_vertical_percent"):
        parse_read_scroll_position_spec(
            {
                "kind": "read_scroll_position",
                "expect_min_vertical_percent": 80,
                "expect_max_vertical_percent": 20,
            }
        )


def test_read_scroll_position_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_hwnd: int, _mon: Any, _spec: ReadScrollPositionSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"found": True}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Doc.txt")
    out_es = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_scroll_pos_fn=_reader,
        )
    )
    assert out_es.ok is False and out_es.status == "blocked_by_emergency_stop" and called is False

    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="1password.exe", window_title="1Password")
    out_t3 = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_scroll_pos_fn=_reader,
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False


def test_read_scroll_position_metrics_assertions_and_redaction() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="code.exe", window_title="Editor")
    sample = {
        "found": True,
        "source": "com_uia_scroll_pattern",
        "target_name": f"Log {_syn_secret()}",
        "control_type": "Document",
        "automation_id": "LogPane",
        "bbox_norm": [50, 80, 950, 920],
        "vertical_percent": 62.5,
        "horizontal_percent": 0.0,
        "vertical_view_size": 20.0,
        "horizontal_view_size": 100.0,
        "vertically_scrollable": True,
        "horizontally_scrollable": False,
        "is_at_top": False,
        "is_at_bottom": False,
        "is_at_left": True,
        "is_at_right": True,
    }

    out_ok = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(
                require_scrollable=True,
                expect_at_top=False,
                expect_at_bottom=False,
                expect_min_vertical_percent=50.0,
                expect_max_vertical_percent=75.0,
            ),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_scroll_pos_fn=lambda _h, _m, _s: sample,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert out_ok.vertical_percent == 62.5
    assert out_ok.vertical_view_size == 20.0
    assert out_ok.redacted is True
    assert out_ok.target_name == "[REDACTED]"

    # Assertion failure on expect_at_bottom=True
    out_fail = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(expect_at_bottom=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_scroll_pos_fn=lambda _h, _m, _s: sample,
        )
    )
    assert out_fail.ok is False and out_fail.status == "assertion_failed"

    # Not scrollable check
    non_scroll = {**sample, "vertically_scrollable": False, "horizontally_scrollable": False, "vertical_percent": None}
    out_ns = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(require_scrollable=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_scroll_pos_fn=lambda _h, _m, _s: non_scroll,
        )
    )
    assert out_ns.ok is False and out_ns.status == "not_scrollable"

    # Soft vs hard not_found
    out_soft = asyncio.run(
        execute_read_scroll_position(
            ReadScrollPositionSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_scroll_pos_fn=lambda _h, _m, _s: {"found": False},
        )
    )
    assert out_soft.ok is True and out_soft.status == "not_found"


def test_mcp_schema_11_tools_playbook_linter_and_trace_report() -> None:
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    srv = create_mcp_server(rt)
    tools = asyncio.run(srv.list_tools())
    assert len(tools) == 11
    kinds = {
        opt["properties"]["kind"]["const"]
        for opt in _ACTION_ITEM_JSON_SCHEMA["oneOf"]
        if isinstance(opt, dict) and "properties" in opt and "kind" in opt["properties"]
    }
    assert "read_scroll_position" in kinds

    lint = validate_playbook_payload(
        {
            "name": "Scroll Position Verify",
            "actions": [
                {"kind": "read_scroll_position", "require_scrollable": True, "expect_min_vertical_percent": 10},
            ],
        },
        strict=True,
    )
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_scroll_position"] == 1
    assert _extract_step_duration_ms({"scroll_position_result": {"elapsed_ms": 5.8}}) == 5.8


def test_fast_path_parsers_bit_exact_parity() -> None:
    assert parse_calculator_raw_text("显示为 600") == ("600", "显示为 600")
    assert parse_calculator_raw_text("Display is 1,234.56") == ("1234.56", "Display is 1,234.56")
    assert parse_calculator_raw_text("Display is −42.5") == ("-42.5", "Display is −42.5")
    assert parse_calculator_raw_text("显示为 1\u202f234\u202f567") == ("1234567", "显示为 1\u202f234\u202f567")
    assert parse_calculator_raw_text("1,5")[0] is None
    assert parse_calculator_raw_text("Cannot divide by zero")[0] is None
    assert parse_calculator_raw_text("NaN")[0] is None

    els = [
        UiaElementInfo(name="Seven", control_type="Button", automation_id="num7Button", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10)),
        UiaElementInfo(name="显示为 9,876", control_type="Text", automation_id="CalculatorResults", bbox_norm=(0, 0, 100, 30), bbox_px=(0, 0, 100, 30)),
    ]
    assert parse_calculator_display_number(els) == "9876"

    assert is_edge_search_verified("新建标签页 - Microsoft Edge", "VeriPane MCP - 搜索 - Microsoft Edge", "VeriPane MCP") is True
    assert is_edge_search_verified("新建标签页 - Microsoft Edge", "个人 - Microsoft Edge", "VeriPane") is False
    assert is_edge_search_verified("New Tab", "无法访问此页面 - Microsoft Edge", "VeriPane") is False
    assert _win32_helpers() is _win32_helpers()

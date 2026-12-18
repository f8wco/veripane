"""Round 45 (v0.47.0 — 42 Zero-Coordinate Primitives!) unit tests:
- 42nd Zero-Coordinate Primitive: `read_cursor_state` (Win32 GetCursorInfo + 14 IDC_* semantic cursor shapes)
- `core_py/veripane_core_py/input_exec.py` bit-exact parity for `should_use_clipboard_paste` & `map_key_name_to_vk`.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadCursorStateSpec,
    execute_read_cursor_state,
    parse_read_cursor_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_core_py.input_exec import map_key_name_to_vk, should_use_clipboard_paste


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def test_parse_read_cursor_state_spec_validation() -> None:
    s0 = parse_read_cursor_state_spec({"kind": "read_cursor_state"})
    assert s0 == ReadCursorStateSpec(expect_shape="", expect_not_busy=False, expect_visible=None)

    s1 = parse_read_cursor_state_spec(
        {"kind": "read_cursor_state", "expect_shape": "HAND", "expect_not_busy": True, "expect_visible": True}
    )
    assert s1.expect_shape == "hand"
    assert s1.expect_not_busy is True
    assert s1.expect_visible is True

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_cursor_state_spec({"kind": "read_cursor_state", "extra": 1})
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_shape": "laser"})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_not_busy": "yes"})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_visible": 1})


def test_read_cursor_state_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_mon: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"is_visible": True, "shape": "arrow", "point_norm": [500, 500], "point_px": [1280, 720]}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_cursor_fn=_reader,
        )
    )
    assert out_es.ok is False and out_es.status == "blocked_by_emergency_stop" and called is False

    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="bitwarden.exe", window_title="Bitwarden")
    out_t3 = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cursor_fn=_reader,
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False


def test_read_cursor_state_shapes_busy_guard_and_failures() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="msedge.exe", window_title="Docs")

    hand_raw = {
        "is_visible": True,
        "is_suppressed": False,
        "shape": "hand",
        "point_norm": [400, 300],
        "point_px": [1024, 432],
        "monitor_index": 0,
        "is_busy": False,
        "is_clickable": True,
        "is_text_input": False,
        "is_resize": False,
    }
    out_hand = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(expect_shape="hand", expect_not_busy=True, expect_visible=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cursor_fn=lambda _m: hand_raw,
        )
    )
    assert out_hand.ok is True
    assert out_hand.shape == "hand"
    assert out_hand.is_clickable is True
    assert out_hand.is_busy is False
    assert out_hand.to_public_dict()["point_norm"] == [400, 300]

    # Busy cursor blocked by expect_not_busy=True
    wait_raw = {**hand_raw, "shape": "wait", "is_busy": True, "is_clickable": False}
    out_busy = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(expect_not_busy=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cursor_fn=lambda _m: wait_raw,
        )
    )
    assert out_busy.ok is False
    assert out_busy.status == "assertion_failed"
    assert out_busy.error_code == "cursor_state_busy"

    # Wrong shape fails expect_shape
    out_wrong = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(expect_shape="ibeam"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cursor_fn=lambda _m: hand_raw,
        )
    )
    assert out_wrong.ok is False and out_wrong.status == "assertion_failed"

    # Read failure when native returns None
    out_fail = asyncio.run(
        execute_read_cursor_state(
            ReadCursorStateSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cursor_fn=lambda _m: None,
        )
    )
    assert out_fail.ok is False and out_fail.status == "read_failed"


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
    assert "read_cursor_state" in kinds

    lint = validate_playbook_payload(
        {
            "name": "Cursor Check",
            "actions": [
                {"kind": "read_cursor_state", "expect_not_busy": True, "expect_visible": True},
            ],
        },
        strict=True,
    )
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_cursor_state"] == 1
    assert _extract_step_duration_ms({"cursor_state_result": {"elapsed_ms": 0.85}}) == 0.85


def test_fast_input_exec_parity() -> None:
    assert should_use_clipboard_paste("VeriPane long string", "notepad.exe") is True
    assert should_use_clipboard_paste("中文", "notepad.exe") is True
    assert should_use_clipboard_paste("hi", "notepad.exe") is False
    assert should_use_clipboard_paste("1234567", "CalculatorApp.exe") is False
    assert should_use_clipboard_paste("bad\x07bell", "notepad.exe") is False
    assert should_use_clipboard_paste("ok\twith\nline\r", "") is True
    assert should_use_clipboard_paste("", "notepad.exe") is False

    assert map_key_name_to_vk("ctrl") == 0xA2
    assert map_key_name_to_vk("CTRL") == 0xA2
    assert map_key_name_to_vk(" Enter ") == 0x0D
    assert map_key_name_to_vk("a") == 0x41
    assert map_key_name_to_vk("Z") == 0x5A
    assert map_key_name_to_vk("0") == 0x30
    assert map_key_name_to_vk("f8") == 0x77
    assert map_key_name_to_vk("F12") == 0x7B
    assert map_key_name_to_vk("not_a_key") is None

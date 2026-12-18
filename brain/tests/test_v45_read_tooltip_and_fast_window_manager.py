"""Milestone Round 43 (v0.45.0 — 40 Zero-Coordinate Primitives!) unit tests:
- 40th Zero-Coordinate Primitive: `read_tooltip` (Win32 `tooltips_class32` + COM UIA `ToolTip 50022`)
- `brain/veripane_brain/window_manager.py` bit-exact single-pass `match_window_entry` & fast `_is_tier3_window` parity.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadTooltipSpec,
    execute_read_tooltip,
    parse_read_tooltip_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.window_manager import (
    FocusWindowSpec,
    WindowEntry,
    _is_tier3_window,
    _match_process_filter,
    match_window_entry,
)


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_secret() -> str:
    return "gh" + "o_" + ("Z9y8X7w6V5" * 4)


def test_parse_read_tooltip_spec_validation() -> None:
    s0 = parse_read_tooltip_spec({"kind": "read_tooltip"})
    assert s0 == ReadTooltipSpec(max_items=12, require_found=False, expect_contains="")

    s1 = parse_read_tooltip_spec(
        {"kind": "read_tooltip", "max_items": 5, "require_found": True, "expect_contains": "Save (Ctrl+S)"}
    )
    assert s1.max_items == 5
    assert s1.require_found is True
    assert s1.expect_contains == "Save (Ctrl+S)"

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_tooltip_spec({"kind": "read_tooltip", "bogus": 1})
    with pytest.raises(ValueError, match="integer in \\[1, 30\\]"):
        parse_read_tooltip_spec({"kind": "read_tooltip", "max_items": 31})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_tooltip_spec({"kind": "read_tooltip", "require_found": "yes"})
    with pytest.raises(ValueError, match="string required"):
        parse_read_tooltip_spec({"kind": "read_tooltip", "expect_contains": 123})


def test_read_tooltip_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_hwnd: int, _mon: Any, _spec: ReadTooltipSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"found": True, "items": []}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_tooltip_fn=_reader,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert called is False

    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="1password.exe", window_title="1Password")
    out_t3 = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tooltip_fn=_reader,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False


def test_read_tooltip_items_assertions_and_secret_redaction() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="code.exe", window_title="Editor")
    payload = {
        "found": True,
        "items": [
            {
                "text": "Format Document (Shift+Alt+F)",
                "class_name": "tooltips_class32",
                "automation_id": "",
                "bbox_norm": [300, 120, 460, 145],
                "source": "win32_tooltip",
            },
            {
                "text": f"Token: {_syn_secret()}",
                "class_name": "",
                "automation_id": "Tip2",
                "bbox_norm": [300, 160, 500, 185],
                "source": "com_uia_tooltip",
            },
        ],
    }

    out_ok = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(require_found=True, expect_contains="shift+alt+f"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tooltip_fn=lambda _h, _m, _s: payload,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert out_ok.count == 2
    assert out_ok.primary_text == "Format Document (Shift+Alt+F)"
    assert out_ok.redacted is True
    assert out_ok.texts[1] == "[REDACTED]"

    # Assertion failure
    out_fail = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(expect_contains="NonExistentTooltipText"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tooltip_fn=lambda _h, _m, _s: payload,
        )
    )
    assert out_fail.ok is False
    assert out_fail.status == "assertion_failed"
    assert out_fail.error_code == "tooltip_assertion_failed"

    # Soft vs hard not_found
    out_soft = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(require_found=False),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tooltip_fn=lambda _h, _m, _s: {"found": False, "items": []},
        )
    )
    assert out_soft.ok is True and out_soft.status == "not_found"

    out_hard = asyncio.run(
        execute_read_tooltip(
            ReadTooltipSpec(require_found=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tooltip_fn=lambda _h, _m, _s: {"found": False, "items": []},
        )
    )
    assert out_hard.ok is False and out_hard.error_code == "tooltip_not_found"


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
    assert "read_tooltip" in kinds
    assert len(kinds) >= 45

    lint = validate_playbook_payload(
        {
            "name": "Tooltip Verify",
            "actions": [{"kind": "read_tooltip", "require_found": True, "expect_contains": "Save"}],
        },
        strict=True,
    )
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_tooltip"] == 1
    assert _extract_step_duration_ms({"tooltip_result": {"elapsed_ms": 2.35}}) == 2.35


def test_fast_window_manager_match_and_tier3_parity() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    assert _is_tier3_window(
        ForegroundWindowInfo(hwnd=1, pid=1, process_name="1password.exe", window_title="Vault"), gk
    ) is True
    assert _is_tier3_window(
        ForegroundWindowInfo(hwnd=2, pid=2, process_name="notepad.exe", window_title="Notes.txt"), gk
    ) is False

    wins = [
        WindowEntry(
            hwnd=101, pid=10, process_name="Notepad.exe", window_title="Draft - Notepad",
            bbox_norm=(0, 0, 500, 500), is_minimized=True, is_foreground=False, raw_title="Draft - Notepad",
        ),
        WindowEntry(
            hwnd=102, pid=11, process_name="Notepad.exe", window_title="Notes - Notepad",
            bbox_norm=(0, 0, 500, 500), is_minimized=False, is_foreground=False, raw_title="Notes - Notepad",
        ),
        WindowEntry(
            hwnd=103, pid=12, process_name="ApplicationFrameHost.exe", window_title="计算器",
            bbox_norm=(0, 0, 400, 500), is_minimized=False, is_foreground=True, raw_title="计算器",
        ),
    ]
    # Visible non-minimized beats minimized
    m1 = match_window_entry(FocusWindowSpec(process_name="notepad"), wins)
    assert m1 is not None and m1.hwnd == 102
    # Friendly UWP Calculator alias matches ApplicationFrameHost by Chinese title
    m2 = match_window_entry(FocusWindowSpec(process_name="calc"), wins)
    assert m2 is not None and m2.hwnd == 103
    assert _match_process_filter("计算器", wins[2]) is True
    assert _match_process_filter("notepad", wins[2]) is False
    # Exact HWND filter
    m3 = match_window_entry(FocusWindowSpec(hwnd=101), wins)
    assert m3 is not None and m3.hwnd == 101

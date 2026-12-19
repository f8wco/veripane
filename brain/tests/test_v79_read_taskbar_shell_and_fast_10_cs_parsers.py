"""Unit tests for VeriPane v0.79.0 (Round 77):
- 74th Zero-Coordinate Primitive: `read_taskbar_and_shell_settings`
- Strict validation parity across all 10 optimized UI/control parsers in `control_state.py`
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.control_state import (
    ReadTaskbarAndShellSettingsSpec,
    execute_read_taskbar_and_shell_settings,
    parse_read_active_dialog_spec,
    parse_read_caret_position_spec,
    parse_read_control_state_spec,
    parse_read_control_tree_spec,
    parse_read_focused_control_spec,
    parse_read_pixel_color_spec,
    parse_read_progress_bar_spec,
    parse_read_status_bar_spec,
    parse_read_taskbar_and_shell_settings_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, *, max_elements: int = 0) -> Any:
        _ = max_elements
        return SimpleNamespace(
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1234, pid=42, process_name="notepad.exe", window_title="Notes"),
            elements=[],
        )


def test_parse_read_taskbar_and_shell_settings_spec_validation() -> None:
    s0 = parse_read_taskbar_and_shell_settings_spec({"kind": "read_taskbar_and_shell_settings"})
    assert isinstance(s0, ReadTaskbarAndShellSettingsSpec)
    assert s0.expect_taskbar_edge == ""
    assert s0.expect_auto_hide is None

    s1 = parse_read_taskbar_and_shell_settings_spec(
        {
            "kind": "read_taskbar_and_shell_settings",
            "expect_taskbar_edge": "BOTTOM",
            "expect_auto_hide": False,
            "expect_alignment": "CENTER",
            "expect_show_file_extensions": True,
            "expect_show_hidden_files": False,
        },
        index=1,
    )
    assert s1.expect_taskbar_edge == "bottom"
    assert s1.expect_auto_hide is False
    assert s1.expect_alignment == "center"
    assert s1.expect_show_file_extensions is True
    assert s1.expect_show_hidden_files is False

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_taskbar_and_shell_settings_spec(
            {"kind": "read_taskbar_and_shell_settings", "pinned_apps": True}
        )
    with pytest.raises(ValueError, match="bottom"):
        parse_read_taskbar_and_shell_settings_spec(
            {"kind": "read_taskbar_and_shell_settings", "expect_taskbar_edge": "middle"}
        )
    with pytest.raises(ValueError, match="center"):
        parse_read_taskbar_and_shell_settings_spec(
            {"kind": "read_taskbar_and_shell_settings", "expect_alignment": "right"}
        )


def test_execute_read_taskbar_and_shell_settings_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_tb = {
        "taskbar_edge": "bottom",
        "taskbar_rect_px": [0, 1392, 2560, 1440],
        "taskbar_rect_norm": [0, 967, 1000, 1000],
        "taskbar_width_px": 2560,
        "taskbar_height_px": 48,
        "taskbar_auto_hide": False,
        "taskbar_alignment": "center",
        "taskbar_size_mode": "medium",
        "multi_monitor_taskbar_enabled": True,
        "search_box_mode": "search_box",
        "task_view_button_visible": True,
        "widgets_button_visible": True,
        "show_file_extensions": False,
        "show_hidden_files": False,
    }

    out = asyncio.run(
        execute_read_taskbar_and_shell_settings(
            parse_read_taskbar_and_shell_settings_spec(
                {
                    "kind": "read_taskbar_and_shell_settings",
                    "expect_taskbar_edge": "bottom",
                    "expect_auto_hide": False,
                    "expect_alignment": "center",
                    "expect_show_file_extensions": False,
                    "expect_show_hidden_files": False,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_taskbar_fn=lambda: fake_tb,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["taskbar_edge"] == "bottom"
    assert pub["taskbar_height_px"] == 48
    assert pub["taskbar_alignment"] == "center"
    pub_s = json.dumps(pub).lower()
    for forbidden in ("pinned_apps", "recent_files", "jumplist", "username", "c:\\users"):
        assert forbidden not in pub_s

    # Assertion failure on edge mismatch
    fail_out = asyncio.run(
        execute_read_taskbar_and_shell_settings(
            parse_read_taskbar_and_shell_settings_spec(
                {"kind": "read_taskbar_and_shell_settings", "expect_taskbar_edge": "top"}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_taskbar_fn=lambda: fake_tb,
        )
    )
    assert fail_out.ok is False
    assert fail_out.status == "assertion_failed"
    assert fail_out.error_code == "taskbar_edge_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_taskbar_and_shell_settings(
            ReadTaskbarAndShellSettingsSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_taskbar_fn=lambda: fake_tb,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_taskbar_and_shell_settings(
            ReadTaskbarAndShellSettingsSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_taskbar_fn=lambda: fake_tb,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_taskbar_shell_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_taskbar_and_shell_settings" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 74
    assert ReadTaskbarAndShellSettingsSpec in _READ_ONLY_SPEC_TYPES
    assert ReadTaskbarAndShellSettingsSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "taskbar_shell_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_taskbar_and_shell_settings" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v79_taskbar_shell_check",
            "actions": [
                {
                    "kind": "read_taskbar_and_shell_settings",
                    "expect_taskbar_edge": "bottom",
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_10_control_state_parsers_strict_parity() -> None:
    cs = parse_read_control_state_spec({"kind": "read_control_state", "target": "Save", "expect_range_min": 0, "expect_range_max": 10})
    assert cs.target == "Save" and cs.expect_range_min == 0.0 and cs.expect_range_max == 10.0
    with pytest.raises(ValueError, match="cannot exceed"):
        parse_read_control_state_spec({"kind": "read_control_state", "target": "Vol", "expect_range_min": 50, "expect_range_max": 10})

    fc = parse_read_focused_control_spec({"kind": "read_focused_control", "expect_control_type": "Edit"})
    assert fc.expect_control_type == "Edit" and fc.include_value is True
    with pytest.raises(ValueError, match="boolean"):
        parse_read_focused_control_spec({"kind": "read_focused_control", "include_value": 1})

    ts = parse_read_text_selection_spec({"kind": "read_text_selection", "scope": "BOTH", "max_chars": 500})
    assert ts.scope == "both" and ts.max_chars == 500
    with pytest.raises(ValueError, match="scope"):
        parse_read_text_selection_spec({"kind": "read_text_selection", "scope": "bad"})

    ct = parse_read_control_tree_spec({"kind": "read_control_tree", "max_depth": 5, "root_target": "Main"})
    assert ct.max_depth == 5 and ct.root_target == "Main"
    with pytest.raises(ValueError, match="max_depth"):
        parse_read_control_tree_spec({"kind": "read_control_tree", "max_depth": 99})

    ad = parse_read_active_dialog_spec({"kind": "read_active_dialog", "require_dialog": True, "max_elements": 40})
    assert ad.require_dialog is True and ad.max_elements == 40
    with pytest.raises(ValueError, match="max_elements"):
        parse_read_active_dialog_spec({"kind": "read_active_dialog", "max_elements": 5})

    cp = parse_read_caret_position_spec({"kind": "read_caret_position", "require_caret": True})
    assert cp.require_caret is True and cp.include_uia_fallback is True
    with pytest.raises(ValueError, match="boolean"):
        parse_read_caret_position_spec({"kind": "read_caret_position", "require_caret": "yes"})

    sb = parse_read_status_bar_spec({"kind": "read_status_bar", "max_segments": 12, "expect_contains": " Ln 1 "})
    assert sb.max_segments == 12 and sb.expect_contains == "Ln 1"
    with pytest.raises(ValueError, match="max_segments"):
        parse_read_status_bar_spec({"kind": "read_status_bar", "max_segments": 0})

    pc = parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 100, "y": 200, "expect_hex": "#ff00aa"})
    assert pc.x == 100 and pc.y == 200 and pc.expect_hex == "#FF00AA"
    with pytest.raises(ValueError, match="together"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 100})

    pb = parse_read_progress_bar_spec({"kind": "read_progress_bar", "expect_min_percent": 10, "expect_max_percent": 90})
    assert pb.expect_min_percent == 10.0 and pb.expect_max_percent == 90.0
    with pytest.raises(ValueError, match="<="):
        parse_read_progress_bar_spec({"kind": "read_progress_bar", "expect_min_percent": 80, "expect_max_percent": 20})

    tt = parse_read_tooltip_spec({"kind": "read_tooltip", "max_items": 8, "expect_contains": "Save"})
    assert tt.max_items == 8 and tt.expect_contains == "Save"
    with pytest.raises(ValueError, match="max_items"):
        parse_read_tooltip_spec({"kind": "read_tooltip", "max_items": 99})

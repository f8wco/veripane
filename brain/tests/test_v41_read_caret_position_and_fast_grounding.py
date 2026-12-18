"""Round 39 (v0.41.0) unit tests:
- 36th Zero-Coordinate Primitive: `read_caret_position` (Win32 GetGUIThreadInfo + COM UIA TextPattern2::GetCaretRange)
- `grounding.py` single-pass zero-allocation O(N) UIA snap parity & `trace_report` duration keys
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadCaretPositionSpec,
    execute_read_caret_position,
    parse_read_caret_position_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.grounding import (
    INTERACTIVE_UIA_TYPES,
    find_matching_uia_element,
    snap_action_with_uia,
)
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, MoveAction, UiaElementInfo
from veripane_brain.trace_report import _extract_step_duration_ms


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_secret() -> str:
    return "sk-" + "proj-" + ("XyZ9876543" * 3)


def _legacy_find_matching_uia(
    x: int,
    y: int,
    uia_elements: list[UiaElementInfo],
    target_text: str = "",
    proximity_margin: int = 28,
) -> UiaElementInfo | None:
    def _in(bx, by, box, m=0):
        x1, y1, x2, y2 = box
        return (x1 - m) <= bx <= (x2 + m) and (y1 - m) <= by <= (y2 + m)

    def _d2(ax, ay, bx, by):
        return (ax - bx) ** 2 + (ay - by) ** 2

    enabled = [e for e in uia_elements if e.is_enabled]
    if not enabled:
        return None
    nt = target_text.strip().lower()
    if nt:
        tm = [
            e
            for e in enabled
            if (e.name and nt in e.name.lower()) or (e.automation_id and nt == e.automation_id.lower())
        ]
        nb = [e for e in tm if _in(x, y, e.bbox_norm, 120)]
        if nb:
            nb.sort(key=lambda e: (0 if e.control_type in INTERACTIVE_UIA_TYPES else 1, _d2(x, y, *e.center_norm), e.area_norm))
            return nb[0]
    ei = [e for e in enabled if e.control_type in INTERACTIVE_UIA_TYPES and _in(x, y, e.bbox_norm, 0)]
    if ei:
        ei.sort(key=lambda e: (e.area_norm, _d2(x, y, *e.center_norm)))
        return ei[0]
    ni = [e for e in enabled if e.control_type in INTERACTIVE_UIA_TYPES and _in(x, y, e.bbox_norm, proximity_margin)]
    if ni:
        ni.sort(key=lambda e: (_d2(x, y, *e.center_norm), e.area_norm))
        return ni[0]
    ea = [e for e in enabled if _in(x, y, e.bbox_norm, 0)]
    if ea:
        ea.sort(key=lambda e: e.area_norm)
        return ea[0]
    return None


def test_parse_read_caret_position_spec_validation() -> None:
    s0 = parse_read_caret_position_spec({"kind": "read_caret_position"})
    assert s0 == ReadCaretPositionSpec(include_uia_fallback=True, require_caret=False)

    s1 = parse_read_caret_position_spec(
        {"kind": "read_caret_position", "include_uia_fallback": False, "require_caret": True}
    )
    assert s1.include_uia_fallback is False
    assert s1.require_caret is True

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_caret_position_spec({"kind": "read_caret_position", "extra": 1})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_caret_position_spec({"kind": "read_caret_position", "require_caret": "true"})


def test_read_caret_position_estop_tier3_and_password_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_hwnd: int, _mon: Any, _spec: ReadCaretPositionSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"has_caret": True}

    fg_ok = ForegroundWindowInfo(hwnd=111, pid=11, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_caret_fn=_reader,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert called is False

    # Tier-3 foreground window -> blocked BEFORE native Win32/COM!
    fg_t3 = ForegroundWindowInfo(hwnd=222, pid=22, process_name="keepassxc.exe", window_title="KeePassXC")
    out_t3 = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_caret_fn=_reader,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False

    # Focused PasswordBox inside normal app -> hard denied!
    def _pwd_reader(_hwnd: int, _mon: Any, _spec: ReadCaretPositionSpec) -> dict[str, Any]:
        return {"password_control_detected": True, "focused_control_type": "PasswordBox"}

    out_pwd = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_caret_fn=_pwd_reader,
        )
    )
    assert out_pwd.ok is False
    assert out_pwd.status == "denied"
    assert out_pwd.rule_id == "tier3_password_control"
    assert out_pwd.redacted is True


def test_read_caret_position_found_missing_and_secret_scrub() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=333, pid=33, process_name="notepad.exe", window_title="Draft.txt")
    sec = _syn_secret()

    def _found(_hwnd: int, _mon: Any, _spec: ReadCaretPositionSpec) -> dict[str, Any]:
        return {
            "has_caret": True,
            "caret_blinking": True,
            "caret_rect_px": [320, 210, 321, 244],
            "caret_rect_norm": [125, 146, 125, 169],
            "caret_point_norm": [125, 157],
            "source_used": "com_uia_text_pattern2",
            "is_editing_text": True,
            "in_menu_mode": False,
            "in_popup_menu": False,
            "in_movesize": False,
            "hwnd_active": 333,
            "hwnd_focus": 334,
            "hwnd_caret": 0,
            "focused_class": "InputSiteWindowClass",
            "focused_control_type": "Document",
            "focused_name": f"Editor {sec}",
            "focused_automation_id": "RichEdit",
            "password_control_detected": False,
        }

    out = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(require_caret=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_caret_fn=_found,
        )
    )
    assert out.ok is True
    assert out.status == "caret_found"
    assert out.has_caret is True
    assert out.caret_blinking is True
    assert out.caret_point_norm == [125, 157]
    assert out.source_used == "com_uia_text_pattern2"
    assert out.focused_name == "[REDACTED]"
    assert out.redacted is True

    def _no_caret(_hwnd: int, _mon: Any, _spec: ReadCaretPositionSpec) -> dict[str, Any]:
        return {
            "has_caret": False,
            "caret_blinking": False,
            "caret_rect_px": [0, 0, 0, 0],
            "caret_rect_norm": [0, 0, 0, 0],
            "caret_point_norm": [0, 0],
            "source_used": "none",
            "is_editing_text": False,
            "in_menu_mode": True,
            "in_popup_menu": True,
            "in_movesize": False,
            "focused_control_type": "Button",
        }

    out_soft = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(require_caret=False),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_caret_fn=_no_caret,
        )
    )
    assert out_soft.ok is True
    assert out_soft.status == "no_caret"
    assert out_soft.in_menu_mode is True

    out_strict = asyncio.run(
        execute_read_caret_position(
            ReadCaretPositionSpec(require_caret=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_caret_fn=_no_caret,
        )
    )
    assert out_strict.ok is False
    assert out_strict.status == "no_caret"
    assert out_strict.error_code == "caret_not_found"


def test_read_caret_position_mcp_linter_and_trace_integration() -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])]
    assert "ReadCaretPositionAction" in titles

    pb = {"name": "Caret lint", "actions": [{"kind": "read_caret_position", "require_caret": False}]}
    lint = validate_playbook_payload(pb, strict=True)
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_caret_position"] == 1

    assert _extract_step_duration_ms({"active_dialog_result": {"elapsed_ms": 12.3}}) == 12.3
    assert _extract_step_duration_ms({"caret_position_result": {"elapsed_ms": 3.4}}) == 3.4

    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    srv = create_mcp_server(rt)
    assert srv is not None
    tools = asyncio.run(srv.list_tools())
    assert len(tools) == 11


def test_fast_grounding_single_pass_exact_parity() -> None:
    ctypes_pool = ["Button", "Text", "Edit", "MenuItem", "Pane", "ListItem", "CheckBox", "Group", "TabItem", "Custom"]
    els: list[UiaElementInfo] = []
    # Include overlapping boxes, identical areas (tie-breaking!), disabled controls, and nested containers
    els.append(
        UiaElementInfo(
            name="Outer Window Pane",
            control_type="Pane",
            automation_id="outer_pane",
            bbox_norm=(0, 0, 1000, 1000),
            bbox_px=(0, 0, 1000, 1000),
            is_enabled=True,
        )
    )
    for i in range(120):
        col = i % 10
        row = i // 10
        x1, y1 = col * 95 + 10, row * 75 + 10
        x2, y2 = x1 + 80, y1 + 55
        els.append(
            UiaElementInfo(
                name="Save Document" if i in (22, 57) else f"Control Item {i}",
                control_type=ctypes_pool[i % len(ctypes_pool)],
                automation_id=f"aid_{i}",
                bbox_norm=(x1, y1, x2, y2),
                bbox_px=(x1 * 2, y1 * 2, x2 * 2, y2 * 2),
                is_enabled=(i % 11 != 0),
            )
        )
    # Add two overlapping buttons with identical size/center to verify stable tie-breaking
    els.append(
        UiaElementInfo(
            name="TieBtnA",
            control_type="Button",
            automation_id="tie_a",
            bbox_norm=(300, 300, 340, 330),
            bbox_px=(300, 300, 340, 330),
            is_enabled=True,
        )
    )
    els.append(
        UiaElementInfo(
            name="TieBtnB",
            control_type="Button",
            automation_id="tie_b",
            bbox_norm=(300, 300, 340, 330),
            bbox_px=(300, 300, 340, 330),
            is_enabled=True,
        )
    )

    queries = [
        (680, 400, "Save Document"),
        (220, 180, "Save"),
        (320, 315, ""),
        (320, 315, "tie_b"),
        (230, 180, ""),
        (295, 190, ""),
        (12, 12, "NonExistent"),
        (5, 5, ""),
        (500, 500, "aid_45"),
        (950, 950, ""),
    ]
    for qx in range(20, 980, 97):
        for qy in range(25, 950, 113):
            queries.append((qx, qy, ""))

    for x, y, tgt in queries:
        got = find_matching_uia_element(x, y, els, target_text=tgt)
        exp = _legacy_find_matching_uia(x, y, els, target_text=tgt)
        assert got == exp, f"Mismatch at ({x},{y},{tgt!r}): got={got} exp={exp}"

    # Verify zero-copy fast path when already at center
    exact_click = ClickAction(x=320, y=315)
    g_exact = snap_action_with_uia(exact_click, els, target_text="TieBtnA")
    assert g_exact.snapped_via_uia is False
    assert g_exact.action is exact_click
    assert g_exact.matched_uia is not None and g_exact.matched_uia.name == "TieBtnA"

    # Verify snapping when offset from center
    off_move = MoveAction(x=312, y=310)
    g_off = snap_action_with_uia(off_move, els, target_text="TieBtnA")
    assert g_off.snapped_via_uia is True
    assert g_off.action.x == 320 and g_off.action.y == 315

"""Unit tests for VeriPane v0.78.0 (Round 76):
- 73rd Zero-Coordinate Primitive: `read_font_and_cleartype_settings`
- Strict validation parity across all 9 optimized standalone semantic action parsers
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.clipboard_ops import parse_clipboard_ops_spec
from veripane_brain.context_menu import parse_context_menu_spec
from veripane_brain.control_state import (
    ReadFontAndClearTypeSettingsSpec,
    execute_read_font_and_cleartype_settings,
    parse_read_font_and_cleartype_settings_spec,
)
from veripane_brain.file_dialog import parse_file_dialog_spec
from veripane_brain.form_filler import parse_fill_form_spec
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.menu_bar import parse_menu_bar_spec
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.slider_control import parse_set_slider_spec
from veripane_brain.tab_control import parse_select_tab_spec
from veripane_brain.table_reader import parse_read_table_spec
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.tree_control import parse_expand_tree_spec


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


def test_parse_read_font_and_cleartype_settings_spec_validation() -> None:
    s0 = parse_read_font_and_cleartype_settings_spec({"kind": "read_font_and_cleartype_settings"})
    assert isinstance(s0, ReadFontAndClearTypeSettingsSpec)
    assert s0.expect_cleartype is None
    assert s0.expect_subpixel_orientation == ""

    s1 = parse_read_font_and_cleartype_settings_spec(
        {
            "kind": "read_font_and_cleartype_settings",
            "expect_font_smoothing": True,
            "expect_cleartype": True,
            "expect_subpixel_orientation": "RGB",
            "expect_min_dpi_scale_percent": 100,
            "expect_max_dpi_scale_percent": 200,
            "expect_min_ui_font_pt": 8.5,
        },
        index=1,
    )
    assert s1.expect_font_smoothing is True
    assert s1.expect_cleartype is True
    assert s1.expect_subpixel_orientation == "rgb"
    assert s1.expect_min_dpi_scale_percent == 100
    assert s1.expect_max_dpi_scale_percent == 200
    assert s1.expect_min_ui_font_pt == 8.5

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_font_and_cleartype_settings_spec(
            {"kind": "read_font_and_cleartype_settings", "font_name": "Segoe UI"}
        )
    with pytest.raises(ValueError, match="rgb"):
        parse_read_font_and_cleartype_settings_spec(
            {"kind": "read_font_and_cleartype_settings", "expect_subpixel_orientation": "pentile"}
        )
    with pytest.raises(ValueError, match="exceed"):
        parse_read_font_and_cleartype_settings_spec(
            {
                "kind": "read_font_and_cleartype_settings",
                "expect_min_dpi_scale_percent": 200,
                "expect_max_dpi_scale_percent": 100,
            }
        )


def test_execute_read_font_and_cleartype_settings_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_ct = {
        "font_smoothing_enabled": True,
        "smoothing_type": "cleartype",
        "cleartype_enabled": True,
        "cleartype_contrast": 1200,
        "subpixel_orientation": "rgb",
        "system_dpi_x": 96,
        "system_dpi_y": 96,
        "dpi_scale_percent": 100,
        "ui_message_font_size_pt": 9.0,
        "ui_menu_font_size_pt": 9.0,
        "ui_caption_font_size_pt": 9.0,
        "scrollbar_width_px": 17,
        "caption_height_px": 22,
        "ocr_text_rendering_quality": "crisp_cleartype",
    }

    out = asyncio.run(
        execute_read_font_and_cleartype_settings(
            parse_read_font_and_cleartype_settings_spec(
                {
                    "kind": "read_font_and_cleartype_settings",
                    "expect_font_smoothing": True,
                    "expect_cleartype": True,
                    "expect_subpixel_orientation": "rgb",
                    "expect_min_dpi_scale_percent": 100,
                    "expect_max_dpi_scale_percent": 150,
                    "expect_min_ui_font_pt": 8.0,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_font_ct_fn=lambda: fake_ct,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["cleartype_enabled"] is True
    assert pub["subpixel_orientation"] == "rgb"
    assert pub["ocr_text_rendering_quality"] == "crisp_cleartype"
    pub_s = json.dumps(pub).lower()
    for forbidden in ("facename", "segoe", "font_path", "c:\\windows\\fonts"):
        assert forbidden not in pub_s

    # Assertion failure when ClearType is disabled
    fake_off = dict(fake_ct, font_smoothing_enabled=False, smoothing_type="none", cleartype_enabled=False, ocr_text_rendering_quality="aliased_unsmoothed")
    fail_out = asyncio.run(
        execute_read_font_and_cleartype_settings(
            parse_read_font_and_cleartype_settings_spec(
                {"kind": "read_font_and_cleartype_settings", "expect_cleartype": True}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_font_ct_fn=lambda: fake_off,
        )
    )
    assert fail_out.ok is False
    assert fail_out.status == "assertion_failed"
    assert fail_out.error_code == "cleartype_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_font_and_cleartype_settings(
            ReadFontAndClearTypeSettingsSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_font_ct_fn=lambda: fake_ct,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_font_and_cleartype_settings(
            ReadFontAndClearTypeSettingsSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_font_ct_fn=lambda: fake_ct,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_font_cleartype_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_font_and_cleartype_settings" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 73
    assert ReadFontAndClearTypeSettingsSpec in _READ_ONLY_SPEC_TYPES
    assert ReadFontAndClearTypeSettingsSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "font_cleartype_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_font_and_cleartype_settings" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v78_font_cleartype_check",
            "actions": [
                {
                    "kind": "read_font_and_cleartype_settings",
                    "expect_cleartype": True,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_9_standalone_module_parsers_strict_parity() -> None:
    # 1. form_filler
    ff = parse_fill_form_spec({"kind": "fill_form", "fields": [{"target": "Name", "value": "Alice"}, {"target": "Opt", "value": True, "field_type": "toggle"}]})
    assert len(ff.fields) == 2 and ff.fields[0].target == "Name" and ff.stop_on_error is True
    with pytest.raises(ValueError, match="slider"):
        parse_fill_form_spec({"kind": "fill_form", "fields": [{"target": "Vol", "value": True, "field_type": "slider"}]})

    # 2. menu_bar
    mb = parse_menu_bar_spec({"kind": "invoke_menu_bar", "path": ["File", "Save"]})
    assert mb.menu_path == ("File", "Save") and mb.menu_regexes == (None, None)
    mb_re = parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["File", "^Save"], "match_mode": "regex"})
    assert mb_re.menu_regexes[1] is not None
    with pytest.raises(ValueError, match="not both"):
        parse_menu_bar_spec({"kind": "invoke_menu_bar", "path": ["File"], "menu_path": ["Edit"]})

    # 3. tree_control
    et = parse_expand_tree_spec({"kind": "expand_tree", "path": ["This PC", "Docs"]})
    assert et.path == ("This PC", "Docs") and et.compiled_regexes == (None, None)
    with pytest.raises(ValueError, match="not both"):
        parse_expand_tree_spec({"kind": "expand_tree", "target": "A", "path": ["B"]})

    # 4. slider_control
    ss = parse_set_slider_spec({"kind": "set_slider", "target": "Volume", "percent": 50})
    assert ss.percent == 50.0 and ss.value is None and ss.clamp is True
    with pytest.raises(ValueError, match="not both"):
        parse_set_slider_spec({"kind": "set_slider", "value": 1, "percent": 50})

    # 5. tab_control
    st = parse_select_tab_spec({"kind": "select_tab", "target": "General"})
    assert st.target == "General" and st.index == 0
    with pytest.raises(ValueError, match="provide 'target' or explicit 'index'"):
        parse_select_tab_spec({"kind": "select_tab"})

    # 6. context_menu
    cm = parse_context_menu_spec({"kind": "context_menu", "target": "file.txt", "item": "Properties"})
    assert cm.menu_path == ("Properties",) and cm.menu_regexes == (None,)
    with pytest.raises(ValueError, match="not both"):
        parse_context_menu_spec({"kind": "context_menu", "item": "Copy", "menu_path": ["Copy"]})

    # 7. file_dialog
    fd = parse_file_dialog_spec({"kind": "file_dialog", "mode": "save", "path": r"C:\Temp\out.txt"})
    assert fd.mode == "save" and fd.overwrite is False and fd.verify_file is True
    with pytest.raises(ValueError, match="control characters"):
        parse_file_dialog_spec({"kind": "file_dialog", "mode": "open", "path": "a\nb.txt"})

    # 8. clipboard_ops
    co = parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "hello"})
    assert co.op == "write" and co.text == "hello" and co.max_chars == 8000
    with pytest.raises(ValueError, match="only valid"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read", "text": "nope"})

    # 9. table_reader
    rt = parse_read_table_spec({"kind": "read_table", "max_rows": 25})
    assert rt.max_rows == 25 and rt.include_headers is True
    with pytest.raises(ValueError, match="max_rows"):
        parse_read_table_spec({"kind": "read_table", "max_rows": 0})

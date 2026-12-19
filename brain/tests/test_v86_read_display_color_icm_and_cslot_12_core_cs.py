"""Tests for v0.86.0 (Round 84 — 81 Primitives):
- 81st Zero-Coordinate Primitive: `read_display_color_and_icm_profile`
- C `member_descriptor.__set__` fast slot factories across the first 12 core UI-inspection
  parsers in `control_state.py` (`read_control_state` through `read_cursor_state`).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadActiveDialogSpec,
    ReadCaretPositionSpec,
    ReadControlStateSpec,
    ReadControlTreeSpec,
    ReadCursorStateSpec,
    ReadDisplayColorAndIcmProfileSpec,
    ReadFocusedControlSpec,
    ReadPixelColorSpec,
    ReadProgressBarSpec,
    ReadScrollPositionSpec,
    ReadStatusBarSpec,
    ReadTextSelectionSpec,
    ReadTooltipSpec,
    execute_read_display_color_and_icm_profile,
    parse_read_active_dialog_spec,
    parse_read_caret_position_spec,
    parse_read_control_state_spec,
    parse_read_control_tree_spec,
    parse_read_cursor_state_spec,
    parse_read_display_color_and_icm_profile_spec,
    parse_read_focused_control_spec,
    parse_read_pixel_color_spec,
    parse_read_progress_bar_spec,
    parse_read_scroll_position_spec,
    parse_read_status_bar_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


def test_parse_read_display_color_icm_and_cslot_12_core_cs_parity() -> None:
    s_def = parse_read_display_color_and_icm_profile_spec({"kind": "read_display_color_and_icm_profile"})
    assert isinstance(s_def, ReadDisplayColorAndIcmProfileSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadDisplayColorAndIcmProfileSpec.__dict__
    assert s_def == ReadDisplayColorAndIcmProfileSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_true_color = True  # type: ignore[misc]

    s_full = parse_read_display_color_and_icm_profile_spec(
        {
            "kind": "read_display_color_and_icm_profile",
            "expect_true_color": True,
            "expect_color_filter_active": False,
            "expect_color_filter_mode": "none",
            "expect_magnifier_inversion": False,
            "expect_has_icm_profile": True,
            "expect_pixel_colors_untransformed": True,
        }
    )
    assert s_full == ReadDisplayColorAndIcmProfileSpec(True, False, "none", False, True, True)

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_display_color_and_icm_profile_spec(
            {"kind": "read_display_color_and_icm_profile", "bogus": 1}
        )
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_display_color_and_icm_profile_spec(
            {"kind": "read_display_color_and_icm_profile", "expect_color_filter_mode": "neon_rainbow"}
        )

    # All 12 core control_state C-slot factories parity + FrozenInstanceError
    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (parse_read_control_state_spec, {"kind": "read_control_state", "target": "Save"}, ReadControlStateSpec(target="Save")),
        (
            parse_read_control_state_spec,
            {"kind": "read_control_state", "target": "Save", "require_match": False, "expect_enabled": True},
            ReadControlStateSpec("Save", "", "", "contains", 0, False, True),
        ),
        (parse_read_focused_control_spec, {"kind": "read_focused_control"}, ReadFocusedControlSpec()),
        (
            parse_read_focused_control_spec,
            {"kind": "read_focused_control", "include_value": False, "expect_control_type": "Edit"},
            ReadFocusedControlSpec(False, True, "Edit", None, "", None),
        ),
        (parse_read_text_selection_spec, {"kind": "read_text_selection"}, ReadTextSelectionSpec()),
        (
            parse_read_text_selection_spec,
            {"kind": "read_text_selection", "scope": "document", "max_chars": 2000, "require_non_empty": True},
            ReadTextSelectionSpec("document", 2000, True, True, None),
        ),
        (parse_read_control_tree_spec, {"kind": "read_control_tree"}, ReadControlTreeSpec()),
        (parse_read_control_tree_spec, {"kind": "read_control_tree", "max_depth": 3}, ReadControlTreeSpec(max_depth=3)),
        (
            parse_read_control_tree_spec,
            {"kind": "read_control_tree", "max_depth": 2, "max_nodes": 30, "interactive_only": True},
            ReadControlTreeSpec(2, 30, False, True, "", "", ""),
        ),
        (parse_read_active_dialog_spec, {"kind": "read_active_dialog"}, ReadActiveDialogSpec()),
        (
            parse_read_active_dialog_spec,
            {"kind": "read_active_dialog", "require_dialog": True, "max_elements": 40},
            ReadActiveDialogSpec(True, True, True, 40),
        ),
        (parse_read_caret_position_spec, {"kind": "read_caret_position"}, ReadCaretPositionSpec()),
        (
            parse_read_caret_position_spec,
            {"kind": "read_caret_position", "include_uia_fallback": False, "require_caret": True},
            ReadCaretPositionSpec(False, True),
        ),
        (parse_read_status_bar_spec, {"kind": "read_status_bar"}, ReadStatusBarSpec()),
        (
            parse_read_status_bar_spec,
            {"kind": "read_status_bar", "max_segments": 10, "expect_contains": "UTF-8"},
            ReadStatusBarSpec(True, 10, False, "UTF-8"),
        ),
        (parse_read_pixel_color_spec, {"kind": "read_pixel_color", "x": 500, "y": 500}, ReadPixelColorSpec(500, 500)),
        (
            parse_read_pixel_color_spec,
            {"kind": "read_pixel_color", "x": 10, "y": 20, "radius_px": 2, "expect_hex": "#ffffff", "tolerance": 8},
            ReadPixelColorSpec(10, 20, "", "contains", 0, 2, "#FFFFFF", "", 8),
        ),
        (parse_read_progress_bar_spec, {"kind": "read_progress_bar"}, ReadProgressBarSpec()),
        (
            parse_read_progress_bar_spec,
            {"kind": "read_progress_bar", "target": "Install", "expect_min_percent": 10, "expect_max_percent": 90},
            ReadProgressBarSpec("Install", "contains", 16, False, 10.0, 90.0),
        ),
        (parse_read_tooltip_spec, {"kind": "read_tooltip"}, ReadTooltipSpec()),
        (
            parse_read_tooltip_spec,
            {"kind": "read_tooltip", "max_items": 5, "require_found": True, "expect_contains": "Save"},
            ReadTooltipSpec(5, True, "Save"),
        ),
        (parse_read_scroll_position_spec, {"kind": "read_scroll_position"}, ReadScrollPositionSpec()),
        (
            parse_read_scroll_position_spec,
            {"kind": "read_scroll_position", "require_scrollable": True, "expect_at_top": True},
            ReadScrollPositionSpec("", "", "", "contains", 0, True, True, None, None, None),
        ),
        (parse_read_cursor_state_spec, {"kind": "read_cursor_state"}, ReadCursorStateSpec()),
        (
            parse_read_cursor_state_spec,
            {"kind": "read_cursor_state", "expect_shape": "arrow", "expect_not_busy": True, "expect_visible": True},
            ReadCursorStateSpec("arrow", True, True),
        ),
    ]
    for fn, raw, expected in parity_cases:
        got = fn(raw)
        assert type(got) is type(expected)
        assert dataclasses.is_dataclass(got)
        assert got == expected
        assert hash(got) == hash(expected)
        with pytest.raises(FrozenInstanceError):
            setattr(got, got.__slots__[0], None)

    assert len(_SEMANTIC_PARSERS) >= 81
    assert len(_MCP_SEMANTIC_PARSERS) >= 81
    lint = validate_playbook_payload(
        {
            "name": "v86-color-icm",
            "actions": [
                {
                    "kind": "read_display_color_and_icm_profile",
                    "expect_pixel_colors_untransformed": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_display_color_and_icm_profile_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "bits_per_pixel": 32,
        "color_planes": 1,
        "color_resolution_bits": 24,
        "is_true_color": True,
        "has_icm_profile": True,
        "is_custom_non_srgb_icm": False,
        "color_filter_active": False,
        "color_filter_mode": "none",
        "magnifier_color_inversion_active": False,
        "system_window_contrast_ratio": 21.0,
        "pixel_colors_untransformed": True,
    }

    async def _run() -> None:
        out = await execute_read_display_color_and_icm_profile(
            parse_read_display_color_and_icm_profile_spec(
                {
                    "kind": "read_display_color_and_icm_profile",
                    "expect_true_color": True,
                    "expect_color_filter_active": False,
                    "expect_color_filter_mode": "none",
                    "expect_magnifier_inversion": False,
                    "expect_has_icm_profile": True,
                    "expect_pixel_colors_untransformed": True,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_color_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["bits_per_pixel"] == 32
        assert pub["is_true_color"] is True
        assert pub["color_filter_mode"] == "none"
        assert pub["system_window_contrast_ratio"] == 21.0
        assert pub["pixel_colors_untransformed"] is True
        pub_s = json.dumps(pub).lower()
        for bad in ("c:\\", ".icm", ".icc", "edid", "serial", "username"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_true_color": False}, "true_color_mismatch"),
            ({"expect_color_filter_active": True}, "color_filter_active_mismatch"),
            ({"expect_color_filter_mode": "grayscale"}, "color_filter_mode_mismatch"),
            ({"expect_magnifier_inversion": True}, "magnifier_inversion_mismatch"),
            ({"expect_has_icm_profile": False}, "icm_profile_mismatch"),
            ({"expect_pixel_colors_untransformed": False}, "pixel_colors_transformed_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_display_color_and_icm_profile(
                parse_read_display_color_and_icm_profile_spec(
                    {"kind": "read_display_color_and_icm_profile", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_color_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_display_color_and_icm_profile(
            ReadDisplayColorAndIcmProfileSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_color_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "display_color_icm_unavailable"

    asyncio.run(_run())


def test_execute_read_display_color_and_icm_profile_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_display_color_and_icm_profile(
            ReadDisplayColorAndIcmProfileSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_color_fn=_never_called,
        )
        assert es_out.ok is False
        assert es_out.status == "blocked_by_emergency_stop"
        assert es_out.blocked_by_emergency_stop is True
        assert called is False

        class _FakeIpc:
            async def request_uia(self, max_elements: int = 0) -> Any:
                _ = max_elements
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=999,
                        pid=4321,
                        process_name="KeePass.exe",
                        window_title="KeePass - Master Vault",
                    )
                )

        t3_out = await execute_read_display_color_and_icm_profile(
            ReadDisplayColorAndIcmProfileSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_color_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v86(tmp_path: Any) -> None:
    assert ReadDisplayColorAndIcmProfileSpec in _READ_ONLY_SPEC_TYPES
    assert ReadDisplayColorAndIcmProfileSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "display_color_icm_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_display_color_and_icm_profile" in consts

    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        rt = VeriPanePluginRuntime(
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
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_display_color_and_icm_profile"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            ci = step0["display_color_icm_result"]
            assert ci["ok"] is True
            assert ci["bits_per_pixel"] >= 24
            assert isinstance(ci["pixel_colors_untransformed"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

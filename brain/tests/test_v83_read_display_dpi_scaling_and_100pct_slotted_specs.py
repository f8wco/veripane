"""Unit tests for VeriPane v0.83.0 (Round 81 — 78 Primitives · 100% Slotted Specs Across All Modules):
- 78th Zero-Coordinate Primitive: `read_display_dpi_and_scaling_profile`
- 100% `__slots__` across ALL `*Spec` dataclasses in the entire `veripane_brain` package (`>= 80`)
- Strict validation parity for accelerated `parse_drag_text_spec`, `parse_read_text_spec`,
  `parse_set_toggle_spec`, `parse_wait_until_spec`, and `parse_assert_screen_spec`
"""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import json
import pkgutil
from types import SimpleNamespace
from typing import Any

import pytest

import veripane_brain
from veripane_brain.control_state import (
    ReadDisplayDpiAndScalingProfileSpec,
    execute_read_display_dpi_and_scaling_profile,
    parse_read_display_dpi_and_scaling_profile_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.text_grounding import (
    parse_click_text_spec,
    parse_drag_text_spec,
    parse_hover_text_spec,
    parse_read_text_spec,
    parse_scroll_until_spec,
    parse_select_option_spec,
    parse_set_toggle_spec,
    parse_type_into_spec,
)
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.wait_conditions import (
    parse_assert_screen_spec,
    parse_wait_until_spec,
)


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


def test_parse_read_display_dpi_and_scaling_profile_spec_validation() -> None:
    s0 = parse_read_display_dpi_and_scaling_profile_spec({"kind": "read_display_dpi_and_scaling_profile"})
    assert isinstance(s0, ReadDisplayDpiAndScalingProfileSpec)
    assert s0.expect_per_monitor_v2 is None
    assert s0.expect_primary_scale_percent is None
    assert s0.expect_max_scale_percent is None
    assert s0.expect_mixed_dpi_active is None
    assert s0.expect_fractional_scaling is None
    assert s0.expect_coordinate_mapping_safe is None

    s1 = parse_read_display_dpi_and_scaling_profile_spec(
        {
            "kind": "read_display_dpi_and_scaling_profile",
            "expect_per_monitor_v2": True,
            "expect_primary_scale_percent": 125,
            "expect_max_scale_percent": 150,
            "expect_mixed_dpi_active": False,
            "expect_fractional_scaling": True,
            "expect_coordinate_mapping_safe": True,
        },
        index=1,
    )
    assert s1.expect_per_monitor_v2 is True
    assert s1.expect_primary_scale_percent == 125
    assert s1.expect_max_scale_percent == 150
    assert s1.expect_mixed_dpi_active is False
    assert s1.expect_fractional_scaling is True
    assert s1.expect_coordinate_mapping_safe is True

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_display_dpi_and_scaling_profile_spec(
            {"kind": "read_display_dpi_and_scaling_profile", "include_edid": True}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_display_dpi_and_scaling_profile_spec(
            {"kind": "read_display_dpi_and_scaling_profile", "expect_per_monitor_v2": 1}
        )
    with pytest.raises(ValueError, match="500"):
        parse_read_display_dpi_and_scaling_profile_spec(
            {"kind": "read_display_dpi_and_scaling_profile", "expect_primary_scale_percent": 900}
        )


def test_execute_read_display_dpi_and_scaling_profile_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_dpi = {
        "process_dpi_awareness": "per_monitor_v2",
        "is_per_monitor_v2": True,
        "system_dpi": 96,
        "system_scale_percent": 100,
        "monitor_count": 1,
        "primary_effective_dpi": 96,
        "primary_scale_percent": 100,
        "primary_raw_dpi": 108,
        "min_scale_percent": 100,
        "max_scale_percent": 100,
        "any_fractional_scaling": False,
        "mixed_dpi_active": False,
        "virtual_desktop_rect_px": [0, 0, 2560, 1440],
        "coordinate_mapping_safe": True,
        "monitors": [
            {
                "index": 0,
                "is_primary": True,
                "rect_px": [0, 0, 2560, 1440],
                "work_rect_px": [0, 0, 2560, 1392],
                "width_px": 2560,
                "height_px": 1440,
                "effective_dpi_x": 96,
                "effective_dpi_y": 96,
                "scale_percent": 100,
                "raw_dpi_x": 108,
                "raw_dpi_y": 108,
            }
        ],
    }

    out = asyncio.run(
        execute_read_display_dpi_and_scaling_profile(
            parse_read_display_dpi_and_scaling_profile_spec(
                {
                    "kind": "read_display_dpi_and_scaling_profile",
                    "expect_per_monitor_v2": True,
                    "expect_primary_scale_percent": 100,
                    "expect_max_scale_percent": 150,
                    "expect_mixed_dpi_active": False,
                    "expect_fractional_scaling": False,
                    "expect_coordinate_mapping_safe": True,
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dpi_fn=lambda: fake_dpi,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["is_per_monitor_v2"] is True
    assert pub["primary_scale_percent"] == 100
    assert pub["primary_raw_dpi"] == 108
    pub_s = json.dumps(pub).lower()
    for forbidden in ("edid", "serial", "device_name", "szdevice", "friendly_name", "c:\\users"):
        assert forbidden not in pub_s

    # Assertion failure: scale mismatch
    fail_sc = asyncio.run(
        execute_read_display_dpi_and_scaling_profile(
            parse_read_display_dpi_and_scaling_profile_spec(
                {"kind": "read_display_dpi_and_scaling_profile", "expect_primary_scale_percent": 150}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dpi_fn=lambda: fake_dpi,
        )
    )
    assert fail_sc.ok is False
    assert fail_sc.status == "assertion_failed"
    assert fail_sc.error_code == "primary_scale_mismatch"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_display_dpi_and_scaling_profile(
            ReadDisplayDpiAndScalingProfileSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_dpi_fn=lambda: fake_dpi,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_display_dpi_and_scaling_profile(
            ReadDisplayDpiAndScalingProfileSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dpi_fn=lambda: fake_dpi,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_display_dpi_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_display_dpi_and_scaling_profile" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 78
    assert ReadDisplayDpiAndScalingProfileSpec in _READ_ONLY_SPEC_TYPES
    assert ReadDisplayDpiAndScalingProfileSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "dpi_scaling_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_display_dpi_and_scaling_profile" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v83_dpi_scaling_check",
            "actions": [
                {
                    "kind": "read_display_dpi_and_scaling_profile",
                    "expect_coordinate_mapping_safe": True,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_100pct_all_veripane_brain_specs_slotted_and_drag_text_parity() -> None:
    total = 0
    unslotted: list[str] = []
    for mod_info in pkgutil.iter_modules(veripane_brain.__path__):
        try:
            mod = importlib.import_module(f"veripane_brain.{mod_info.name}")
        except Exception:
            continue
        for name, cls in vars(mod).items():
            if (
                isinstance(cls, type)
                and name.endswith("Spec")
                and dataclasses.is_dataclass(cls)
                and cls.__module__ == mod.__name__
            ):
                total += 1
                if not hasattr(cls, "__slots__"):
                    unslotted.append(f"{mod.__name__}.{name}")
    assert total >= 80
    assert unslotted == [], f"Unslotted *Spec dataclasses found: {unslotted}"

    # Strict parity checks for rewritten drag_text + updated text_grounding/wait_conditions parsers
    dt = parse_drag_text_spec({"kind": "drag_text", "from_text": " Item A ", "to_text": " Folder B "})
    assert dt.from_text == "Item A" and dt.to_text == "Folder B" and dt.duration_ms == 250
    with pytest.raises(dataclasses.FrozenInstanceError):
        dt.from_text = "mutated"  # type: ignore[misc]
    dt2 = parse_drag_text_spec({"kind": "drag_text", "from_text": "Box", "dx_norm": 120, "dy_norm": -50, "button": "right"})
    assert dt2.dx_norm == 120 and dt2.dy_norm == -50 and dt2.button == "right"
    with pytest.raises(ValueError, match="dx_norm"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "Box"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "Box", "to_text": "Bin", "bogus": 1})

    rt = parse_read_text_spec({"kind": "read_text", "filter": " Total "})
    assert rt.source == "auto" and rt.filter == "Total" and rt.max_items == 40
    st = parse_set_toggle_spec({"kind": "set_toggle", "target": "Dark Mode", "state": "on"})
    assert st.target == "Dark Mode" and st.state == "on"
    assert parse_click_text_spec({"kind": "click_text", "text": "OK"}).text == "OK"
    assert parse_hover_text_spec({"kind": "hover_text", "text": "Help"}).text == "Help"
    assert parse_type_into_spec({"kind": "type_into", "target": "Name", "text": "Li"}).target == "Name"
    assert parse_scroll_until_spec({"kind": "scroll_until", "value": "Footer"}).value == "Footer"
    assert parse_select_option_spec({"kind": "select_option", "target": "Lang", "option": "EN"}).option == "EN"
    assert parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "Ready"}).value == "Ready"
    assert parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": "Done"}).value == "Done"

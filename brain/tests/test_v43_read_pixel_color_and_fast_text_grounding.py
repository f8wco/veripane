"""Round 41 (v0.43.0) unit tests:
- 38th Zero-Coordinate Primitive: `read_pixel_color` (pure-ctypes GDI pixel/patch sampler + HSL/color naming + assertions + Tier-3 shield)
- `brain/veripane_brain/text_grounding.py` lossless Unicode probe parity across ASCII, CJK, compact whitespace, Turkish 'İ', Kelvin 'K', Cyrillic, and regex.
"""

from __future__ import annotations

import asyncio
import re
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadPixelColorSpec,
    execute_read_pixel_color,
    parse_read_pixel_color_spec,
    rgb_to_hsl_and_name,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.text_grounding import (
    ClickTextSpec,
    TypeIntoSpec,
    _pick_contains_probe,
    select_best_input_uia_match,
    select_best_ocr_match,
    select_best_uia_match,
)
from veripane_brain.trace_report import _extract_step_duration_ms


class _FakeIpc:
    def __init__(
        self,
        fg: ForegroundWindowInfo | None,
        elements: list[UiaElementInfo] | None = None,
        monitor: Any = None,
    ) -> None:
        self.fg = fg
        self.elements = elements or []
        self.hello = SimpleNamespace(
            monitor=monitor
            or SimpleNamespace(left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96, is_primary=True)
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=self.elements[:max_elements] if max_elements else [])


def test_parse_read_pixel_color_spec_validation() -> None:
    s_xy = parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 500, "y": 250})
    assert s_xy == ReadPixelColorSpec(
        x=500,
        y=250,
        target="",
        match_mode="contains",
        index=0,
        radius_px=0,
        expect_hex="",
        expect_color_name="",
        tolerance=16,
    )

    s_tgt = parse_read_pixel_color_spec(
        {
            "kind": "read_pixel_color",
            "target": "Status Dot",
            "match_mode": "exact",
            "index": 1,
            "radius_px": 3,
            "expect_hex": "#22c55e",
            "expect_color_name": "GREEN",
            "tolerance": 20,
        }
    )
    assert s_tgt.target == "Status Dot"
    assert s_tgt.match_mode == "exact"
    assert s_tgt.index == 1
    assert s_tgt.radius_px == 3
    assert s_tgt.expect_hex == "#22C55E"
    assert s_tgt.expect_color_name == "green"
    assert s_tgt.tolerance == 20

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 10, "y": 10, "extra": True})
    with pytest.raises(ValueError, match="provide either 'target' or"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color"})
    with pytest.raises(ValueError, match="both 'x' and 'y'"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 100})
    with pytest.raises(ValueError, match="integer in \\[0, 1000\\]"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 1001, "y": 10})
    with pytest.raises(ValueError, match="integer in \\[0, 25\\]"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 10, "y": 10, "radius_px": 26})
    with pytest.raises(ValueError, match="#RRGGBB"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 10, "y": 10, "expect_hex": "red"})
    with pytest.raises(ValueError, match="must be one of"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 10, "y": 10, "expect_color_name": "magenta"})
    with pytest.raises(ValueError, match="integer in \\[0, 255\\]"):
        parse_read_pixel_color_spec({"kind": "read_pixel_color", "x": 10, "y": 10, "tolerance": -1})


@pytest.mark.parametrize(
    ("rgb", "expected_name", "expected_dark"),
    [
        ((255, 255, 255), "white", False),
        ((10, 12, 14), "black", True),
        ((128, 128, 128), "gray", False),
        ((220, 30, 30), "red", True),
        ((245, 130, 25), "orange", False),
        ((245, 225, 35), "yellow", False),
        ((34, 197, 94), "green", False),
        ((20, 200, 210), "cyan", False),
        ((35, 105, 235), "blue", True),
        ((155, 50, 220), "purple", True),
        ((235, 85, 175), "pink", True),
        ((120, 65, 25), "brown", True),
    ],
)
def test_rgb_to_hsl_and_name_all_12_buckets(
    rgb: tuple[int, int, int], expected_name: str, expected_dark: bool
) -> None:
    hsl, lum, cname, is_dark = rgb_to_hsl_and_name(*rgb)
    assert len(hsl) == 3
    assert 0.0 <= lum <= 255.0
    assert cname == expected_name
    assert is_dark is expected_dark


def test_read_pixel_color_estop_tier3_and_password_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _sampler(_x: int, _y: int, _r: int) -> tuple[int, int, int, int]:
        nonlocal called
        called = True
        return (34, 197, 94, 1)

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(x=500, y=500),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            sample_pixel_fn=_sampler,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert called is False

    # Tier-3 foreground window MUST hard-deny BEFORE touching GetDC/sampler!
    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="1password.exe", window_title="1Password")
    out_t3 = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(x=500, y=500),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False

    # PasswordBox UIA target MUST hard-deny BEFORE touching GetDC/sampler!
    pwd_el = UiaElementInfo(
        name="Secret Pin",
        control_type="PasswordBox",
        automation_id="PwdBox",
        bbox_norm=(100, 100, 300, 140),
        bbox_px=(256, 144, 768, 202),
        is_enabled=True,
    )
    out_pwd = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(target="Secret Pin"),
            ipc=_FakeIpc(fg_ok, elements=[pwd_el]),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler,
        )
    )
    assert out_pwd.ok is False
    assert out_pwd.status == "denied"
    assert out_pwd.rule_id == "tier3_password_control"
    assert called is False


def test_read_pixel_color_target_xy_assertions_and_failures() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="app.exe", window_title="Dashboard")
    dot_el = UiaElementInfo(
        name="Online Badge",
        control_type="Text",
        automation_id="BadgeOnline",
        bbox_norm=(400, 200, 440, 240),
        bbox_px=(1024, 288, 1126, 346),
        is_enabled=True,
    )
    recorded_pts: list[tuple[int, int, int]] = []

    def _sampler_green(px: int, py: int, rad: int) -> tuple[int, int, int, int]:
        recorded_pts.append((px, py, rad))
        return (34, 197, 94, (2 * rad + 1) ** 2)

    # Zero-coordinate UIA target resolution + expect_hex (with tolerance) + expect_color_name
    out_ok = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(
                target="Online Badge",
                radius_px=2,
                expect_hex="#28C05A",
                expect_color_name="green",
                tolerance=12,
            ),
            ipc=_FakeIpc(fg_ok, elements=[dot_el]),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler_green,
        )
    )
    assert out_ok.ok is True
    assert out_ok.status == "ok"
    assert out_ok.hex == "#22C55E"
    assert out_ok.color_name == "green"
    assert out_ok.sample_count == 25
    assert out_ok.point_norm == [420, 220]
    assert out_ok.target_name == "Online Badge"
    assert recorded_pts[-1][2] == 2
    pub = out_ok.to_public_dict()
    assert pub["hex"] == "#22C55E" and pub["rgb"] == [34, 197, 94]

    # Assertion failure on hex tolerance
    out_bad_hex = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(x=500, y=500, expect_hex="#FF0000", tolerance=16),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler_green,
        )
    )
    assert out_bad_hex.ok is False
    assert out_bad_hex.status == "assertion_failed"
    assert out_bad_hex.error_code == "pixel_color_assertion_failed"

    # Assertion failure on semantic color_name
    out_bad_name = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(x=500, y=500, expect_color_name="red"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler_green,
        )
    )
    assert out_bad_name.ok is False
    assert out_bad_name.status == "assertion_failed"

    # Target not found
    out_nf = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(target="Missing Widget"),
            ipc=_FakeIpc(fg_ok, elements=[dot_el]),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=_sampler_green,
        )
    )
    assert out_nf.ok is False
    assert out_nf.status == "target_not_found"

    # Sampler failure
    out_fail = asyncio.run(
        execute_read_pixel_color(
            ReadPixelColorSpec(x=10, y=10),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            sample_pixel_fn=lambda _x, _y, _r: None,
        )
    )
    assert out_fail.ok is False
    assert out_fail.status == "sample_failed"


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
    assert "read_pixel_color" in kinds
    assert len(kinds) >= 40

    lint = validate_playbook_payload(
        {
            "name": "Pixel Color Check",
            "actions": [
                {"kind": "read_pixel_color", "target": "Status", "radius_px": 2, "expect_color_name": "green"},
                {"kind": "read_pixel_color", "x": 500, "y": 500, "expect_hex": "#FFFFFF", "tolerance": 8},
            ],
        },
        strict=True,
    )
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_pixel_color"] == 2
    assert _extract_step_duration_ms({"pixel_color_result": {"elapsed_ms": 14.25}}) == 14.25


def test_fast_text_grounding_unicode_probe_parity() -> None:
    # Verify probe selection across invariant CJK, digits, rare ASCII, and pure 'i'/'k'/Cyrillic fallbacks
    assert _pick_contains_probe("保存更改") == ("改", "")
    assert _pick_contains_probe("itemlabel90") == ("0", "")
    assert _pick_contains_probe("savechanges") == ("v", "V")
    assert _pick_contains_probe("ikii") == ("", "")
    assert _pick_contains_probe("привет") == ("", "")

    els = [
        UiaElementInfo(
            name="  Save Changes  ",
            control_type="Button",
            automation_id="BtnSave",
            bbox_norm=(100, 200, 200, 240),
            bbox_px=(256, 288, 512, 346),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="保存 更改",
            control_type="Button",
            automation_id="BtnCnSave",
            bbox_norm=(220, 200, 320, 240),
            bbox_px=(563, 288, 819, 346),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="İstanbul",  # Turkish U+0130 'İ' -> 'i\u0307' on .lower()
            control_type="Button",
            automation_id="BtnTr",
            bbox_norm=(340, 200, 440, 240),
            bbox_px=(870, 288, 1126, 346),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="\u212aelvin",  # Kelvin sign U+212A 'K' -> 'k' on .lower()
            control_type="Button",
            automation_id="BtnK",
            bbox_norm=(460, 200, 560, 240),
            bbox_px=(1177, 288, 1433, 346),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="Привет мир",
            control_type="Button",
            automation_id="BtnRu",
            bbox_norm=(580, 200, 680, 240),
            bbox_px=(1484, 288, 1740, 346),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="Username 90",
            control_type="Text",
            automation_id="LblUser90",
            bbox_norm=(50, 300, 150, 330),
            bbox_px=(128, 432, 384, 475),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="",
            control_type="Edit",
            automation_id="InputUser90",
            bbox_norm=(165, 298, 360, 332),
            bbox_px=(422, 429, 921, 478),
            is_enabled=True,
        ),
    ]

    # Exact + trimmed whitespace + compact matching
    m, cnt = select_best_uia_match(els, ClickTextSpec(text="Save Changes"))
    assert m is not None and m.automation_id == "BtnSave" and cnt == 1

    m_compact, _ = select_best_uia_match(els, ClickTextSpec(text="SaveChanges"))
    assert m_compact is not None and m_compact.automation_id == "BtnSave"

    # CJK compact whitespace matching ("保存 更改" matches "保存更改")
    m_cjk, _ = select_best_uia_match(els, ClickTextSpec(text="保存更改"))
    assert m_cjk is not None and m_cjk.automation_id == "BtnCnSave"

    # Turkish 'İ' and Kelvin 'K' MUST NOT be false-rejected by probe!
    m_tr, _ = select_best_uia_match(els, ClickTextSpec(text="i"))
    assert m_tr is not None and m_tr.automation_id == "BtnTr"
    m_k, _ = select_best_uia_match(els, ClickTextSpec(text="k"))
    assert m_k is not None and m_k.automation_id == "BtnK"
    m_ru, _ = select_best_uia_match(els, ClickTextSpec(text="привет"))
    assert m_ru is not None and m_ru.automation_id == "BtnRu"

    # Regex mode
    m_rx, _ = select_best_uia_match(
        els, ClickTextSpec(text=r"save\s+ch", match_mode="regex", compiled_regex=re.compile(r"save\s+ch", re.I))
    )
    assert m_rx is not None and m_rx.automation_id == "BtnSave"

    # OCR parity (including CJK + Turkish + ASCII)
    boxes = [
        SimpleNamespace(text="  Save Changes  ", bbox_norm=(10, 10, 110, 35)),
        SimpleNamespace(text="保存 更改", bbox_norm=(10, 50, 110, 75)),
        SimpleNamespace(text="\u212a", bbox_norm=(10, 90, 50, 115)),
    ]
    b1, _ = select_best_ocr_match(boxes, ClickTextSpec(text="savechanges"))
    assert b1 is boxes[0]
    b2, _ = select_best_ocr_match(boxes, ClickTextSpec(text="保存更改"))
    assert b2 is boxes[1]
    b3, _ = select_best_ocr_match(boxes, ClickTextSpec(text="k"))
    assert b3 is boxes[2]

    # Input UIA match (adjacent Edit next to "Username 90")
    inp, strat, lbl, total = select_best_input_uia_match(els, TypeIntoSpec(target="Username 90", text="alice"))
    assert inp is not None and inp.automation_id == "InputUser90"
    assert strat == "adjacent_input" and lbl == "Username 90" and total == 1

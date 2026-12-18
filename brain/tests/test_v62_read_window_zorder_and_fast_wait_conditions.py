"""Tests for VeriPane v0.62.0 (Round 60):
1. 57th Zero-Coordinate Semantic Primitive `kind: "read_window_zorder"` (parser validation,
   exact 2D rectangle-union occlusion calculation with overlapping topmost windows, point-ownership
   hit-testing, Tier-3 foreground hard-block, background Tier-3 title auto-redaction, EMERGENCY_STOP,
   MCP schema + linter + trace wiring).
2. Accelerated `wait_conditions.py` exact parity (`_diff_ratio_3ch` BGRA dense/sparse/static + RGB
   dense/static, `_match_uia_elements` contains/exact/regex + Unicode edge cases).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import numpy as np
import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadWindowZOrderSpec,
    _zorder_rect_union_area,
    execute_read_window_zorder,
    parse_read_window_zorder_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html
from veripane_brain.wait_conditions import (
    _diff_ratio_3ch,
    _match_uia_elements,
    parse_assert_screen_spec,
    parse_wait_until_spec,
)


def _fake_ipc(fg: ForegroundWindowInfo | None = None) -> SimpleNamespace:
    snap = UiaSnapshotEvent(request_id="r-v62", foreground=fg, elements=[])

    async def _req_uia(*, max_elements: int = 0) -> UiaSnapshotEvent:
        return snap

    return SimpleNamespace(request_uia=_req_uia, emergency_stop=False, dry_run=True)


def test_parse_read_window_zorder_spec_validation() -> None:
    s0 = parse_read_window_zorder_spec({"kind": "read_window_zorder"})
    assert isinstance(s0, ReadWindowZOrderSpec)
    assert s0.max_windows == 25
    assert s0.at_x is None and s0.at_y is None

    s1 = parse_read_window_zorder_spec(
        {
            "kind": "read_window_zorder",
            "target_process": "notepad.exe",
            "target_title": "Untitled",
            "at_x": 500,
            "at_y": 400,
            "max_windows": 40,
            "expect_target_unoccluded": True,
            "expect_max_occluded_ratio": 0.15,
            "expect_target_is_top": True,
            "expect_point_process": "notepad",
            "expect_max_topmost_count": 2,
        }
    )
    assert s1.target_process == "notepad.exe"
    assert s1.at_x == 500 and s1.at_y == 400
    assert s1.expect_max_occluded_ratio == pytest.approx(0.15)

    for bad in (
        {"kind": "read_window_zorder", "unknown_field": 1},
        {"kind": "read_window_zorder", "at_x": 500},
        {"kind": "read_window_zorder", "at_y": 500},
        {"kind": "read_window_zorder", "at_x": -1, "at_y": 100},
        {"kind": "read_window_zorder", "at_x": 100, "at_y": 1001},
        {"kind": "read_window_zorder", "expect_point_process": "notepad.exe"},
        {"kind": "read_window_zorder", "max_windows": 0},
        {"kind": "read_window_zorder", "max_windows": 99},
        {"kind": "read_window_zorder", "expect_max_occluded_ratio": 1.5},
        {"kind": "read_window_zorder", "expect_max_occluded_ratio": True},
        {"kind": "read_window_zorder", "expect_target_unoccluded": "true"},
        {"kind": "read_window_zorder", "expect_target_is_top": 1},
        {"kind": "read_window_zorder", "expect_max_topmost_count": -1},
    ):
        with pytest.raises(ValueError):
            parse_read_window_zorder_spec(bad)


def test_execute_read_window_zorder_occlusion_union_point_and_tier3_safety() -> None:
    # Exact 2D rectangle union area (2 overlapping 100x100 squares overlapping by 50x100 => union = 15000, NOT 20000!)
    assert _zorder_rect_union_area([(0, 0, 100, 100), (50, 0, 150, 100)]) == 15000
    assert _zorder_rect_union_area([(0, 0, 100, 100), (0, 0, 100, 100)]) == 10000

    gk = PreActionGatekeeper(SafetyConfig())
    normal_fg = ForegroundWindowInfo(hwnd=300, pid=30, process_name="notepad.exe", window_title="Notes.txt - Notepad")
    tier3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="1password.exe", window_title="1Password Vault")

    # Stack (top -> bottom):
    # z=0: topmost popup covering [100..300, 100..200] (area inside target [100..500, 100..500] = 200*100 = 20,000)
    # z=1: background Tier-3 KeePass covering [200..400, 100..200] (overlaps z=0 by 100*100 -> union = 300*100 = 30,000 / 160,000 = 0.1875!)
    # z=2: target Notepad at [100..500, 100..500] (area = 400*400 = 160,000)
    sample_raw = {
        "foreground_hwnd": 300,
        "primary_width_px": 1000,
        "primary_height_px": 1000,
        "windows": [
            {
                "z_index": 0,
                "hwnd": 100,
                "pid": 10,
                "process_name": "toast.exe",
                "window_title": "Floating Alert",
                "is_foreground": False,
                "is_topmost": True,
                "rect_px": [100, 100, 300, 200],
            },
            {
                "z_index": 1,
                "hwnd": 200,
                "pid": 20,
                "process_name": "keepass.exe",
                "window_title": "My Secret Vault.kdbx",
                "is_foreground": False,
                "is_topmost": False,
                "rect_px": [200, 100, 400, 200],
            },
            {
                "z_index": 2,
                "hwnd": 300,
                "pid": 30,
                "process_name": "notepad.exe",
                "window_title": "Notes.txt - Notepad",
                "is_foreground": True,
                "is_topmost": False,
                "rect_px": [100, 100, 500, 500],
            },
        ],
    }

    async def _run() -> None:
        # 1. Exact union occlusion + background Tier-3 title redaction + point ownership
        out = await execute_read_window_zorder(
            parse_read_window_zorder_spec(
                {
                    "kind": "read_window_zorder",
                    "target_process": "notepad",
                    "at_x": 150,
                    "at_y": 150,
                    "expect_point_process": "toast.exe",
                    "expect_max_occluded_ratio": 0.20,
                    "expect_max_topmost_count": 1,
                }
            ),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_window_zorder_fn=lambda _m: sample_raw,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["target_z_index"] == 2
        assert pub["target_occluded"] is True
        assert pub["target_occluded_by_topmost"] is True
        assert pub["target_occluded_ratio"] == pytest.approx(0.1875, abs=1e-4)
        assert pub["topmost_count"] == 1
        assert pub["redacted_window_count"] == 1
        assert pub["window_at_point"]["process_name"] == "toast.exe"
        # KeePass title MUST be redacted everywhere!
        kp = next(w for w in pub["windows"] if w["process_name"] == "keepass.exe")
        assert kp["window_title"] == "[REDACTED_TIER3]"
        assert kp["blocked_tier3"] is True
        kp_occ = next(w for w in pub["occluding_windows"] if w["process_name"] == "keepass.exe")
        assert kp_occ["window_title"] == "[REDACTED_TIER3]"

        # Point on unoccluded lower half of Notepad -> owned by notepad.exe
        out_pt = await execute_read_window_zorder(
            parse_read_window_zorder_spec(
                {
                    "kind": "read_window_zorder",
                    "at_x": 300,
                    "at_y": 400,
                    "expect_point_process": "notepad.exe",
                }
            ),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_window_zorder_fn=lambda _m: sample_raw,
        )
        assert out_pt.ok is True
        assert out_pt.window_at_point is not None and out_pt.window_at_point["process_name"] == "notepad.exe"

        # 2. Failed assertions (expect_target_unoccluded=True on occluded Notepad)
        fail_occ = await execute_read_window_zorder(
            parse_read_window_zorder_spec(
                {"kind": "read_window_zorder", "target_process": "notepad.exe", "expect_target_unoccluded": True}
            ),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_window_zorder_fn=lambda _m: sample_raw,
        )
        assert fail_occ.ok is False and fail_occ.error_code == "window_zorder_occlusion_mismatch"

        # 3. Tier-3 foreground hard deny (native reader never called!)
        called = {"n": 0}

        def _spy(_m: int) -> dict:
            called["n"] += 1
            return sample_raw

        t3_out = await execute_read_window_zorder(
            parse_read_window_zorder_spec({"kind": "read_window_zorder"}),
            ipc=_fake_ipc(tier3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_window_zorder_fn=_spy,
        )
        assert t3_out.ok is False and t3_out.status == "denied" and t3_out.redacted is True
        assert called["n"] == 0

        # 4. EMERGENCY_STOP hard deny
        es_out = await execute_read_window_zorder(
            parse_read_window_zorder_spec({"kind": "read_window_zorder"}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_window_zorder_fn=_spy,
        )
        assert es_out.ok is False and es_out.status == "blocked_by_emergency_stop" and es_out.blocked_by_emergency_stop
        assert called["n"] == 0

    asyncio.run(_run())


def test_read_window_zorder_wiring_schema_linter_and_trace() -> None:
    assert "read_window_zorder" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 57
    assert "window_zorder_result" in _STEP_DURATION_KEYS

    titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])}
    assert "ReadWindowZOrderAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v62-zorder-check",
            "actions": [
                {
                    "kind": "read_window_zorder",
                    "target_process": "notepad.exe",
                    "expect_target_unoccluded": True,
                    "at_x": 500,
                    "at_y": 500,
                    "expect_point_process": "notepad.exe",
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["action_count"] == 1

    html = render_trace_html(
        "v62-trace",
        {
            "ok": True,
            "duration_ms": 1.8,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_window_zorder"},
                    "window_zorder_result": {"ok": True, "window_count": 5, "elapsed_ms": 1.4},
                }
            ],
        },
    )
    assert "read_window_zorder" in html
    assert "1.4" in html


def test_fast_wait_conditions_bit_exact_parity() -> None:
    # 1. _diff_ratio_3ch bit-exactness across static, sparse, dense, alpha-only, BGRA vs RGB
    rng = np.random.default_rng(1234)
    a_bgra = rng.integers(0, 256, size=(240, 320, 4), dtype=np.uint8)
    a_bgra[:, :, 3] = 255
    # Alpha-only change MUST report 0.0!
    b_alpha_only = a_bgra.copy()
    b_alpha_only[:, :, 3] = 12
    assert _diff_ratio_3ch(a_bgra, b_alpha_only) == 0.0

    # Sparse & dense changes MUST match reference RGB channel formula bit-for-bit!
    for mode in ("sparse", "dense", "within_tol"):
        b_bgra = a_bgra.copy()
        if mode == "sparse":
            b_bgra[60:90, 80:140, :3] = rng.integers(0, 256, size=(30, 60, 3), dtype=np.uint8)
        elif mode == "dense":
            b_bgra[20:220, 20:300, :3] = rng.integers(0, 256, size=(200, 280, 3), dtype=np.uint8)
        else:
            b_bgra[:, :, 0] = np.clip(b_bgra[:, :, 0].astype(np.int16) + 5, 0, 255).astype(np.uint8)
        a_rgb = a_bgra[:, :, :3].copy()
        b_rgb = b_bgra[:, :, :3].copy()

        r_bgra = _diff_ratio_3ch(a_bgra, b_bgra, stride=4, channel_tol=12)
        r_rgb = _diff_ratio_3ch(a_rgb, b_rgb, stride=4, channel_tol=12)
        sub_a = a_rgb[::4, ::4].astype(np.int16)
        sub_b = b_rgb[::4, ::4].astype(np.int16)
        ref = float(np.count_nonzero(np.max(np.abs(sub_a - sub_b), axis=2) > 12) / (sub_a.shape[0] * sub_a.shape[1]))
        assert r_bgra == pytest.approx(ref, abs=1e-12), mode
        assert r_rgb == pytest.approx(ref, abs=1e-12), mode

    # 2. _match_uia_elements exact parity across contains, exact, regex, CJK, kerning spaces, Turkish İ & Kelvin K!
    els = [
        UiaElementInfo(name="  File Menu  ", control_type="MenuItem", automation_id="Menu_File", bbox_norm=(0, 0, 50, 20), bbox_px=(0, 0, 50, 20)),
        UiaElementInfo(name="D RAG ITEM", control_type="ListItem", automation_id="DragId", bbox_norm=(0, 20, 50, 40), bbox_px=(0, 20, 50, 40)),
        UiaElementInfo(name="保存更改", control_type="Button", automation_id="BtnSave", bbox_norm=(0, 40, 50, 60), bbox_px=(0, 40, 50, 60)),
        UiaElementInfo(name="Ki", control_type="Text", automation_id="KelvinId", bbox_norm=(0, 60, 50, 80), bbox_px=(0, 60, 50, 80)),
        UiaElementInfo(name="İ", control_type="Text", automation_id="TrId", bbox_norm=(0, 80, 50, 100), bbox_px=(0, 80, 50, 100)),
    ]
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "file menu", "match_mode": "exact"})) == "  File Menu  "
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "DRAG ITEM", "match_mode": "contains"})) == "D RAG ITEM"
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "保存", "match_mode": "contains"})) == "保存更改"
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "BtnSave", "match_mode": "exact"})) == "BtnSave"
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "ki", "match_mode": "contains"})) == "Ki"
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "i\u0307", "match_mode": "exact"})) == "İ"
    assert _match_uia_elements(els, parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "不存在的文本"})) is None
    assert parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": "保存"}).value == "保存"

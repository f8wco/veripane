"""Tests for VeriPane v0.61.0 (Round 59):
1. 56th Zero-Coordinate Semantic Primitive `kind: "read_screen_orientation"` (parser validation,
   deterministic assertions, Tier-3 hard-block, EMERGENCY_STOP block, zero EDID/serial/device-path
   exposure, MCP schema + read-only mode + linter + trace wiring).
2. Accelerated `vision_brain.py` parity (`is_readonly_intent` CJK/ASCII fast path, L1-tiled AVX2
   `measure_roi_ink_ratio_from_array` bit-exactness across BGRA & RGB, single-decode
   `LocalVisualGroundingAdapter.plan_step`).
"""

from __future__ import annotations

import asyncio
import base64
from types import SimpleNamespace

import numpy as np
import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadScreenOrientationSpec,
    execute_read_screen_orientation,
    parse_read_screen_orientation_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.image_codec import encode_jpeg_bgra
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html
from veripane_brain.vision_brain import (
    LocalVisualGroundingAdapter,
    _CLICK_OR_MUTATE_VERB_RX,
    _DRAW_ACTION_VERB_RX,
    _READONLY_VERB_RX,
    _RO_METRIC_HINTS,
    _UNQUOTE_RX,
    detect_bright_canvas_box_norm,
    detect_bright_canvas_box_norm_from_array,
    is_readonly_intent,
    measure_roi_ink_ratio,
    measure_roi_ink_ratio_from_array,
)


def _fake_ipc(fg: ForegroundWindowInfo | None = None) -> SimpleNamespace:
    snap = UiaSnapshotEvent(request_id="r-v61", foreground=fg, elements=[])

    async def _req_uia(*, max_elements: int = 0) -> UiaSnapshotEvent:
        return snap

    return SimpleNamespace(request_uia=_req_uia, emergency_stop=False, dry_run=True)


def test_parse_read_screen_orientation_spec_validation() -> None:
    s0 = parse_read_screen_orientation_spec({"kind": "read_screen_orientation"})
    assert isinstance(s0, ReadScreenOrientationSpec)
    assert s0.max_monitors == 16
    assert s0.expect_orientation == ""
    assert s0.expect_orientation_degrees is None

    s1 = parse_read_screen_orientation_spec(
        {
            "kind": "read_screen_orientation",
            "expect_orientation": "Portrait",
            "expect_orientation_degrees": 90,
            "expect_min_refresh_hz": 60,
            "expect_max_refresh_hz": 240,
            "expect_min_monitors": 2,
            "expect_has_rotated_monitor": True,
            "expect_has_portrait_monitor": True,
            "expect_has_high_refresh_monitor": True,
            "expect_is_remote_session": False,
            "max_monitors": 8,
        }
    )
    assert s1.expect_orientation == "portrait"
    assert s1.expect_orientation_degrees == 90
    assert s1.expect_min_refresh_hz == 60
    assert s1.expect_max_refresh_hz == 240
    assert s1.max_monitors == 8

    for bad in (
        {"kind": "read_screen_orientation", "unknown_x": 1},
        {"kind": "read_screen_orientation", "expect_orientation": "diagonal"},
        {"kind": "read_screen_orientation", "expect_orientation_degrees": 45},
        {"kind": "read_screen_orientation", "expect_orientation_degrees": True},
        {"kind": "read_screen_orientation", "expect_min_refresh_hz": 0},
        {"kind": "read_screen_orientation", "expect_min_refresh_hz": 144, "expect_max_refresh_hz": 60},
        {"kind": "read_screen_orientation", "expect_min_monitors": 0},
        {"kind": "read_screen_orientation", "expect_has_rotated_monitor": "yes"},
        {"kind": "read_screen_orientation", "expect_is_remote_session": 0},
        {"kind": "read_screen_orientation", "max_monitors": 0},
        {"kind": "read_screen_orientation", "max_monitors": 99},
    ):
        with pytest.raises(ValueError):
            parse_read_screen_orientation_spec(bad)


def test_execute_read_screen_orientation_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    normal_fg = ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Notes")
    tier3_fg = ForegroundWindowInfo(hwnd=2, pid=2, process_name="1password.exe", window_title="1Password")

    sample_raw = {
        "monitor_count": 2,
        "primary_orientation": "landscape",
        "primary_orientation_degrees": 0,
        "primary_width_px": 2560,
        "primary_height_px": 1440,
        "primary_refresh_hz": 144,
        "primary_bits_per_pixel": 32,
        "max_refresh_hz": 144,
        "has_rotated_monitor": True,
        "has_portrait_monitor": True,
        "has_high_refresh_monitor": True,
        "is_remote_session": False,
        "is_remote_controlled": False,
        "virtual_width_px": 3640,
        "virtual_height_px": 1920,
        "monitors": [
            {
                "index": 0,
                "is_primary": True,
                "left_px": 0,
                "top_px": 0,
                "width_px": 2560,
                "height_px": 1440,
                "refresh_hz": 144,
                "bits_per_pixel": 32,
                "orientation": "landscape",
                "orientation_degrees": 0,
            },
            {
                "index": 1,
                "is_primary": False,
                "left_px": 2560,
                "top_px": 0,
                "width_px": 1080,
                "height_px": 1920,
                "refresh_hz": 60,
                "bits_per_pixel": 32,
                "orientation": "portrait",
                "orientation_degrees": 90,
            },
        ],
    }

    async def _run() -> None:
        # 1. Passing all assertions
        out = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec(
                {
                    "kind": "read_screen_orientation",
                    "expect_orientation": "landscape",
                    "expect_orientation_degrees": 0,
                    "expect_min_refresh_hz": 120,
                    "expect_max_refresh_hz": 240,
                    "expect_min_monitors": 2,
                    "expect_has_rotated_monitor": True,
                    "expect_has_portrait_monitor": True,
                    "expect_has_high_refresh_monitor": True,
                    "expect_is_remote_session": False,
                }
            ),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_screen_orientation_fn=lambda _m: sample_raw,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["primary_refresh_hz"] == 144
        assert pub["has_rotated_monitor"] is True
        assert len(pub["monitors"]) == 2
        # Zero EDID / serial / device-path keys
        for bad_k in ("szDevice", "device_name", "device_id", "edid", "serial_number", "monitor_id"):
            assert bad_k not in pub
            for mon in pub["monitors"]:
                assert bad_k not in mon

        # 2. Failed assertions
        bad_orient = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_orientation": "portrait"}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_screen_orientation_fn=lambda _m: sample_raw,
        )
        assert bad_orient.ok is False and bad_orient.error_code == "screen_orientation_mismatch"

        bad_hz = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_min_refresh_hz": 240}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_screen_orientation_fn=lambda _m: sample_raw,
        )
        assert bad_hz.ok is False and bad_hz.error_code == "screen_refresh_hz_below_min"

        bad_rdp = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec({"kind": "read_screen_orientation", "expect_is_remote_session": True}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_screen_orientation_fn=lambda _m: sample_raw,
        )
        assert bad_rdp.ok is False and bad_rdp.error_code == "screen_remote_session_mismatch"

        # 3. Tier-3 foreground window hard block
        called = {"n": 0}

        def _spy(_m: int) -> dict:
            called["n"] += 1
            return sample_raw

        t3_out = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec({"kind": "read_screen_orientation"}),
            ipc=_fake_ipc(tier3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_screen_orientation_fn=_spy,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called["n"] == 0

        # 4. EMERGENCY_STOP hard block
        es_out = await execute_read_screen_orientation(
            parse_read_screen_orientation_spec({"kind": "read_screen_orientation"}),
            ipc=_fake_ipc(normal_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_screen_orientation_fn=_spy,
        )
        assert es_out.ok is False
        assert es_out.status == "blocked_by_emergency_stop"
        assert es_out.blocked_by_emergency_stop is True
        assert called["n"] == 0

    asyncio.run(_run())


def test_read_screen_orientation_wiring_schema_linter_and_trace() -> None:
    assert "read_screen_orientation" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) == 56
    assert "screen_orientation_result" in _STEP_DURATION_KEYS

    titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])}
    assert "ReadScreenOrientationAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v61-orientation-check",
            "actions": [
                {
                    "kind": "read_screen_orientation",
                    "expect_orientation": "landscape",
                    "expect_min_refresh_hz": 50,
                    "expect_is_remote_session": False,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["action_count"] == 1

    html = render_trace_html(
        "v61-trace",
        {
            "ok": True,
            "duration_ms": 1.2,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_screen_orientation"},
                    "screen_orientation_result": {"ok": True, "primary_refresh_hz": 60, "elapsed_ms": 0.9},
                }
            ],
        },
    )
    assert "read_screen_orientation" in html
    assert "0.9" in html


def test_fast_vision_brain_exact_parity_and_single_decode() -> None:
    # 1. Exact parity for is_readonly_intent across CJK, English, mixed, and quoted controls
    def _ref_is_readonly(goal: str) -> bool:
        unquoted = _UNQUOTE_RX.sub(" ", goal) if ("「" in goal or "『" in goal or '"' in goal or "'" in goal) else goal
        if _DRAW_ACTION_VERB_RX.search(unquoted) is not None:
            return False
        if _CLICK_OR_MUTATE_VERB_RX.search(unquoted) is not None:
            return False
        if _READONLY_VERB_RX.search(unquoted) is not None:
            return True
        return any(k in unquoted for k in _RO_METRIC_HINTS)

    samples = [
        "查看当前画布尺寸和分辨率",
        "在画图里画一个红色矩形",
        "勾选「高级查看(V)」并点击确定",
        "Inspect current screen resolution without saving",
        "Check current disk space",
        "Click 查看 button",
        "draw a triangle and fill it",
        "Read the stopwatch time",
        "don't modify anything, just observe",
        "读取当前可用空间",
        "打开记事本",
        "查看「点击这里」状态",
        "Sketch a circle",
        "PAINT A house",
        "按下回车输入文字",
        "测量尺寸",
    ]
    for s in samples:
        assert is_readonly_intent(s) == _ref_is_readonly(s), f"mismatch on {s!r}"

    # 2. Bit-exact parity for TLS-tiled AVX2 BGRA `measure_roi_ink_ratio_from_array` vs reference RGB
    rng = np.random.default_rng(2026)
    bgra = rng.integers(180, 256, size=(310, 480, 4), dtype=np.uint8)
    bgra[:, :, 3] = rng.integers(0, 256, size=(310, 480), dtype=np.uint8)  # varying alpha must NOT affect RGB check!
    rgb = bgra[:, :, :3].copy()
    for box in ((0, 0, 1000, 1000), (100, 150, 850, 900), (333, 222, 777, 888)):
        r_bgra = measure_roi_ink_ratio_from_array(bgra, box)
        r_rgb = measure_roi_ink_ratio_from_array(rgb, box)
        assert r_bgra == pytest.approx(r_rgb, abs=1e-12)

    # 3. Single-decode LocalVisualGroundingAdapter.plan_step parity with detect + measure
    canvas_img = np.full((360, 640, 4), (35, 35, 35, 255), dtype=np.uint8)
    canvas_img[90:320, 60:580, :3] = (255, 255, 255)
    canvas_img[140:220, 180:300, :3] = (20, 90, 220)
    b64 = base64.b64encode(encode_jpeg_bgra(canvas_img, quality=85)).decode("ascii")
    fg = ForegroundWindowInfo(hwnd=10, pid=10, process_name="mspaint.exe", window_title="Untitled - Paint")
    els = [
        UiaElementInfo(name="Paint", control_type="Pane", automation_id="Main", bbox_norm=(0, 0, 1000, 1000), bbox_px=(0, 0, 0, 0), is_enabled=True),
        UiaElementInfo(name="矩形", control_type="Button", automation_id="Rect", bbox_norm=(300, 60, 340, 100), bbox_px=(0, 0, 0, 0), is_enabled=True),
    ]
    adapter = LocalVisualGroundingAdapter()
    step = asyncio.run(
        adapter.plan_step(
            goal="在画图里画一个矩形",
            mode="control",
            image_base64=b64,
            mime_type="image/jpeg",
            foreground=fg,
            uia_elements=els,
            history=[],
        )
    )
    assert len(step.actions) == 3
    expected_canvas = detect_bright_canvas_box_norm(b64, window_box_norm=(0, 0, 1000, 1000))
    assert expected_canvas is not None
    assert adapter.last_visual_evidence["detected_canvas_norm"] == list(expected_canvas)
    assert adapter.last_visual_evidence["baseline_ink_ratio"] == round(
        measure_roi_ink_ratio(b64, expected_canvas), 5
    )

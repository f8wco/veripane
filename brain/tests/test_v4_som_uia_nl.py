from __future__ import annotations

import base64
from decimal import Decimal

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import decompose_cross_app_goal, eval_math_expression, numbers_match_expected
from veripane_brain.image_codec import decode_image_base64_rgb, encode_jpeg_rgb
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.protocol import UiaElementInfo
from veripane_brain.som import build_som_elements, render_som_jpeg_base64, render_som_on_rgb


def test_som_prioritizes_interactive_and_deduplicates():
    elems = [
        UiaElementInfo(name="Header Label", control_type="Text", automation_id="lbl1", bbox_norm=(10, 10, 200, 40), bbox_px=(10, 10, 200, 40), is_enabled=True),
        UiaElementInfo(name="Save", control_type="Button", automation_id="btnSave", bbox_norm=(100, 200, 200, 250), bbox_px=(100, 200, 200, 250), is_enabled=True),
        # Duplicate wrapper at nearly same center & name
        UiaElementInfo(name="Save", control_type="Button", automation_id="btnSaveWrap", bbox_norm=(102, 201, 202, 251), bbox_px=(102, 201, 202, 251), is_enabled=True),
        UiaElementInfo(name="Cancel", control_type="Button", automation_id="btnCancel", bbox_norm=(220, 200, 320, 250), bbox_px=(220, 200, 320, 250), is_enabled=True),
    ]
    marks = build_som_elements(elems, foreground_hwnd=42, max_marks=10)
    assert len(marks) == 3
    # Interactive named controls ranked ahead of plain Text
    assert marks[0].element_id == 1 and marks[0].name == "Save" and marks[0].center_norm == (150, 225)
    assert marks[1].element_id == 2 and marks[1].name == "Cancel" and marks[1].center_norm == (270, 225)
    assert marks[2].element_id == 3 and marks[2].name == "Header Label" and not marks[2].interactive


def test_som_renders_crisp_annotations_without_pillow():
    blank = np.full((320, 640, 3), 240, dtype=np.uint8)
    marks = build_som_elements(
        [
            UiaElementInfo(name="OK", control_type="Button", automation_id="ok", bbox_norm=(100, 100, 300, 250), bbox_px=(64, 32, 192, 80), is_enabled=True),
            UiaElementInfo(name="Search", control_type="Edit", automation_id="q", bbox_norm=(400, 100, 800, 220), bbox_px=(256, 32, 512, 70), is_enabled=True),
        ],
        foreground_hwnd=100,
    )
    annotated = render_som_on_rgb(blank, marks)
    assert annotated.shape == blank.shape
    # Drawn bounding boxes & badges must visibly differ from blank canvas
    changed_px = int(np.sum(np.any(annotated != blank, axis=2)))
    assert changed_px > 400

    # Round-trip through SAC-safe GDI+/Pillow JPEG base64 pipeline
    raw_b64 = base64.b64encode(encode_jpeg_rgb(blank, quality=85)).decode("ascii")
    som_b64, render_ms = render_som_jpeg_base64(raw_b64, marks)
    decoded = decode_image_base64_rgb(som_b64)
    assert decoded.shape == blank.shape
    assert render_ms >= 0.0


@pytest.mark.asyncio
async def test_mcp_som_element_id_resolves_and_enforces_tier2_safety():
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = True
    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    try:
        obs = await rt.tool_screen_observe(include_image=True, max_uia=30, annotate_som=True)
        assert obs["ok"] is True
        assert obs["som_annotated"] is True
        assert isinstance(obs["som_elements"], list)

        # Inject controlled SoM map including a Tier-2 dangerous button ("永久删除")
        fg = obs.get("foreground") or {}
        fg_hwnd = int(fg.get("hwnd") or 0)
        fg_proc = str(fg.get("process_name") or "")
        # Authorize foreground app if it happens to be a guarded browser/chat app on dev desktop
        test_sid = (
            rt.auth.open_session(client_name="test-som", allowed_apps=[fg_proc]).session_id
            if fg_proc and rt.auth.is_guarded_app(fg_proc)
            else ""
        )
        marks = build_som_elements(
            [
                UiaElementInfo(name="Safe Button", control_type="Button", automation_id="safe", bbox_norm=(100, 100, 200, 200), bbox_px=(100, 100, 200, 200), is_enabled=True),
                UiaElementInfo(name="永久删除", control_type="Button", automation_id="del", bbox_norm=(300, 100, 420, 200), bbox_px=(300, 100, 420, 200), is_enabled=True),
            ],
            foreground_hwnd=fg_hwnd,
        )
        rt._last_som_map = {m.element_id: m for m in marks}
        rt._last_som_hwnd = fg_hwnd

        # 1. Unknown element_id rejected cleanly before execution
        bad = await rt.tool_desktop_perform_actions(actions=[{"kind": "click", "element_id": 999}], session_id=test_sid)
        assert not bad["ok"] and bad["error_code"] == "unknown_element_id"

        # 2. Tier-2 dangerous button clicked by element_id MUST STILL BE GATED by safety gatekeeper!
        # Use a deterministic neutral foreground window snapshot so pytest never flakes if the
        # host desktop happens to have the Tier-3 Local Reset HUD or a guarded browser focused.
        from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent

        ipc = await rt.ensure_connected()
        orig_request_uia = ipc.request_uia

        async def _neutral_uia(max_elements: int = 80) -> UiaSnapshotEvent:
            return UiaSnapshotEvent(
                request_id="test-som",
                foreground=ForegroundWindowInfo(
                    hwnd=fg_hwnd or 4242,
                    pid=4242,
                    process_name="notepad.exe",
                    window_title="Test Notes - Notepad",
                ),
                elements=[],
            )

        ipc.request_uia = _neutral_uia  # type: ignore[method-assign]
        try:
            rt._last_som_hwnd = fg_hwnd or 4242
            danger = await rt.tool_desktop_perform_actions(actions=[{"kind": "click", "element_id": 2}])
            assert not danger["ok"]
            assert danger["status"] == "confirmation_required"
            assert danger["confirmation_required"] is True

            # 3. Stale foreground window rejected cleanly (never blind-click wrong app!)
            rt._last_som_hwnd = (fg_hwnd or 4242) + 999999
            stale = await rt.tool_desktop_perform_actions(actions=[{"kind": "click", "element_id": 1}])
            assert not stale["ok"] and stale["error_code"] == "stale_som_element"
        finally:
            ipc.request_uia = orig_request_uia  # type: ignore[method-assign]
    finally:
        await rt.shutdown()


def test_nl_planner_dialect_and_word_division_now_25_of_25():
    s24 = decompose_cross_app_goal("帮我瞅瞅今天热搜是什么，随手记句早点睡，再帮我算下35加28")
    by24 = {s.kind: s for s in s24}
    assert len(s24) == 3 and set(by24.keys()) == {"edge_search", "notepad_write", "calculator_eval"}
    assert by24["edge_search"].params["query"] == "今天热搜是什么"
    assert by24["notepad_write"].params["text"] == "早点睡"
    assert numbers_match_expected(str(eval_math_expression(by24["calculator_eval"].params["expr"])), Decimal("63"))

    s25 = decompose_cross_app_goal("记事本里写个明天复盘，顺道查查英伟达股价，还有把200平均分成4份看每份多少")
    by25 = {s.kind: s for s in s25}
    assert len(s25) == 3 and set(by25.keys()) == {"notepad_write", "edge_search", "calculator_eval"}
    assert by25["notepad_write"].params["text"] == "明天复盘"
    assert by25["edge_search"].params["query"] == "英伟达股价"
    assert numbers_match_expected(str(eval_math_expression(by25["calculator_eval"].params["expr"])), Decimal("50"))

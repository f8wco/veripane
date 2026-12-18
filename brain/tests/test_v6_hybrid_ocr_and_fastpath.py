from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.image_codec import encode_jpeg_rgb
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import (
    AckEvent,
    ActionResultEvent,
    ForegroundWindowInfo,
    FrameEvent,
    HelloEvent,
    MonitorInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.som import build_som_elements
from veripane_brain.wait_conditions import execute_wait_until, parse_wait_until_spec
from veripane_brain.win_ocr import (
    OcrBox,
    OcrResult,
    cluster_ocr_lines_to_boxes,
    normalize_ocr_text,
    ocr_boxes_to_uia_elements,
)


def _dummy_b64() -> str:
    arr = np.full((120, 200, 3), 240, dtype=np.uint8)
    return base64.b64encode(encode_jpeg_rgb(arr, quality=80)).decode("ascii")


def _uia_el(
    name: str,
    control_type: str = "Button",
    bbox_norm: tuple[int, int, int, int] = (50, 50, 150, 100),
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=control_type,
        automation_id="",
        bbox_norm=bbox_norm,
        bbox_px=(bbox_norm[0] * 2, bbox_norm[1], bbox_norm[2] * 2, bbox_norm[3]),
        is_enabled=True,
    )


class _FakeOcrEngine:
    def __init__(self, responses: list[OcrResult]) -> None:
        self._responses = responses
        self.calls = 0

    def recognize_base64(self, image_base64: str, *, max_boxes: int = 80) -> OcrResult:
        res = self._responses[min(self.calls, len(self._responses) - 1)]
        self.calls += 1
        return res

    def close(self) -> None:
        pass


class _FakeFrameSlot:
    def __init__(self, b64: str) -> None:
        self._b64 = b64
        self._fid = 0
        self._cur: FrameEvent | None = None

    def peek(self) -> FrameEvent | None:
        return self._cur

    def push(self) -> FrameEvent:
        self._fid += 1
        self._cur = FrameEvent(
            frame_id=self._fid,
            timestamp_ms=int(time.time() * 1000),
            backend="mock",
            physical_width=1920,
            physical_height=1080,
            encoded_width=200,
            encoded_height=120,
            mime_type="image/jpeg",
            dirty_rect_count=1,
            dirty_ratio=0.2,
            capture_latency_ms=1.0,
            image_base64=self._b64,
        )
        return self._cur

    async def wait_next(self, timeout: float | None = None, min_frame_id: int = 0) -> FrameEvent | None:
        return self._cur


class _FakeIpc:
    def __init__(self, uia_snap: UiaSnapshotEvent) -> None:
        mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True)
        vd = VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=True,
            dpi_aware=True,
            capture_backend="mock",
            monitor=mon,
            virtual_desktop=vd,
            emergency_stop=False,
        )
        self.emergency_stop = False
        self.frames = _FakeFrameSlot(_dummy_b64())
        self._uia_snap = uia_snap
        self.executed: list[Any] = []

    async def request_frame(self) -> AckEvent:
        self.frames.push()
        return AckEvent(request_id="f", ok=True, message="ok")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return self._uia_snap

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        return ActionResultEvent(
            request_id="a", ok=True, dry_run=True, blocked_by_emergency_stop=False, message="ok"
        )


def test_normalize_ocr_text_cjk_and_latin() -> None:
    assert normalize_ocr_text("系 统 设 置") == "系统设置"
    assert normalize_ocr_text("确 认   保 存") == "确认保存"
    assert normalize_ocr_text("Start   Download") == "Start Download"
    assert normalize_ocr_text("永 久 删 除 (D)") == "永久删除 (D)"


def test_cluster_ocr_lines_splits_side_by_side_buttons() -> None:
    lines = [
        {
            "line": "系 统 设 置 Cancel",
            "words": [
                {"t": "系", "x": 100, "y": 100, "w": 20, "h": 22},
                {"t": "统", "x": 122, "y": 100, "w": 20, "h": 22},
                {"t": "设", "x": 144, "y": 100, "w": 20, "h": 22},
                {"t": "置", "x": 166, "y": 100, "w": 20, "h": 22},
                # Wide horizontal gap (120 px) -> distinct button!
                {"t": "Cancel", "x": 310, "y": 100, "w": 80, "h": 22},
            ],
        }
    ]
    boxes = cluster_ocr_lines_to_boxes(lines, img_w=1000, img_h=500)
    assert len(boxes) == 2
    assert boxes[0].text == "系统设置"
    assert boxes[0].bbox_norm == (100, 200, 186, 244)
    assert boxes[1].text == "Cancel"
    assert boxes[1].bbox_norm == (310, 200, 390, 244)


def test_hybrid_som_deduplicates_overlapping_ocr_against_uia() -> None:
    uia_els = [_uia_el("Save", "Button", (100, 100, 220, 160))]
    ocr_boxes = [
        # Overlaps UIA "Save" -> should be deduplicated
        OcrBox(text="Save", raw_text="Save", bbox_norm=(110, 110, 210, 150), bbox_px=(110, 110, 210, 150)),
        # Distinct zero-UIA canvas button -> should be kept as source="win_ocr"
        OcrBox(text="导出PDF", raw_text="导 出 PDF", bbox_norm=(400, 300, 520, 360), bbox_px=(400, 300, 520, 360)),
    ]
    marks = build_som_elements(
        uia_els,
        ocr_elements=ocr_boxes_to_uia_elements(ocr_boxes),
        foreground_hwnd=77,
        max_marks=20,
    )
    assert len(marks) == 2
    assert marks[0].source == "com_uia"
    assert marks[0].name == "Save"
    assert marks[1].source == "win_ocr"
    assert marks[1].name == "导出PDF"
    assert marks[1].element_id == 2


def test_screen_observe_auto_ocr_fallback_and_tier2_safety_gating(tmp_path) -> None:
    async def _run() -> None:
        # Zero-UIA Canvas app that still exposes the 4 standard Win32 title-bar chrome buttons!
        zero_uia = UiaSnapshotEvent(
            request_id="u",
            foreground=ForegroundWindowInfo(hwnd=888, pid=50, process_name="canvas_app.exe", window_title="Canvas App"),
            elements=[
                _uia_el("系统", "MenuItem", (10, 10, 30, 30)),
                _uia_el("最小化", "Button", (850, 10, 890, 30)),
                _uia_el("最大化", "Button", (900, 10, 940, 30)),
                _uia_el("关闭", "Button", (950, 10, 990, 30)),
            ],
        )
        fake_ocr = _FakeOcrEngine(
            [
                OcrResult(
                    ok=True,
                    boxes=[
                        OcrBox(text="开始任务", raw_text="开 始 任 务", bbox_norm=(100, 200, 240, 260), bbox_px=(100, 200, 240, 260)),
                        OcrBox(text="永久删除", raw_text="永 久 删 除", bbox_norm=(400, 200, 540, 260), bbox_px=(400, 200, 540, 260)),
                    ],
                    elapsed_ms=28.5,
                    active_language="zh-Hans-CN",
                )
            ]
        )
        cfg = BrainConfig()
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=False,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            ocr_engine=fake_ocr,
        )
        ipc = _FakeIpc(zero_uia)
        rt._ipc = ipc

        # Invalid include_ocr rejected cleanly
        bad = await rt.tool_screen_observe(include_ocr="invalid")
        assert bad["ok"] is False
        assert bad["error_code"] == "invalid_include_ocr"

        # Auto OCR triggers when annotate_som=True and content_interactive_count < 3 (ignoring title-bar chrome!)
        obs = await rt.tool_screen_observe(include_image=True, max_uia=60, annotate_som=True, include_ocr="auto")
        assert obs["ok"] is True
        assert obs["ocr_used"] is True
        assert obs["uia_diagnostics"]["source"] == "com_uia+win_ocr"
        assert obs["uia_diagnostics"]["content_interactive_count"] == 0
        ocr_som = [e for e in obs["som_elements"] if e["source"] == "win_ocr"]
        assert len(ocr_som) == 2
        assert fake_ocr.calls == 1

        safe_id = next(e["element_id"] for e in ocr_som if e["name"] == "开始任务")
        danger_id = next(e["element_id"] for e in ocr_som if e["name"] == "永久删除")

        # Clicking safe OCR button ("开始任务") succeeds
        res_safe = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "element_id": safe_id}], verify_after=False
        )
        assert res_safe["ok"] is True
        assert res_safe["results"][0]["resolved_element"]["name"] == "开始任务"

        # SAFETY INVARIANT: Clicking dangerous OCR button ("永久删除") MUST trigger Tier-2 confirmation!
        res_danger = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "element_id": danger_id}], verify_after=False
        )
        assert res_danger["ok"] is False
        assert res_danger["status"] == "confirmation_required"
        assert res_danger["confirmation_required"] is True

        # UIA-rich app (>=3 interactive elements) must SKIP OCR under include_ocr='auto' (zero latency penalty!)
        rich_uia = UiaSnapshotEvent(
            request_id="u2",
            foreground=ForegroundWindowInfo(hwnd=999, pid=51, process_name="calc.exe", window_title="Calc"),
            elements=[
                _uia_el("One", "Button", (10, 10, 50, 50)),
                _uia_el("Two", "Button", (60, 10, 100, 50)),
                _uia_el("Three", "Button", (110, 10, 150, 50)),
            ],
        )
        rt._ipc = _FakeIpc(rich_uia)
        obs_rich = await rt.tool_screen_observe(include_image=True, max_uia=60, annotate_som=True, include_ocr="auto")
        assert obs_rich["ok"] is True
        assert obs_rich["uia_diagnostics"]["ocr_fallback_used"] is False
        assert fake_ocr.calls == 1  # NOT called!

    asyncio.run(_run())


def test_wait_until_ocr_text_and_estop_abort() -> None:
    async def _run() -> None:
        with pytest.raises(ValueError, match="value"):
            parse_wait_until_spec({"kind": "wait_until", "condition": "ocr_text", "value": ""})

        ipc = _FakeIpc(
            UiaSnapshotEvent(
                request_id="u",
                foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="canvas.exe", window_title="Canvas"),
                elements=[],
            )
        )
        fake_ocr = _FakeOcrEngine(
            [
                OcrResult(ok=True, boxes=[OcrBox("加载中", "加 载 中", (10, 10, 100, 40), (10, 10, 100, 40))], elapsed_ms=15.0),
                OcrResult(ok=True, boxes=[OcrBox("点击成功", "点 击 成 功", (10, 10, 120, 40), (10, 10, 120, 40))], elapsed_ms=15.0),
            ]
        )
        spec = parse_wait_until_spec(
            {"kind": "wait_until", "condition": "ocr_text", "value": "点击成功", "timeout_ms": 1500, "poll_ms": 30}
        )
        out = await execute_wait_until(
            spec, ipc=ipc, is_emergency_stopped=lambda: False, ocr_fn=fake_ocr.recognize_base64
        )
        assert out.matched is True
        assert out.polls == 2
        assert out.observed["matched_ocr_text"] == "点击成功"

        # Immediate abort when EMERGENCY_STOP is active
        out_es = await execute_wait_until(
            spec, ipc=ipc, is_emergency_stopped=lambda: True, ocr_fn=fake_ocr.recognize_base64
        )
        assert out_es.matched is False
        assert out_es.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_mcp_schema_v6_keeps_11_tools_and_exposes_ocr(tmp_path) -> None:
    cfg = BrainConfig()
    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    mcp = create_mcp_server(rt)
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) == 11
    obs_tool = next(t for t in tools if t.name == "screen_observe")
    obs_schema = str(getattr(obs_tool, "input_schema", None) or getattr(obs_tool, "inputSchema", None))
    assert "include_ocr" in obs_schema
    act_tool = next(t for t in tools if t.name == "desktop_perform_actions")
    act_schema = str(getattr(act_tool, "input_schema", None) or getattr(act_tool, "inputSchema", None))
    assert "ocr_text" in act_schema


def test_dual_polarity_cta_extraction_and_merge_filters_light_halos() -> None:
    from veripane_brain.win_ocr import _merge_ocr_passes, extract_light_on_dark_cta_rgb

    # Light background with a blue CTA button containing white text pixels
    img = np.full((120, 240, 3), 248, dtype=np.uint8)
    img[30:80, 40:180] = (37, 99, 235)  # blue button
    img[45:65, 70:150] = (255, 255, 255)  # white label inside blue button
    cta = extract_light_on_dark_cta_rgb(img)
    assert cta is not None
    # White label inside blue button becomes black ink (0,0,0) on white (255,255,255)
    assert int(np.sum(cta[45:65, 70:150, 0] == 0)) > 100
    # Plain light background outside button stays pure white (255)
    assert int(cta[5, 5, 0]) == 255

    # Merge keeps box on blue CTA button, rejects artifact box on plain light background
    primary = [OcrBox("Title", "Title", (10, 5, 80, 20), (10, 5, 80, 20))]
    secondary = [
        OcrBox("Submit", "Submit", (200, 400, 700, 600), (60, 40, 160, 70)),
        OcrBox("Halo", "Halo", (800, 800, 950, 950), (190, 90, 230, 115)),
    ]
    merged = _merge_ocr_passes(primary, secondary, img, offset_px=(0, 0))
    assert [b.text for b in merged] == ["Title", "Submit"]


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
    ClickAction,
    ForegroundWindowInfo,
    FrameEvent,
    HelloEvent,
    MonitorInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.text_grounding import (
    ClickTextSpec,
    parse_click_text_spec,
    select_best_uia_match,
)
from veripane_brain.verifier import (
    ActionExpectation,
    PostActionVerifier,
    analyze_frame_change,
    predict_flood_fill_coverage,
)
from veripane_brain.win_ocr import OcrBox, OcrResult


def _dummy_b64() -> str:
    arr = np.full((120, 200, 3), 240, dtype=np.uint8)
    return base64.b64encode(encode_jpeg_rgb(arr, quality=80)).decode("ascii")


def _uia_el(
    name: str,
    control_type: str = "Button",
    bbox_norm: tuple[int, int, int, int] = (100, 100, 220, 150),
    automation_id: str = "",
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=control_type,
        automation_id=automation_id,
        bbox_norm=bbox_norm,
        bbox_px=(bbox_norm[0] * 2, bbox_norm[1], bbox_norm[2] * 2, bbox_norm[3]),
        is_enabled=True,
    )


class _FakeOcr:
    def __init__(self, boxes: list[OcrBox]) -> None:
        self._boxes = boxes
        self.calls = 0

    def recognize_base64(self, image_base64: str, **kwargs: Any) -> OcrResult:
        self.calls += 1
        return OcrResult(ok=True, boxes=self._boxes, elapsed_ms=22.0, active_language="zh-Hans-CN")

    def close(self) -> None:
        pass


class _FakeFrameSlot:
    def __init__(self) -> None:
        self._fid = 0
        self._cur: FrameEvent | None = None
        self._b64 = _dummy_b64()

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
            dirty_ratio=0.1,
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
        self.frames = _FakeFrameSlot()
        self.uia = uia_snap
        self.executed: list[Any] = []

    async def request_frame(self) -> AckEvent:
        self.frames.push()
        return AckEvent(request_id="f", ok=True, message="ok")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return self.uia

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        return ActionResultEvent(
            request_id="a", ok=True, dry_run=True, blocked_by_emergency_stop=False, message="ok"
        )


def test_parse_click_text_spec_validation() -> None:
    s = parse_click_text_spec({"kind": "click_text", "text": "高级查看"})
    assert s.text == "高级查看"
    assert s.source == "auto"
    assert s.match_mode == "contains"
    assert s.timeout_ms == 2000

    s_re = parse_click_text_spec(
        {"kind": "click_text", "text": r"Save\s+As", "match_mode": "regex", "source": "uia", "clicks": 2}
    )
    assert s_re.compiled_regex is not None
    assert s_re.clicks == 2

    with pytest.raises(ValueError, match="text"):
        parse_click_text_spec({"kind": "click_text", "text": "  "})
    with pytest.raises(ValueError, match="source"):
        parse_click_text_spec({"kind": "click_text", "text": "OK", "source": "bogus"})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_click_text_spec({"kind": "click_text", "text": "(bad", "match_mode": "regex"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_click_text_spec({"kind": "click_text", "text": "OK", "extra": 1})


def test_select_best_uia_match_prefers_exact_interactive() -> None:
    els = [
        _uia_el("Open File History", "Text", (10, 10, 100, 30)),
        _uia_el("Open", "Text", (10, 40, 100, 60)),
        _uia_el("Open Dialog", "Button", (10, 70, 100, 90)),
        _uia_el("Open", "Button", (10, 100, 100, 120)),
    ]
    best, cnt = select_best_uia_match(els, ClickTextSpec(text="Open"))
    assert cnt == 4
    assert best is not None
    assert best.control_type == "Button" and best.name == "Open"


def test_click_text_uia_first_ocr_fallback_and_tier2_gating(tmp_path) -> None:
    async def _run() -> None:
        # 1) UIA match succeeds without even calling OCR!
        uia_snap = UiaSnapshotEvent(
            request_id="u",
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="charmap.exe", window_title="字符映射表"),
            elements=[
                _uia_el("高级查看(V)", "CheckBox", (100, 200, 240, 240)),
                _uia_el("永久删除", "Button", (300, 200, 420, 240)),
            ],
        )
        fake_ocr = _FakeOcr(
            [
                OcrBox("开始测试", "开 始 测 试", (200, 300, 340, 360), (200, 300, 340, 360)),
                OcrBox("永久删除", "永 久 删 除", (500, 300, 640, 360), (500, 300, 640, 360)),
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
        ipc = _FakeIpc(uia_snap)
        rt._ipc = ipc

        res_uia = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click_text", "text": "高级查看"}], verify_after=False
        )
        assert res_uia["ok"] is True
        assert res_uia["results"][0]["resolved_target"]["source"] == "com_uia"
        assert res_uia["results"][0]["resolved_target"]["center_norm"] == [170, 220]
        assert fake_ocr.calls == 0

        # 2) Dangerous UIA click_text("永久删除") MUST trigger Tier-2 confirmation!
        res_d_uia = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click_text", "text": "永久删除"}], verify_after=False
        )
        assert res_d_uia["ok"] is False
        assert res_d_uia["status"] == "confirmation_required"
        assert res_d_uia["executed_count"] == 0

        # 3) Zero-UIA Canvas app falls back to OCR automatically!
        ipc.uia = UiaSnapshotEvent(
            request_id="u2",
            foreground=ForegroundWindowInfo(hwnd=2, pid=2, process_name="canvas.exe", window_title="Canvas"),
            elements=[],
        )
        res_ocr = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click_text", "text": "开始测试"}], verify_after=False
        )
        assert res_ocr["ok"] is True
        assert res_ocr["results"][0]["resolved_target"]["source"] == "win_ocr"
        assert res_ocr["results"][0]["resolved_target"]["center_norm"] == [270, 330]
        assert fake_ocr.calls == 1

        # 4) Dangerous OCR click_text("永久删除") on zero-UIA Canvas STILL triggers Tier-2!
        res_d_ocr = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click_text", "text": "永久删除"}], verify_after=False
        )
        assert res_d_ocr["ok"] is False
        assert res_d_ocr["status"] == "confirmation_required"

        # 5) Not found aborts remaining steps cleanly
        res_nf = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click_text", "text": "NONEXISTENT_BTN", "timeout_ms": 100, "poll_ms": 30},
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        assert res_nf["ok"] is False
        assert res_nf["status"] == "target_text_not_found"
        assert res_nf["error_code"] == "click_text_not_found"
        assert res_nf["skipped_count"] == 1

        # 6) E-Stop aborts immediately
        ipc.emergency_stop = True
        res_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click_text", "text": "开始测试"}], verify_after=False
        )
        assert res_es["ok"] is False
        assert res_es["status"] == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_fast_verifier_accuracy_and_invalid_image_rejection() -> None:
    h, w = 240, 400
    before = np.full((h, w, 3), 255, dtype=np.uint8)
    before[60:160, 100:260] = (255, 255, 255)
    before[60:64, 100:260] = (0, 0, 0)
    before[156:160, 100:260] = (0, 0, 0)
    before[60:160, 100:104] = (0, 0, 0)
    before[60:160, 256:260] = (0, 0, 0)
    flood = before.copy()
    flood[:, :] = (220, 40, 40)
    flood[64:156, 104:256] = (255, 255, 255)

    b_b64 = base64.b64encode(encode_jpeg_rgb(before, quality=85)).decode("ascii")
    f_b64 = base64.b64encode(encode_jpeg_rgb(flood, quality=85)).decode("ascii")

    # Identical frame fast path
    same = analyze_frame_change(b_b64, b_b64)
    assert same["changed_pixel_ratio"] == 0.0
    assert same["white_canvas_loss_ratio"] == 0.0
    assert same["before_white_ratio"] > 0.8

    # Flood leak detected accurately
    fg = ForegroundWindowInfo(hwnd=1, pid=1, process_name="mspaint.exe", window_title="Paint")
    rep = PostActionVerifier(ActionExpectation()).verify(
        action=ClickAction(x=50, y=50),
        before_fg=fg,
        after_fg=fg,
        before_frame_b64=b_b64,
        after_frame_b64=f_b64,
    )
    assert rep.ok is False
    assert rep.deviation_kind == "canvas_flood_leak"

    # Flood predictor distinguishes leaky exterior vs enclosed interior pocket
    leak = predict_flood_fill_coverage(b_b64, (50, 50), canvas_box_norm=(0, 0, 1000, 1000))
    assert leak["valid"] is True and leak["is_enclosed"] is False
    assert leak["safe_interior_seed_norm"] is not None
    ok_in = predict_flood_fill_coverage(b_b64, (450, 450), canvas_box_norm=(0, 0, 1000, 1000))
    assert ok_in["valid"] is True and ok_in["is_enclosed"] is True

    # Corrupted base64 still cleanly rejected even when before == after!
    bad = analyze_frame_change("NOT_VALID_BASE64!!!", "NOT_VALID_BASE64!!!")
    assert bad.get("invalid_image") == 1.0


def test_mcp_schema_v8_keeps_11_tools_and_exposes_click_text(tmp_path) -> None:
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
    act_tool = next(t for t in tools if t.name == "desktop_perform_actions")
    schema_str = str(getattr(act_tool, "input_schema", None) or getattr(act_tool, "inputSchema", None))
    assert "click_text" in schema_str

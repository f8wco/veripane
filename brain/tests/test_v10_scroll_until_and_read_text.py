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
    ScrollAction,
    UiaElementInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.text_grounding import (
    parse_read_text_spec,
    parse_scroll_until_spec,
)
from veripane_brain.win_ocr import OcrBox, OcrResult


def _solid_b64(val: int = 240) -> str:
    arr = np.full((120, 200, 3), val, dtype=np.uint8)
    return base64.b64encode(encode_jpeg_rgb(arr, quality=80)).decode("ascii")


def _uia_el(
    name: str,
    control_type: str = "ListItem",
    bbox_norm: tuple[int, int, int, int] = (100, 100, 420, 140),
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=control_type,
        automation_id="",
        bbox_norm=bbox_norm,
        bbox_px=(bbox_norm[0] * 2, bbox_norm[1], bbox_norm[2] * 2, bbox_norm[3]),
        is_enabled=True,
    )


class _FakeOcr:
    def __init__(self, boxes_seq: list[list[OcrBox]]) -> None:
        self._seq = boxes_seq
        self.calls = 0

    def recognize_base64(self, image_base64: str, **kwargs: Any) -> OcrResult:
        idx = min(self.calls, len(self._seq) - 1)
        self.calls += 1
        return OcrResult(ok=True, boxes=self._seq[idx], elapsed_ms=15.0, active_language="zh-Hans-CN")

    def close(self) -> None:
        pass


class _FakeFrameSlot:
    def __init__(self, frames_b64: list[str] | None = None) -> None:
        self._fid = 0
        self._cur: FrameEvent | None = None
        self._frames = frames_b64 or [_solid_b64(240)]

    def peek(self) -> FrameEvent | None:
        return self._cur

    def push(self) -> FrameEvent:
        b64 = self._frames[min(self._fid, len(self._frames) - 1)]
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
            image_base64=b64,
        )
        return self._cur

    async def wait_next(self, timeout: float | None = None, min_frame_id: int = 0) -> FrameEvent | None:
        return self._cur


class _ScrollFakeIpc:
    def __init__(
        self,
        uia_pages: list[UiaSnapshotEvent],
        *,
        live: bool = True,
        frames_b64: list[str] | None = None,
    ) -> None:
        mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True)
        vd = VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=not live,
            dpi_aware=True,
            capture_backend="mock",
            monitor=mon,
            virtual_desktop=vd,
            emergency_stop=False,
        )
        self.emergency_stop = False
        self.frames = _FakeFrameSlot(frames_b64)
        self.uia_pages = uia_pages
        self.page_idx = 0
        self.executed: list[Any] = []

    async def request_frame(self) -> AckEvent:
        self.frames.push()
        return AckEvent(request_id="f", ok=True, message="ok")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return self.uia_pages[min(self.page_idx, len(self.uia_pages) - 1)]

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        if isinstance(action, ScrollAction):
            if action.delta_y < 0 and self.page_idx + 1 < len(self.uia_pages):
                self.page_idx += 1
            elif action.delta_y > 0 and self.page_idx > 0:
                self.page_idx -= 1
        return ActionResultEvent(
            request_id="a",
            ok=True,
            dry_run=bool(self.hello.dry_run),
            blocked_by_emergency_stop=False,
            message="ok",
        )


def test_parse_scroll_until_and_read_text_validation() -> None:
    s = parse_scroll_until_spec({"kind": "scroll_until", "value": "Physical Memory"})
    assert s.value == "Physical Memory"
    assert s.direction == "down"
    assert s.max_scrolls == 12
    assert s.stop_on_unchanged is True

    r = parse_read_text_spec({"kind": "read_text", "filter": r"Row\s+#\d+", "match_mode": "regex", "require_match": True})
    assert r.compiled_regex is not None
    assert r.require_match is True

    with pytest.raises(ValueError, match="value"):
        parse_scroll_until_spec({"kind": "scroll_until", "value": "  "})
    with pytest.raises(ValueError, match="direction"):
        parse_scroll_until_spec({"kind": "scroll_until", "value": "x", "direction": "left"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_scroll_until_spec({"kind": "scroll_until", "value": "x", "bogus": 1})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_text_spec({"kind": "read_text", "filter": "(unclosed", "match_mode": "regex"})
    with pytest.raises(ValueError, match="max_items"):
        parse_read_text_spec({"kind": "read_text", "max_items": 500})


def test_scroll_until_finds_target_stops_at_end_and_respects_tier3_and_estop(tmp_path) -> None:
    async def _run() -> None:
        fg = ForegroundWindowInfo(hwnd=1, pid=1, process_name="msinfo32.exe", window_title="系统信息")
        pages = [
            UiaSnapshotEvent(request_id="p0", foreground=fg, elements=[_uia_el("Row 01"), _uia_el("Row 02")]),
            UiaSnapshotEvent(request_id="p1", foreground=fg, elements=[_uia_el("Row 11"), _uia_el("Row 12")]),
            UiaSnapshotEvent(request_id="p2", foreground=fg, elements=[_uia_el("Row 21"), _uia_el("已安装的物理内存 32 GB")]),
        ]
        ipc = _ScrollFakeIpc(
            pages,
            live=True,
            frames_b64=[_solid_b64(240), _solid_b64(200), _solid_b64(160), _solid_b64(160), _solid_b64(160), _solid_b64(160)],
        )
        rt = VeriPanePluginRuntime(
            config=BrainConfig(),
            embedded_core=False,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            ocr_engine=_FakeOcr([[]]),
        )
        rt._ipc = ipc

        # 1) Scroll down 2 steps -> finds target on page 2, followed inline by read_text!
        res = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "scroll_until", "value": "已安装的物理内存", "direction": "down", "source": "uia", "step_wait_ms": 50},
                {"kind": "read_text", "source": "uia", "filter": "物理内存", "require_match": True},
            ],
            verify_after=False,
        )
        assert res["ok"] is True
        assert res["executed_count"] == 2
        assert res["results"][0]["scroll_result"]["scrolls_performed"] == 2
        assert res["results"][0]["scroll_result"]["source"] == "com_uia"
        assert res["results"][1]["read_result"]["texts"] == ["已安装的物理内存 32 GB"]
        assert all(isinstance(a, ScrollAction) and a.delta_y < 0 for a in ipc.executed)

        # 2) Already visible -> 0 scroll events!
        ipc.executed.clear()
        res0 = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "scroll_until", "value": "已安装的物理内存", "source": "uia", "step_wait_ms": 50}],
            verify_after=False,
        )
        assert res0["ok"] is True
        assert res0["results"][0]["scroll_result"]["scrolls_performed"] == 0
        assert len(ipc.executed) == 0

        # 3) Reaches end of scrollable list cleanly instead of looping max_scrolls=12 times!
        ipc.executed.clear()
        res_end = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "scroll_until",
                    "value": "NEVER_EXISTS",
                    "source": "uia",
                    "max_scrolls": 12,
                    "step_wait_ms": 50,
                    "stop_on_unchanged": True,
                }
            ],
            verify_after=False,
        )
        assert res_end["ok"] is False
        assert res_end["status"] == "reached_scroll_end"
        assert res_end["results"][0]["scroll_result"]["reached_end"] is True
        assert res_end["results"][0]["scroll_result"]["scrolls_performed"] <= 3

        # 4) Tier-3 blacklisted foreground MUST deny scroll_until with 0 wheel events!
        ipc.executed.clear()
        ipc.uia_pages = [
            UiaSnapshotEvent(
                request_id="t3",
                foreground=ForegroundWindowInfo(hwnd=9, pid=9, process_name="1password.exe", window_title="1Password"),
                elements=[_uia_el("Vault")],
            )
        ]
        ipc.page_idx = 0
        res_t3 = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "scroll_until", "value": "secret", "source": "uia", "step_wait_ms": 50}],
            verify_after=False,
        )
        assert res_t3["ok"] is False
        assert res_t3["status"] == "denied"
        assert res_t3["tier"] == "tier3_never_touch"
        assert len(ipc.executed) == 0

        # 5) EMERGENCY_STOP aborts immediately!
        ipc.emergency_stop = True
        res_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "scroll_until", "value": "anything", "source": "uia"}],
            verify_after=False,
        )
        assert res_es["ok"] is False
        assert res_es["status"] == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_read_text_ocr_fallback_require_match_and_tier3_redaction(tmp_path) -> None:
    async def _run() -> None:
        fg_canvas = ForegroundWindowInfo(hwnd=2, pid=2, process_name="canvas.exe", window_title="Canvas")
        ipc = _ScrollFakeIpc([UiaSnapshotEvent(request_id="c0", foreground=fg_canvas, elements=[])], live=True)
        fake_ocr = _FakeOcr(
            [
                [
                    OcrBox("Alpha Line", "Alpha Line", (100, 100, 300, 130), (100, 100, 300, 130)),
                    OcrBox("Total: 95", "Total: 95", (100, 150, 300, 180), (100, 150, 300, 180)),
                ]
            ]
        )
        rt = VeriPanePluginRuntime(
            config=BrainConfig(),
            embedded_core=False,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            ocr_engine=fake_ocr,
        )
        rt._ipc = ipc

        # 1) Auto OCR fallback reads Canvas text cleanly
        res_ocr = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "read_text", "source": "auto", "filter": "Total", "require_match": True}],
            verify_after=False,
        )
        assert res_ocr["ok"] is True
        assert res_ocr["results"][0]["read_result"]["source"] == "win_ocr"
        assert res_ocr["results"][0]["read_result"]["texts"] == ["Total: 95"]

        # 2) require_match=True fails cleanly when filter matches nothing
        res_miss = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "read_text", "source": "auto", "filter": "NO_SUCH_TEXT", "require_match": True}],
            verify_after=False,
        )
        assert res_miss["ok"] is False
        assert res_miss["status"] == "read_text_no_match"

        # 3) Tier-3 privacy redaction: NEVER leaks text from password managers or HUD!
        ipc.uia_pages = [
            UiaSnapshotEvent(
                request_id="p3",
                foreground=ForegroundWindowInfo(hwnd=7, pid=7, process_name="keepassxc.exe", window_title="KeePassXC"),
                elements=[_uia_el("SuperSecretMasterPassword123")],
            )
        ]
        ipc.page_idx = 0
        res_priv = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "read_text", "source": "uia"}],
            verify_after=False,
        )
        assert res_priv["ok"] is False
        assert res_priv["status"] == "denied"
        assert res_priv["tier"] == "tier3_never_touch"
        assert res_priv["results"][0]["read_result"]["texts"] == []
        assert res_priv["results"][0]["read_result"]["foreground_title"] == "[REDACTED Tier-3 Window]"

    asyncio.run(_run())


def test_mcp_schema_v10_keeps_11_tools_and_exposes_scroll_until_and_read_text(tmp_path) -> None:
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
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
    assert "scroll_until" in schema_str
    assert "read_text" in schema_str

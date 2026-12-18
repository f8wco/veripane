from __future__ import annotations

import asyncio
import base64
import time
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.image_codec import decode_image_base64_rgb, encode_jpeg_rgb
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
from veripane_brain.som import build_som_elements, render_som_jpeg_base64, render_som_on_rgb
from veripane_brain.wait_conditions import (
    execute_wait_until,
    parse_wait_until_spec,
)


def _solid_jpeg_b64(color: tuple[int, int, int], w: int = 160, h: int = 100) -> str:
    arr = np.empty((h, w, 3), dtype=np.uint8)
    arr[:] = color
    return base64.b64encode(encode_jpeg_rgb(arr, quality=85)).decode("ascii")


def _uia_el(
    name: str,
    control_type: str = "Button",
    bbox_norm: tuple[int, int, int, int] = (10, 10, 80, 40),
    automation_id: str = "",
    is_enabled: bool = True,
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=control_type,
        automation_id=automation_id,
        bbox_norm=bbox_norm,
        bbox_px=(bbox_norm[0] * 2, bbox_norm[1], bbox_norm[2] * 2, bbox_norm[3]),
        is_enabled=is_enabled,
    )


def _uia_snap(
    *,
    hwnd: int = 100,
    pid: int = 10,
    process_name: str = "notepad.exe",
    window_title: str = "Untitled - Notepad",
    elements: list[UiaElementInfo] | None = None,
) -> UiaSnapshotEvent:
    return UiaSnapshotEvent(
        request_id="req-mock",
        foreground=ForegroundWindowInfo(
            hwnd=hwnd, pid=pid, process_name=process_name, window_title=window_title
        ),
        elements=elements or [],
    )


class _FakeFrameSlot:
    def __init__(self, frames: list[str]) -> None:
        self._frames = frames
        self._idx = 0
        self._current: FrameEvent | None = None

    def peek(self) -> FrameEvent | None:
        return self._current

    def push_next(self) -> FrameEvent:
        b64 = self._frames[min(self._idx, len(self._frames) - 1)]
        self._idx += 1
        self._current = FrameEvent(
            frame_id=self._idx,
            timestamp_ms=int(time.time() * 1000),
            backend="mock",
            physical_width=1920,
            physical_height=1080,
            encoded_width=160,
            encoded_height=100,
            mime_type="image/jpeg",
            dirty_rect_count=1,
            dirty_ratio=0.5,
            capture_latency_ms=1.0,
            image_base64=b64,
        )
        return self._current

    async def wait_next(self, timeout: float | None = None, min_frame_id: int = 0) -> FrameEvent | None:
        if self._current is not None and self._current.frame_id > min_frame_id:
            return self._current
        return self._current


class _FakeIpc:
    def __init__(
        self,
        *,
        uia_sequence: list[UiaSnapshotEvent] | None = None,
        frame_sequence: list[str] | None = None,
        frame_delay_sec: float = 0.0,
        uia_delay_sec: float = 0.0,
        dry_run: bool = True,
    ) -> None:
        mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True)
        vd = VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=dry_run,
            dpi_aware=True,
            capture_backend="mock",
            monitor=mon,
            virtual_desktop=vd,
            emergency_stop=False,
        )
        self.emergency_stop = False
        self.frames = _FakeFrameSlot(frame_sequence or [_solid_jpeg_b64((240, 240, 240))])
        self._uia_seq = uia_sequence or [_uia_snap()]
        self._uia_idx = 0
        self._frame_delay_sec = frame_delay_sec
        self._uia_delay_sec = uia_delay_sec
        self.executed_actions: list[Any] = []

    async def request_frame(self) -> AckEvent:
        if self._frame_delay_sec > 0:
            await asyncio.sleep(self._frame_delay_sec)
        self.frames.push_next()
        return AckEvent(request_id="req-f", ok=True, message="frame_requested")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        if self._uia_delay_sec > 0:
            await asyncio.sleep(self._uia_delay_sec)
        snap = self._uia_seq[min(self._uia_idx, len(self._uia_seq) - 1)]
        self._uia_idx += 1
        return snap

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed_actions.append(action)
        if self.emergency_stop:
            return ActionResultEvent(
                request_id="req-a",
                ok=False,
                dry_run=self.hello.dry_run,
                blocked_by_emergency_stop=True,
                message="EMERGENCY_STOP",
            )
        return ActionResultEvent(
            request_id="req-a",
            ok=True,
            dry_run=self.hello.dry_run,
            blocked_by_emergency_stop=False,
            message="ok",
        )

    async def set_overlay(self, _state: Any) -> AckEvent:
        return AckEvent(request_id="req-o", ok=True, message="ok")


def test_parse_wait_until_spec_valid_and_invalid() -> None:
    s1 = parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "搜索"})
    assert s1.condition == "uia_text"
    assert s1.value == "搜索"
    assert s1.timeout_ms == 5000
    assert s1.poll_ms == 60

    s2 = parse_wait_until_spec(
        {
            "kind": "wait_until",
            "condition": "window_title",
            "value": r"report-\d+",
            "match_mode": "regex",
            "timeout_ms": 1500,
            "poll_ms": 40,
            "negate": True,
        }
    )
    assert s2.compiled_regex is not None
    assert s2.negate is True

    s3 = parse_wait_until_spec({"kind": "wait_until", "condition": "screen_stable", "stable_ms": 200})
    assert s3.condition == "screen_stable"
    assert s3.stable_ms == 200

    with pytest.raises(ValueError, match="condition"):
        parse_wait_until_spec({"kind": "wait_until", "condition": "bogus"})
    with pytest.raises(ValueError, match="value"):
        parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "   "})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_wait_until_spec(
            {"kind": "wait_until", "condition": "window_title", "value": "[unclosed", "match_mode": "regex"}
        )
    with pytest.raises(ValueError, match="timeout_ms"):
        parse_wait_until_spec({"kind": "wait_until", "condition": "screen_stable", "timeout_ms": 50})
    with pytest.raises(ValueError, match="unknown field"):
        parse_wait_until_spec({"kind": "wait_until", "condition": "screen_stable", "foo": 1})


def test_wait_until_uia_text_and_process_and_negate() -> None:
    async def _run() -> None:
        seq = [
            _uia_snap(
                hwnd=1,
                pid=1,
                process_name="charmap.exe",
                window_title="字符映射表",
                elements=[_uia_el("高级查看(V)", "CheckBox")],
            ),
            _uia_snap(
                hwnd=1,
                pid=1,
                process_name="charmap.exe",
                window_title="字符映射表",
                elements=[
                    _uia_el("高级查看(V)", "CheckBox"),
                    _uia_el("搜索(S)", "Button", (100, 100, 200, 140), automation_id="SearchBtn"),
                ],
            ),
        ]
        ipc = _FakeIpc(uia_sequence=seq)
        spec = parse_wait_until_spec(
            {"kind": "wait_until", "condition": "uia_text", "value": "搜索", "timeout_ms": 1500, "poll_ms": 30}
        )
        out = await execute_wait_until(spec, ipc=ipc, is_emergency_stopped=lambda: False)
        assert out.matched is True
        assert out.polls == 2
        assert out.observed["matched_element"] == "搜索(S)"

        spec_proc = parse_wait_until_spec(
            {
                "kind": "wait_until",
                "condition": "process_name",
                "value": "charmap",
                "match_mode": "exact",
                "timeout_ms": 1000,
                "poll_ms": 30,
            }
        )
        out_p = await execute_wait_until(spec_proc, ipc=ipc, is_emergency_stopped=lambda: False)
        assert out_p.matched is True

        seq_neg = [
            _uia_snap(hwnd=2, pid=2, process_name="app.exe", window_title="Loading..."),
            _uia_snap(hwnd=2, pid=2, process_name="app.exe", window_title="Ready"),
        ]
        ipc_neg = _FakeIpc(uia_sequence=seq_neg)
        spec_neg = parse_wait_until_spec(
            {
                "kind": "wait_until",
                "condition": "window_title",
                "value": "Loading",
                "negate": True,
                "timeout_ms": 1000,
                "poll_ms": 30,
            }
        )
        out_n = await execute_wait_until(spec_neg, ipc=ipc_neg, is_emergency_stopped=lambda: False)
        assert out_n.matched is True
        assert out_n.polls == 2

    asyncio.run(_run())


def test_wait_until_screen_changed_and_screen_stable() -> None:
    async def _run() -> None:
        white = _solid_jpeg_b64((245, 245, 245))
        blue = _solid_jpeg_b64((20, 80, 220))

        ipc_chg = _FakeIpc(frame_sequence=[white, white, blue])
        spec_chg = parse_wait_until_spec(
            {
                "kind": "wait_until",
                "condition": "screen_changed",
                "min_change_ratio": 0.1,
                "timeout_ms": 1500,
                "poll_ms": 30,
            }
        )
        out_chg = await execute_wait_until(spec_chg, ipc=ipc_chg, is_emergency_stopped=lambda: False)
        assert out_chg.matched is True
        assert out_chg.observed["change_ratio"] >= 0.5

        ipc_stb = _FakeIpc(frame_sequence=[white, white, white, white, white])
        spec_stb = parse_wait_until_spec(
            {
                "kind": "wait_until",
                "condition": "screen_stable",
                "stable_ms": 90,
                "timeout_ms": 1500,
                "poll_ms": 30,
            }
        )
        out_stb = await execute_wait_until(spec_stb, ipc=ipc_stb, is_emergency_stopped=lambda: False)
        assert out_stb.matched is True
        assert out_stb.observed["settled_ms"] >= 90.0

    asyncio.run(_run())


def test_wait_until_aborts_immediately_on_emergency_stop(tmp_path) -> None:
    async def _run() -> None:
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
        ipc = _FakeIpc()
        rt._ipc = ipc

        async def _trigger_estop_soon() -> None:
            await asyncio.sleep(0.08)
            ipc.emergency_stop = True

        t0 = time.perf_counter()
        stopper = asyncio.create_task(_trigger_estop_soon())
        res = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "wait_until",
                    "condition": "window_title",
                    "value": "NEVER_MATCHES",
                    "timeout_ms": 5000,
                    "poll_ms": 30,
                },
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await stopper
        elapsed = (time.perf_counter() - t0) * 1000.0
        assert res["ok"] is False
        assert res["status"] == "blocked_by_emergency_stop"
        assert res["error_code"] == "emergency_stop_active"
        assert res["failed_phase"] == "wait_until"
        assert res["skipped_count"] == 1
        assert len(ipc.executed_actions) == 0
        assert elapsed < 500.0

    asyncio.run(_run())


def test_wait_until_timeout_and_post_wait_tier3_recheck(tmp_path) -> None:
    async def _run() -> None:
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
        ipc_bad = _FakeIpc()
        rt._ipc = ipc_bad
        res_bad = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click", "x": 100, "y": 100},
                {"kind": "wait_until", "condition": "uia_text", "value": ""},
            ],
            verify_after=False,
        )
        assert res_bad["ok"] is False
        assert res_bad["status"] == "invalid_input"
        assert res_bad["executed_count"] == 0
        assert len(ipc_bad.executed_actions) == 0

        res_to = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "wait_until",
                    "condition": "window_title",
                    "value": "NO_SUCH_WINDOW",
                    "timeout_ms": 120,
                    "poll_ms": 30,
                },
                {"kind": "click", "x": 200, "y": 200},
            ],
            verify_after=False,
        )
        assert res_to["ok"] is False
        assert res_to["status"] == "wait_timeout"
        assert res_to["error_code"] == "wait_until_timeout"
        assert res_to["skipped_count"] == 1
        assert len(ipc_bad.executed_actions) == 0

        # Safety invariant: Tier-3 window appearing during wait_until MUST block step 2!
        seq_t3 = [
            _uia_snap(hwnd=1, pid=1, process_name="notepad.exe", window_title="Notes"),
            _uia_snap(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault"),
            _uia_snap(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault"),
        ]
        ipc_t3 = _FakeIpc(uia_sequence=seq_t3)
        rt._ipc = ipc_t3
        res_t3 = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "wait_until",
                    "condition": "window_title",
                    "value": "1Password",
                    "timeout_ms": 1000,
                    "poll_ms": 30,
                },
                {"kind": "type_text", "text": "hello"},
            ],
            verify_after=False,
        )
        assert res_t3["ok"] is False
        assert res_t3["status"] == "denied"
        assert res_t3["failed_step"] == 2
        assert res_t3["failed_phase"] == "gatekeeper"
        assert len(ipc_t3.executed_actions) == 0

    asyncio.run(_run())


def test_parallel_screen_observe_overlaps_frame_and_uia(tmp_path) -> None:
    async def _run() -> None:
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
        ipc = _FakeIpc(frame_delay_sec=0.09, uia_delay_sec=0.09)
        rt._ipc = ipc
        t0 = time.perf_counter()
        res = await rt.tool_screen_observe(include_image=True, max_uia=20, require_fresh=True, annotate_som=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res["ok"] is True
        assert res["frame_meta"]["is_fresh"] is True
        assert elapsed_ms < 165.0, f"Expected parallel overlap (<165ms), got {elapsed_ms:.1f}ms"

    asyncio.run(_run())


def test_vectorized_som_preserves_input_and_renders_valid_jpeg() -> None:
    src = np.full((300, 500, 3), 240, dtype=np.uint8)
    src_copy = src.copy()
    els = [
        _uia_el("Open", "Button", (100, 100, 260, 180)),
        _uia_el("Save", "Button", (300, 100, 460, 180)),
    ]
    marks = build_som_elements(els, foreground_hwnd=42, max_marks=10)
    out = render_som_on_rgb(src, marks)
    assert np.array_equal(src, src_copy)
    assert int(np.sum(np.any(out != src, axis=2))) > 200

    b64_in = base64.b64encode(encode_jpeg_rgb(src, quality=85)).decode("ascii")
    b64_out, som_ms = render_som_jpeg_base64(b64_in, marks)
    assert som_ms >= 0.0
    dec = decode_image_base64_rgb(b64_out)
    assert dec.shape == src.shape
    assert int(np.sum(np.abs(dec.astype(np.int16) - 240) > 25)) > 200


def test_mcp_schema_exposes_wait_until_and_keeps_11_tools(tmp_path) -> None:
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
    names = sorted(t.name for t in tools)
    assert len(names) == 11
    perf = next(t for t in tools if t.name == "desktop_perform_actions")
    schema_obj = getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", None)
    schema_str = str(schema_obj)
    assert "wait_until" in schema_str
    assert "screen_stable" in schema_str
    assert "uia_text" in schema_str


def test_nl_planner_bare_jilu_and_new_doc() -> None:
    from veripane_brain.nl_planner import parse_natural_goal

    s1 = parse_natural_goal("记事本记录v5稳定02，顺便去必应查天气预报，算一下125*8等于多少")
    assert [t.kind for t in s1] == ["notepad_write", "edge_search", "calculator_eval"]
    assert s1[0].params["text"] == "v5稳定02"

    s2 = parse_natural_goal("新建文档写VeriPaneV5，打开浏览器搜Python异步，计算器算999-123")
    assert [t.kind for t in s2] == ["notepad_write", "edge_search", "calculator_eval"]
    assert s2[0].params["text"] == "VeriPaneV5"


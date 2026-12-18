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
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.win_ocr import OcrBox, _merge_ocr_passes, extract_light_on_dark_cta_bgra
from veripane_brain.window_manager import (
    FocusWindowSpec,
    WindowEntry,
    match_window_entry,
    parse_focus_window_spec,
)


def _dummy_b64() -> str:
    arr = np.full((100, 160, 3), 240, dtype=np.uint8)
    return base64.b64encode(encode_jpeg_rgb(arr, quality=80)).decode("ascii")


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
            encoded_width=160,
            encoded_height=100,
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
    def __init__(self, *, dry_run: bool = False) -> None:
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
        self.frames = _FakeFrameSlot()
        self.uia = UiaSnapshotEvent(
            request_id="u",
            foreground=ForegroundWindowInfo(hwnd=10, pid=10, process_name="notepad.exe", window_title="Notes"),
            elements=[],
        )
        self.executed: list[Any] = []

    async def request_frame(self) -> AckEvent:
        self.frames.push()
        return AckEvent(request_id="f", ok=True, message="ok")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return self.uia

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        return ActionResultEvent(
            request_id="a", ok=True, dry_run=self.hello.dry_run, blocked_by_emergency_stop=False, message="ok"
        )


def test_parse_focus_window_spec_validation() -> None:
    s1 = parse_focus_window_spec({"kind": "focus_window", "process_name": "notepad.exe"})
    assert s1.process_name == "notepad.exe"
    assert s1.restore_minimized is True
    assert s1.timeout_ms == 1500

    s2 = parse_focus_window_spec({"kind": "focus_window", "hwnd": 12345, "restore_minimized": False, "timeout_ms": 800})
    assert s2.hwnd == 12345
    assert s2.restore_minimized is False

    with pytest.raises(ValueError, match="at least one"):
        parse_focus_window_spec({"kind": "focus_window"})
    with pytest.raises(ValueError, match="hwnd"):
        parse_focus_window_spec({"kind": "focus_window", "hwnd": 0})
    with pytest.raises(ValueError, match="unknown field"):
        parse_focus_window_spec({"kind": "focus_window", "process_name": "a.exe", "bogus": 1})
    with pytest.raises(ValueError, match="timeout_ms"):
        parse_focus_window_spec({"kind": "focus_window", "process_name": "a.exe", "timeout_ms": 50})


def test_match_window_entry_aliases_and_priority() -> None:
    wins = [
        WindowEntry(
            hwnd=101,
            pid=1,
            process_name="ApplicationFrameHost.exe",
            window_title="计算器",
            bbox_norm=(100, 100, 300, 400),
            is_minimized=False,
            is_foreground=False,
            raw_title="计算器",
        ),
        WindowEntry(
            hwnd=102,
            pid=2,
            process_name="notepad.exe",
            window_title="Min Note",
            bbox_norm=(0, 0, 0, 0),
            is_minimized=True,
            is_foreground=False,
            raw_title="Min Note",
        ),
        WindowEntry(
            hwnd=103,
            pid=3,
            process_name="notepad.exe",
            window_title="Visible Note",
            bbox_norm=(200, 200, 500, 500),
            is_minimized=False,
            is_foreground=False,
            raw_title="Visible Note",
        ),
    ]
    m_calc = match_window_entry(FocusWindowSpec(process_name="calculator"), wins)
    assert m_calc is not None and m_calc.hwnd == 101

    # Prefers non-minimized visible window when multiple share process_name
    m_np = match_window_entry(FocusWindowSpec(process_name="notepad"), wins)
    assert m_np is not None and m_np.hwnd == 103


def test_open_windows_redaction_and_focus_window_safety_gates(tmp_path) -> None:
    async def _run() -> None:
        fake_wins = [
            WindowEntry(
                hwnd=10,
                pid=10,
                process_name="notepad.exe",
                window_title="Notes - Notepad",
                bbox_norm=(50, 50, 400, 400),
                is_minimized=False,
                is_foreground=True,
                raw_title="Notes - Notepad",
            ),
            WindowEntry(
                hwnd=20,
                pid=20,
                process_name="1password.exe",
                window_title="[REDACTED Tier-3 Window]",
                bbox_norm=(100, 100, 500, 500),
                is_minimized=False,
                is_foreground=False,
                blocked_tier3=True,
                raw_title="1Password - Secret Vault",
            ),
            WindowEntry(
                hwnd=30,
                pid=30,
                process_name="msedge.exe",
                window_title="Bing - Microsoft Edge",
                bbox_norm=(150, 150, 800, 700),
                is_minimized=False,
                is_foreground=False,
                requires_session_tier1=True,
                raw_title="Bing - Microsoft Edge",
            ),
        ]
        focused_hwnds: list[int] = []

        def _fake_focus(h: int) -> bool:
            focused_hwnds.append(h)
            return True

        cfg = BrainConfig()
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=False,
            core_live=True,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            window_lister=lambda: fake_wins,
            window_focuser=_fake_focus,
        )
        ipc = _FakeIpc(dry_run=False)
        rt._ipc = ipc

        # 1. screen_observe(include_windows=True) returns redacted Tier-3 window (no raw_title leak!)
        obs = await rt.tool_screen_observe(include_windows=True)
        assert obs["ok"] is True
        assert obs["open_window_count"] == 3
        pw = next(w for w in obs["open_windows"] if w["process_name"] == "1password.exe")
        assert pw["blocked_tier3"] is True
        assert pw["window_title"] == "[REDACTED Tier-3 Window]"
        assert "raw_title" not in pw

        # 2. Tier-3 password manager MUST be hard-denied (focus_fn NOT called, step 2 skipped!)
        res_t3 = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "1password.exe"},
                {"kind": "type_text", "text": "x"},
            ],
            verify_after=False,
        )
        assert res_t3["ok"] is False
        assert res_t3["status"] == "denied"
        assert res_t3["tier"] == "tier3_never_touch"
        assert res_t3["skipped_count"] == 1
        assert focused_hwnds == []

        # 3. Tier-1 guarded app (msedge.exe) MUST be denied without session_id!
        res_t1_deny = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "process_name": "msedge.exe"}],
            verify_after=False,
        )
        assert res_t1_deny["ok"] is False
        assert res_t1_deny["status"] == "denied"
        assert res_t1_deny["tier"] == "tier1_session_grant"
        assert focused_hwnds == []

        # 4. With valid Tier-1 session_id, msedge.exe focus succeeds!
        grant = rt.auth.open_session(client_name="test-ai", allowed_apps=["msedge.exe"])
        res_t1_ok = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "process_name": "msedge.exe"}],
            session_id=grant.session_id,
            verify_after=False,
        )
        assert res_t1_ok["ok"] is True
        assert focused_hwnds == [30]

        # 5. Window not found aborts remaining steps cleanly
        res_nf = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "no_such_app.exe"},
                {"kind": "click", "x": 100, "y": 100},
            ],
            verify_after=False,
        )
        assert res_nf["ok"] is False
        assert res_nf["status"] == "window_not_found"
        assert res_nf["skipped_count"] == 1

        # 6. EMERGENCY_STOP blocks focus_window immediately
        ipc.emergency_stop = True
        res_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "focus_window", "process_name": "notepad.exe"}],
            verify_after=False,
        )
        assert res_es["ok"] is False
        assert res_es["status"] == "blocked_by_emergency_stop"
        assert focused_hwnds == [30]  # Not incremented!

    asyncio.run(_run())


def test_fast_bgra_cta_extraction_and_merge() -> None:
    bgra = np.full((120, 240, 4), (248, 248, 248, 255), dtype=np.uint8)
    bgra[30:80, 40:180] = (235, 99, 37, 255)  # Blue button in BGRA
    bgra[45:65, 70:150] = (255, 255, 255, 255)  # White text inside blue button
    cta = extract_light_on_dark_cta_bgra(bgra)
    assert cta is not None
    assert cta.shape == bgra.shape
    assert int(np.sum(cta[45:65, 70:150, 0] == 0)) > 100
    assert int(cta[5, 5, 0]) == 255

    merged = _merge_ocr_passes(
        [OcrBox("Header", "Header", (10, 5, 80, 20), (10, 5, 80, 20))],
        [
            OcrBox("ClickMe", "ClickMe", (200, 400, 700, 600), (60, 40, 160, 70)),
            OcrBox("Noise", "Noise", (800, 800, 950, 950), (190, 90, 230, 115)),
        ],
        bgra,
        offset_px=(0, 0),
        is_bgra=True,
    )
    assert [b.text for b in merged] == ["Header", "ClickMe"]


def test_mcp_schema_v7_keeps_11_tools_and_exposes_windows_and_focus(tmp_path) -> None:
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
    assert "include_windows" in obs_schema
    act_tool = next(t for t in tools if t.name == "desktop_perform_actions")
    act_schema = str(getattr(act_tool, "input_schema", None) or getattr(act_tool, "inputSchema", None))
    assert "focus_window" in act_schema

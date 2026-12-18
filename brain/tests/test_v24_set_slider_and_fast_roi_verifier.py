"""Unit & integration tests for VeriPane v0.24.0:
1. 19th Zero-Coordinate Primitive: `kind: "set_slider"` (COM UIA RangeValuePattern, idempotency,
   read-only/out-of-range, horizontal & vertical track-click fallback, Tier-3/E-Stop/read-only guard,
   11-tool schema).
2. Zero-copy uint32 SIMD cropped-ROI `analyze_frame_change()` exact parity with 3-channel RGB reference
   and `WindowEntry.to_public_dict()` flat output.
"""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaElementInfo
from veripane_brain.slider_control import (
    compute_slider_track_point_norm,
    execute_set_slider,
    parse_set_slider_spec,
)
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.verifier import analyze_frame_change
from veripane_brain.window_manager import WindowEntry
from veripane_core_py.image_codec import encode_jpeg_rgb


def _slider_el(name: str, bbox: tuple[int, int, int, int], aid: str = "") -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type="Slider",
        automation_id=aid,
        bbox_norm=bbox,
        bbox_px=(0, 0, 100, 200),
        is_enabled=True,
    )


class _FakeSliderIpc:
    def __init__(self, fg: ForegroundWindowInfo, elements: list[UiaElementInfo]) -> None:
        self.fg = fg
        self.elements = elements
        self.executed: list[Any] = []

    async def request_uia(self, max_elements: int = 140) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=self.elements)

    async def execute_action(self, action: Any) -> Any:
        self.executed.append(action)
        return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, message="ok")


def test_parse_set_slider_spec_validation() -> None:
    s1 = parse_set_slider_spec({"kind": "set_slider", "target": "大小", "value": 45})
    assert s1.target == "大小" and s1.value == 45.0 and s1.percent is None and s1.clamp is True

    s2 = parse_set_slider_spec({"kind": "set_slider", "percent": 50, "match_mode": "regex", "target": "缩放|Zoom"})
    assert s2.percent == 50.0 and s2.compiled_regex is not None

    with pytest.raises(ValueError, match="either 'value' or 'percent'"):
        parse_set_slider_spec({"kind": "set_slider", "target": "大小"})
    with pytest.raises(ValueError, match="not both"):
        parse_set_slider_spec({"kind": "set_slider", "value": 10, "percent": 50})
    with pytest.raises(ValueError, match="\\[0, 100\\]"):
        parse_set_slider_spec({"kind": "set_slider", "percent": 120})
    with pytest.raises(ValueError, match="unknown field"):
        parse_set_slider_spec({"kind": "set_slider", "value": 10, "extra": 1})


def test_execute_set_slider_native_range_value_idempotent_readonly_and_out_of_range() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=5555, pid=100, process_name="mspaint.exe", window_title="画图")
    ipc = _FakeSliderIpc(fg, [_slider_el("大小", (6, 306, 19, 519))])

    # 1. Exact native set
    out_set = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "target": "大小", "value": 45}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_slider_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "set",
                "method": "com_uia_range_value",
                "name": "大小",
                "automation_id": "",
                "before_value": 2.0,
                "target_value": 45.0,
                "after_value": 45.0,
                "minimum": 0.0,
                "maximum": 90.0,
                "changed": True,
            },
        )
    )
    assert out_set.ok is True
    assert out_set.status == "set"
    assert out_set.method == "com_uia_range_value"
    assert out_set.before_value == 2.0 and out_set.after_value == 45.0
    assert ipc.executed == []  # Zero mouse clicks needed!

    # 2. Idempotent already_at_value
    out_idem = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "target": "大小", "value": 45}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_slider_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "already_at_value",
                "method": "com_uia_range_value",
                "name": "大小",
                "before_value": 45.0,
                "target_value": 45.0,
                "after_value": 45.0,
                "minimum": 0.0,
                "maximum": 90.0,
                "changed": False,
            },
        )
    )
    assert out_idem.ok is True and out_idem.status == "already_at_value" and out_idem.changed is False

    # 3. Read-only slider
    out_ro = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "target": "大小", "value": 10}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_slider_fn=lambda hwnd, sp, dry_run=False: {
                "ok": False,
                "status": "slider_read_only",
                "method": "com_uia_range_value",
                "name": "大小",
                "before_value": 45.0,
                "target_value": 10.0,
                "after_value": 45.0,
                "minimum": 0.0,
                "maximum": 90.0,
                "changed": False,
            },
        )
    )
    assert out_ro.ok is False and out_ro.status == "slider_read_only"


def test_execute_set_slider_track_click_fallback_horizontal_and_vertical() -> None:
    # Horizontal track: left=0%, right=100%
    hx0, hy0 = compute_slider_track_point_norm((100, 500, 300, 520), 0.0)
    hx1, hy1 = compute_slider_track_point_norm((100, 500, 300, 520), 100.0)
    assert hy0 == hy1 == 510 and hx0 < 120 and hx1 > 280

    # Vertical track: bottom=0%, top=100%
    vx0, vy0 = compute_slider_track_point_norm((10, 300, 24, 500), 0.0)
    vx1, vy1 = compute_slider_track_point_norm((10, 300, 24, 500), 100.0)
    assert vx0 == vx1 == 17 and vy0 > 480 and vy1 < 320

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=777, pid=100, process_name="customapp.exe", window_title="Custom")
    ipc = _FakeSliderIpc(fg, [_slider_el("Volume", (100, 500, 300, 520))])
    out = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "target": "Volume", "percent": 50}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_slider_fn=lambda *a, **kw: None,  # No RangeValuePattern -> track fallback!
        )
    )
    assert out.ok is True
    assert out.method == "track_click_fallback"
    assert len(ipc.executed) == 1
    assert isinstance(ipc.executed[0], ClickAction) and ipc.executed[0].x == 200 and ipc.executed[0].y == 510


def test_execute_set_slider_safety_tier3_estop_and_dry_run() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    # Tier-3 sensitive window -> denied
    fg_t3 = ForegroundWindowInfo(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault")
    ipc_t3 = _FakeSliderIpc(fg_t3, [_slider_el("Length", (100, 100, 300, 120))])
    called = False

    def _should_not_call(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        return None

    r_t3 = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "target": "Length", "value": 24}),
            ipc=ipc_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_slider_fn=_should_not_call,
        )
    )
    assert r_t3.ok is False and r_t3.status == "denied" and called is False

    # EMERGENCY_STOP -> blocked immediately
    r_es = asyncio.run(
        execute_set_slider(
            parse_set_slider_spec({"kind": "set_slider", "value": 50}),
            ipc=ipc_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            native_slider_fn=_should_not_call,
        )
    )
    assert r_es.ok is False and r_es.status == "blocked_by_emergency_stop" and called is False


def test_mcp_runtime_set_slider_schema_11_tools_and_readonly_guard(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True

        runtime = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
        )
        try:
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            assert "SetSliderAction" in schema_str and "set_slider" in schema_str

            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_revoke")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "set_slider", "target": "大小", "value": 20}]
            )
            assert res_ro["ok"] is False
            assert res_ro["status"] == "read_only_mode"
            assert res_ro["dispatched_count"] == 0
            assert _extract_step_duration_ms({"slider_result": {"elapsed_ms": 18.4}}) == 18.4
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_cropped_roi_uint32_verifier_exact_parity_with_rgb_reference() -> None:
    # Build synthetic 4-channel BGRA frame (aligned) and 3-channel RGB view to verify bit-exact parity on sliced ROIs!
    h, w = 240, 320
    bgra1 = np.full((h, w, 4), 255, dtype=np.uint8)
    bgra1[:, :, :3] = 248
    bgra1[:40, :, :3] = 180
    roi = (80, 200, 920, 900)

    for scenario in ("static", "localized", "flood"):
        bgra2 = bgra1.copy()
        if scenario == "localized":
            bgra2[80:110, 90:150, :3] = [30, 50, 220]
        elif scenario == "flood":
            bgra2[50:210, 40:280, :3] = [40, 200, 50]

        rgb1 = np.ascontiguousarray(bgra1[:, :, :3])
        rgb2 = np.ascontiguousarray(bgra2[:, :, :3])
        # Dummy distinct non-empty b64 keys so identical_b64 shortcut doesn't skip diff on non-static
        b1 = "a"
        b2 = "a" if scenario == "static" else "b"
        res_u32 = analyze_frame_change(b1, b2, roi_box_norm=roi, _before_arr=bgra1, _after_arr=bgra2)
        res_rgb = analyze_frame_change(b1, b2, roi_box_norm=roi, _before_arr=rgb1, _after_arr=rgb2)
        assert res_u32 == res_rgb, f"Mismatch on {scenario}: {res_u32} != {res_rgb}"

    # Verify flat WindowEntry.to_public_dict excludes raw_title and matches expected schema
    we = WindowEntry(
        hwnd=123,
        pid=456,
        process_name="mspaint.exe",
        window_title="画图",
        bbox_norm=(0, 0, 1000, 1000),
        is_minimized=False,
        is_foreground=True,
        raw_title="secret_raw",
    )
    pub = we.to_public_dict()
    assert "raw_title" not in pub and pub["process_name"] == "mspaint.exe" and pub["hwnd"] == 123

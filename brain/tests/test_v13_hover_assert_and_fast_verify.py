"""Tests for v0.13.0: `hover_text`, `assert_screen`, bit-exact uint32 verifier + frame cache, and fast frame diff."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.image_codec import encode_jpeg_bgra
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaElementInfo
from veripane_brain.text_grounding import HoverTextSpec, parse_hover_text_spec
from veripane_brain.verifier import ActionExpectation, PostActionVerifier, analyze_frame_change
from veripane_brain.wait_conditions import (
    AssertScreenSpec,
    compute_frame_diff_ratio_b64,
    execute_assert_screen,
    parse_assert_screen_spec,
)
from veripane_brain.window_manager import WindowEntry


def test_parse_hover_text_and_assert_screen_validation() -> None:
    h = parse_hover_text_spec({"kind": "hover_text", "text": "高级查看", "dwell_ms": 120})
    assert h.text == "高级查看" and h.dwell_ms == 120 and h.source == "auto"

    with pytest.raises(ValueError, match="text"):
        parse_hover_text_spec({"kind": "hover_text", "text": "   "})
    with pytest.raises(ValueError, match="dwell_ms"):
        parse_hover_text_spec({"kind": "hover_text", "text": "OK", "dwell_ms": 9999})
    with pytest.raises(ValueError, match="unknown field"):
        parse_hover_text_spec({"kind": "hover_text", "text": "OK", "clicks": 1})

    a = parse_assert_screen_spec(
        {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": True, "message": "closed"}
    )
    assert a.condition == "window_open" and a.negate is True and a.message == "closed"

    with pytest.raises(ValueError, match="condition"):
        parse_assert_screen_spec({"kind": "assert_screen", "condition": "screen_changed", "value": "x"})
    with pytest.raises(ValueError, match="value"):
        parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": ""})
    with pytest.raises(ValueError, match="unknown field"):
        parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": "x", "timeout_ms": 100})


def test_execute_assert_screen_all_conditions_and_tier3_redaction() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        fake_uia = SimpleNamespace(
            foreground=ForegroundWindowInfo(hwnd=111, pid=222, process_name="charmap.exe", window_title="字符映射表"),
            elements=[
                UiaElementInfo(
                    name="高级查看(V)",
                    control_type="CheckBox",
                    automation_id="105",
                    bbox_norm=(100, 200, 220, 240),
                    bbox_px=(100, 200, 220, 240),
                    is_enabled=True,
                )
            ],
        )

        class _FakeIpc:
            hello = None

            async def request_uia(self, max_elements: int = 80):
                return fake_uia

        # 1. uia_text match + negate failure
        r_ok = await execute_assert_screen(
            AssertScreenSpec(condition="uia_text", value="高级查看"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
        )
        assert r_ok.passed is True and r_ok.observed.get("matched_element") == "高级查看(V)"

        r_neg_fail = await execute_assert_screen(
            AssertScreenSpec(condition="uia_text", value="高级查看", negate=True, message="must_hide"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
        )
        assert r_neg_fail.passed is False and "[must_hide]" in r_neg_fail.reason

        # 2. window_open & negated window_open
        wins = [
            WindowEntry(
                hwnd=501,
                pid=900,
                process_name="charmap.exe",
                window_title="字符映射表",
                bbox_norm=(0, 0, 500, 500),
                is_minimized=False,
                is_foreground=True,
            )
        ]

        async def _list_wins():
            return wins

        r_open = await execute_assert_screen(
            AssertScreenSpec(condition="window_open", value="charmap.exe"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            list_windows_fn=_list_wins,
        )
        assert r_open.passed is True and r_open.observed["matched_count"] == 1

        r_not_open = await execute_assert_screen(
            AssertScreenSpec(condition="window_open", value="notepad.exe", negate=True),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            list_windows_fn=_list_wins,
        )
        assert r_not_open.passed is True

        # 3. Tier-3 foreground window MUST be denied & redacted (zero text leakage!)
        t3_uia = SimpleNamespace(
            foreground=ForegroundWindowInfo(hwnd=999, pid=888, process_name="1password.exe", window_title="1Password Vault Secret"),
            elements=[],
        )

        class _T3Ipc:
            hello = None

            async def request_uia(self, max_elements: int = 80):
                return t3_uia

        r_t3 = await execute_assert_screen(
            AssertScreenSpec(condition="window_title", value="Secret"),
            ipc=_T3Ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
        )
        assert r_t3.passed is False
        assert r_t3.denied_by_tier3 is True
        assert r_t3.observed == {"redacted": True}
        assert "Secret" not in str(r_t3.observed)

        # 4. E-Stop aborts assert_screen immediately
        r_es = await execute_assert_screen(
            AssertScreenSpec(condition="window_open", value="charmap.exe"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert r_es.passed is False and r_es.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_uint32_verifier_bit_exact_and_frame_cache() -> None:
    # Build two synthetic 320x180 BGRA frames (high white canvas + localized colored patch)
    bgra1 = np.full((180, 320, 4), 255, dtype=np.uint8)
    bgra1[10:30, 10:30, :3] = (10, 20, 30)
    bgra2 = bgra1.copy()
    bgra2[50:110, 80:180, :3] = (20, 180, 60)

    b64_1 = base64.b64encode(encode_jpeg_bgra(bgra1, quality=92)).decode("ascii")
    b64_2 = base64.b64encode(encode_jpeg_bgra(bgra2, quality=92)).decode("ascii")

    # Compare 4-channel BGRA SIMD path vs 3-channel RGB fallback on identical pixel arrays -> 100% BIT-EXACT!
    m_bgra = analyze_frame_change(b64_1, b64_2, _before_arr=bgra1, _after_arr=bgra2)
    m_rgb3 = analyze_frame_change(b64_1, b64_2, _before_arr=bgra1[:, :, :3], _after_arr=bgra2[:, :, :3])
    assert m_bgra == m_rgb3
    assert m_bgra["changed_pixel_ratio"] > 0.08
    assert m_bgra["white_canvas_loss_ratio"] > 0.08

    # PostActionVerifier caches decoded frames across consecutive steps
    ver = PostActionVerifier(ActionExpectation(allow_window_switch=True))
    fg = ForegroundWindowInfo(hwnd=10, pid=20, process_name="notepad.exe", window_title="Doc")
    r1 = ver.verify(action=ClickAction(x=500, y=500), before_fg=fg, after_fg=fg, before_frame_b64=b64_1, after_frame_b64=b64_2)
    assert r1.ok is True
    assert len(ver._frame_cache) == 2

    # Fast zero-swizzle frame diff returns > 0 for different frames, 0 for identical
    assert compute_frame_diff_ratio_b64(b64_1, b64_1) == 0.0
    assert compute_frame_diff_ratio_b64(b64_1, b64_2) > 0.05


def test_mcp_schema_still_11_tools_and_exposes_hover_and_assert(tmp_path: Path) -> None:
    async def _run() -> None:
        async def _fake_consent(_req: Any) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="test")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_fake_consent,
            window_lister=lambda: [
                WindowEntry(
                    hwnd=404,
                    pid=505,
                    process_name="notepad.exe",
                    window_title="Notes.txt",
                    bbox_norm=(0, 0, 500, 500),
                    is_minimized=False,
                    is_foreground=True,
                )
            ],
        )
        try:
            # Test assert_screen pass & fail inside runtime batch
            res_pass = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "assert_screen", "condition": "window_open", "value": "notepad.exe"},
                    {"kind": "assert_screen", "condition": "window_open", "value": "charmap.exe", "negate": True},
                ],
                verify_after=False,
            )
            assert res_pass["ok"] is True and res_pass["executed_count"] == 2

            res_fail = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "assert_screen", "condition": "window_open", "value": "nonexistent_app_xyz.exe"},
                ],
                verify_after=False,
            )
            assert res_fail["ok"] is False
            assert res_fail["status"] == "assertion_failed"
            assert res_fail["error_code"] == "assertion_failed"

            # Verify strictly 11 MCP tools and schema includes hover_text + assert_screen!
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "hover_text" in kinds
            assert "assert_screen" in kinds
        finally:
            await rt.shutdown()

    asyncio.run(_run())

"""Unit tests for VeriPane v0.53.0 (Round 51):
- 48th Zero-Coordinate Semantic Primitive: `read_audio_state` (read-only safe Windows Core Audio COM)
- Accelerated `core_py/veripane_core_py/uia.py` COM vtable dispatch (`_bind_vfn`, `_vcall`, `_com_release`)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadAudioStateSpec,
    execute_read_audio_state,
    parse_read_audio_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=2002, process_name="notepad.exe", window_title="Notes - Notepad"
        )
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=1920, height=1080),
            dry_run=True,
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(
            request_id="req-v53",
            foreground=self._fg,
            elements=[],
        )


def test_parse_read_audio_state_spec_validation() -> None:
    s0 = parse_read_audio_state_spec({"kind": "read_audio_state"})
    assert s0 == ReadAudioStateSpec(
        include_capture=True,
        peak_threshold=0.001,
        expect_muted=None,
        expect_mic_muted=None,
        expect_audio_playing=None,
        expect_min_volume=None,
        expect_max_volume=None,
        expect_device_contains="",
    )

    s1 = parse_read_audio_state_spec(
        {
            "kind": "read_audio_state",
            "include_capture": False,
            "peak_threshold": 0.02,
            "expect_muted": False,
            "expect_mic_muted": True,
            "expect_audio_playing": True,
            "expect_min_volume": 10,
            "expect_max_volume": 95.5,
            "expect_device_contains": "Speakers",
        }
    )
    assert s1.include_capture is False
    assert s1.peak_threshold == 0.02
    assert s1.expect_muted is False
    assert s1.expect_mic_muted is True
    assert s1.expect_audio_playing is True
    assert s1.expect_min_volume == 10.0
    assert s1.expect_max_volume == 95.5
    assert s1.expect_device_contains == "Speakers"

    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_audio_state_spec({"kind": "read_audio_state", "set_volume": 50})

    with pytest.raises(ValueError, match="peak_threshold"):
        parse_read_audio_state_spec({"kind": "read_audio_state", "peak_threshold": 1.5})

    with pytest.raises(ValueError, match="expect_min_volume"):
        parse_read_audio_state_spec({"kind": "read_audio_state", "expect_min_volume": True})

    with pytest.raises(ValueError, match="expect_min_volume must be <= expect_max_volume"):
        parse_read_audio_state_spec(
            {"kind": "read_audio_state", "expect_min_volume": 80, "expect_max_volume": 20}
        )

    with pytest.raises(ValueError, match="expect_muted"):
        parse_read_audio_state_spec({"kind": "read_audio_state", "expect_muted": "no"})


def test_execute_read_audio_state_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample: dict[str, Any] = {
        "has_output_device": True,
        "device_name": "Speakers (Realtek High Definition Audio)",
        "volume_pct": 64.0,
        "is_muted": False,
        "channels": 2,
        "peak_level": 0.285,
        "is_audio_playing": True,
        "has_input_device": True,
        "mic_device_name": "Microphone (USB Audio)",
        "mic_volume_pct": 85.0,
        "mic_is_muted": False,
        "mic_channels": 1,
        "mic_peak_level": 0.0,
    }

    async def _run() -> None:
        out = await execute_read_audio_state(
            parse_read_audio_state_spec(
                {
                    "kind": "read_audio_state",
                    "expect_muted": False,
                    "expect_mic_muted": False,
                    "expect_audio_playing": True,
                    "expect_min_volume": 50,
                    "expect_max_volume": 80,
                    "expect_device_contains": "realtek",
                }
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["volume_pct"] == 64.0
        assert pub["is_muted"] is False
        assert pub["is_audio_playing"] is True
        assert pub["mic_device_name"] == "Microphone (USB Audio)"

        # Speaker mute mismatch
        m1 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_muted=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m1.ok is False and m1.error_code == "audio_mute_mismatch"

        # Mic mute mismatch
        m2 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_mic_muted=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m2.ok is False and m2.error_code == "audio_mic_mute_mismatch"

        # Playback mismatch
        m3 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_audio_playing=False),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m3.ok is False and m3.error_code == "audio_playback_mismatch"

        # Volume below min
        m4 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_min_volume=90.0),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m4.ok is False and m4.error_code == "audio_volume_below_min"

        # Volume above max
        m5 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_max_volume=30.0),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m5.ok is False and m5.error_code == "audio_volume_above_max"

        # Device mismatch
        m6 = await execute_read_audio_state(
            ReadAudioStateSpec(expect_device_contains="AirPods"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: sample,
        )
        assert m6.ok is False and m6.error_code == "audio_device_mismatch"

        # Unavailable fallback
        u0 = await execute_read_audio_state(
            ReadAudioStateSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=lambda _ic, _pt: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

    asyncio.run(_run())


def test_execute_read_audio_state_tier3_and_estop() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    async def _run() -> None:
        estop = await execute_read_audio_state(
            ReadAudioStateSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False
        assert estop.blocked_by_emergency_stop is True
        assert estop.status == "blocked_by_emergency_stop"

        called = False

        def _never(_ic: bool, _pt: float) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password Vault")
        denied = await execute_read_audio_state(
            ReadAudioStateSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_audio_state_fn=_never,
        )
        assert denied.ok is False
        assert denied.status == "denied"
        assert denied.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_schema_linter_trace_and_readonly_mode_for_read_audio_state(tmp_path: Path) -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadAudioStateAction" in titles
    assert "audio_state_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v53-audio-state-check",
            "actions": [
                {
                    "kind": "read_audio_state",
                    "include_capture": True,
                    "expect_muted": False,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = False
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    runtime._ipc = _FakeIpc()  # type: ignore[assignment]

    async def _run() -> None:
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_audio_state"}],
            verify_after=False,
        )
        assert res.get("status") != "read_only_mode"
        if sys.platform == "win32":
            assert res.get("ok") is True
            au = (res["results"][0]).get("audio_state_result") or {}
            assert au.get("status") == "ok"
            assert 0.0 <= float(au.get("peak_level", 0.0)) <= 1.0

    asyncio.run(_run())


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Core Audio + COM UIA vcall smoke test")
def test_fast_com_vcall_and_live_audio_state_smoke() -> None:
    from veripane_core_py import uia

    res = uia.read_win32_audio_state(include_capture=True, peak_threshold=0.001)
    assert isinstance(res, dict)
    assert isinstance(res["has_output_device"], bool)
    assert 0.0 <= float(res["peak_level"]) <= 1.0
    if res["has_output_device"]:
        assert isinstance(res["device_name"], str)
        assert res["volume_pct"] is None or (0.0 <= float(res["volume_pct"]) <= 100.0)
    # Verify single-deref COM vtable caches were populated cleanly!
    assert len(uia._VFN_CACHE) > 0
    assert len(uia._RELEASE_FN_CACHE) > 0

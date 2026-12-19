"""Unit & integration tests for v0.72.0 (Round 70 Milestone — 67th primitive `read_media_and_camera_privacy` + fast menu/findwin)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadMediaAndCameraPrivacySpec,
    execute_read_media_and_camera_privacy,
    parse_read_media_and_camera_privacy_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=4242, process_name="notepad.exe", window_title="Untitled - Notepad"
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> Any:
        return SimpleNamespace(foreground=self._fg, elements=[])


def test_v72_spec_parsing_and_67_primitive_wiring() -> None:
    sp = parse_read_media_and_camera_privacy_spec({"kind": "read_media_and_camera_privacy"})
    assert sp == ReadMediaAndCameraPrivacySpec()

    sp2 = parse_read_media_and_camera_privacy_spec(
        {
            "kind": "read_media_and_camera_privacy",
            "expect_webcam_in_use": False,
            "expect_microphone_in_use": False,
            "expect_in_active_call_or_recording": False,
            "expect_webcam_allowed": True,
            "expect_microphone_allowed": True,
            "expect_location_allowed": False,
        }
    )
    assert sp2.expect_webcam_allowed is True
    assert sp2.expect_location_allowed is False

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_media_and_camera_privacy", "list_apps": True},
        {"kind": "read_media_and_camera_privacy", "expect_webcam_in_use": "no"},
        {"kind": "read_media_and_camera_privacy", "expect_microphone_allowed": 1},
    ):
        with pytest.raises(ValueError):
            parse_read_media_and_camera_privacy_spec(bad)

    assert "read_media_and_camera_privacy" in _MCP_SEMANTIC_PARSERS
    assert "read_media_and_camera_privacy" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 67
    assert _READ_ONLY_SPEC_TYPES.count(ReadMediaAndCameraPrivacySpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadMediaAndCameraPrivacySpec) == 1
    assert "media_camera_privacy_result" in _STEP_DURATION_KEYS

    schema_items = _ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or []
    titles = [item.get("title") for item in schema_items if isinstance(item, dict)]
    assert "ReadMediaAndCameraPrivacyAction" in titles


def test_v72_execute_assertions_and_security_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    sample = {
        "webcam_policy": "allow",
        "webcam_allowed": True,
        "webcam_in_use": False,
        "webcam_active_count": 0,
        "microphone_policy": "allow",
        "microphone_allowed": True,
        "microphone_in_use": True,
        "microphone_active_count": 1,
        "location_policy": "deny",
        "location_allowed": False,
        "location_in_use": False,
        "location_active_count": 0,
        "in_active_call_or_recording": True,
    }

    async def _run() -> None:
        ipc = _DummyIpc()
        out_ok = await execute_read_media_and_camera_privacy(
            ReadMediaAndCameraPrivacySpec(
                expect_webcam_in_use=False,
                expect_microphone_in_use=True,
                expect_in_active_call_or_recording=True,
                expect_webcam_allowed=True,
                expect_microphone_allowed=True,
                expect_location_allowed=False,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_privacy_fn=lambda: sample,
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert out_ok.in_active_call_or_recording is True
        assert out_ok.microphone_active_count == 1

        for spec_fail, exp_code in (
            (ReadMediaAndCameraPrivacySpec(expect_webcam_in_use=True), "webcam_in_use_mismatch"),
            (ReadMediaAndCameraPrivacySpec(expect_microphone_in_use=False), "microphone_in_use_mismatch"),
            (ReadMediaAndCameraPrivacySpec(expect_in_active_call_or_recording=False), "active_call_or_recording_mismatch"),
            (ReadMediaAndCameraPrivacySpec(expect_webcam_allowed=False), "webcam_policy_mismatch"),
            (ReadMediaAndCameraPrivacySpec(expect_microphone_allowed=False), "microphone_policy_mismatch"),
            (ReadMediaAndCameraPrivacySpec(expect_location_allowed=True), "location_policy_mismatch"),
        ):
            out_f = await execute_read_media_and_camera_privacy(
                spec_fail,
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_privacy_fn=lambda: sample,
            )
            assert out_f.ok is False
            assert out_f.status == "assertion_failed"
            assert out_f.error_code == exp_code

        out_unav = await execute_read_media_and_camera_privacy(
            ReadMediaAndCameraPrivacySpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_privacy_fn=lambda: None,
        )
        assert out_unav.ok is False
        assert out_unav.error_code == "media_camera_privacy_unavailable"

        out_estop = await execute_read_media_and_camera_privacy(
            ReadMediaAndCameraPrivacySpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_privacy_fn=lambda: sample,
        )
        assert out_estop.ok is False
        assert out_estop.status == "blocked_by_emergency_stop"

        ipc_t3 = _DummyIpc(
            ForegroundWindowInfo(hwnd=999, pid=9999, process_name="KeePassXC.exe", window_title="Vault - KeePassXC")
        )
        out_t3 = await execute_read_media_and_camera_privacy(
            ReadMediaAndCameraPrivacySpec(),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_privacy_fn=lambda: sample,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True

    asyncio.run(_run())


def test_v72_playbook_linter_trace_and_native_zero_pii() -> None:
    report = validate_playbook_payload(
        {
            "version": "1.0",
            "name": "v72_privacy_check",
            "actions": [
                {
                    "kind": "read_media_and_camera_privacy",
                    "expect_in_active_call_or_recording": False,
                }
            ],
        }
    )
    assert report["ok"] is True
    assert report["errors"] == []

    html = render_trace_html(
        "v72_privacy_trace",
        {
            "ok": True,
            "mode": "dry_run",
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_media_and_camera_privacy"},
                    "media_camera_privacy_result": {
                        "ok": True,
                        "status": "ok",
                        "webcam_in_use": False,
                        "microphone_in_use": False,
                        "elapsed_ms": 0.85,
                    },
                }
            ],
        },
    )
    assert "0.85" in html or "read_media_and_camera_privacy" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_media_and_camera_privacy

        mp = read_win32_media_and_camera_privacy()
        assert isinstance(mp, dict)
        assert mp["webcam_policy"] in ("allow", "deny", "unknown")
        assert mp["microphone_policy"] in ("allow", "deny", "unknown")
        assert isinstance(mp["in_active_call_or_recording"], bool)
        txt = json.dumps(mp).lower()
        for forbidden in ("nonpackaged", "app_name", "exe", "lastused", "c:\\"):
            assert forbidden not in txt


def test_v72_fast_active_menu_and_find_visible_windows_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_core_py.uia import find_visible_windows, read_win32_active_menu

    m1 = read_win32_active_menu()
    m2 = read_win32_active_menu()
    assert isinstance(m1, dict) and isinstance(m2, dict)
    assert "is_open" in m1 and "items" in m1
    assert m1["is_open"] == m2["is_open"]

    w1 = find_visible_windows()
    w2 = find_visible_windows()
    assert isinstance(w1, list) and isinstance(w2, list)
    assert len(w1) > 0
    assert find_visible_windows(title_substr="__never_matching_title_xyz__") == []

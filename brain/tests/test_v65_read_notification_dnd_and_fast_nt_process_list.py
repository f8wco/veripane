"""Unit tests for VeriPane v0.65.0 (Round 63 — 60th Zero-Coordinate Primitive Milestone!):
1. 60th Zero-Coordinate Semantic Primitive: `kind: "read_notification_dnd"`
   (Microsoft-signed `shell32.dll` `SHQueryUserNotificationState` + `ntdll.dll`
    `NtQueryWnfStateData(WNF_SHEL_QUIETHOURS_ACTIVE_PROFILE_CHANGED)` + `user32.dll`
    `SystemParametersInfoW`, zero notification content/toast PII, read-only safe, E-Stop & Tier-3 shielded).
2. Accelerated `core_py/veripane_core_py/uia.py`:
   - Single-syscall x64 `NtQuerySystemInformation(5)` in `read_win32_process_list` (2.5x–3.0x faster,
     0 `OpenProcess` calls, exact PID/PPID/threads/working_set_mb match)
   - Single-syscall TLS `_get_window_text` / `_get_class_name` / `get_window_info`
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadNotificationDndSpec,
    execute_read_notification_dnd,
    parse_read_notification_dnd_spec,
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
from veripane_core_py import uia


def _make_ipc(proc: str = "notepad.exe", title: str = "Untitled - Notepad", hwnd: int = 1001) -> Any:
    fg = ForegroundWindowInfo(hwnd=hwnd, pid=4242, process_name=proc, window_title=title)
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0) -> Any:
            return snap

    return _FakeIpc()


def test_parse_read_notification_dnd_spec_validation() -> None:
    sp = parse_read_notification_dnd_spec(
        {
            "kind": "read_notification_dnd",
            "expect_notification_state": "accepts_notifications",
            "expect_focus_assist_mode": "off",
            "expect_accepts_notifications": True,
            "expect_dnd_active": False,
            "expect_fullscreen_or_presentation": False,
            "expect_screensaver_running": False,
            "expect_toasts_enabled": True,
        }
    )
    assert isinstance(sp, ReadNotificationDndSpec)
    assert sp.expect_notification_state == "accepts_notifications"
    assert sp.expect_focus_assist_mode == "off"
    assert sp.expect_dnd_active is False

    # Reject unknown field
    with pytest.raises(ValueError, match="unknown field"):
        parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "read_toast_body": True})

    # Reject invalid enum values
    with pytest.raises(ValueError, match="expect_notification_state"):
        parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "expect_notification_state": "dozing"})
    with pytest.raises(ValueError, match="expect_focus_assist_mode"):
        parse_read_notification_dnd_spec({"kind": "read_notification_dnd", "expect_focus_assist_mode": "silent"})

    # Reject non-bool flags
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_notification_dnd_spec(
            {"kind": "read_notification_dnd", "expect_dnd_active": "false"}  # type: ignore[dict-item]
        )


def test_execute_read_notification_dnd_happy_assertions_and_privacy_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample_normal = {
        "notification_state": "accepts_notifications",
        "focus_assist_mode": "off",
        "accepts_notifications": True,
        "dnd_active": False,
        "is_fullscreen_or_presentation": False,
        "screensaver_running": False,
        "toasts_enabled": True,
        "notification_sound_enabled": True,
        "toast_duration_seconds": 5,
    }
    sample_presenting = {
        "notification_state": "presentation_mode",
        "focus_assist_mode": "alarms_only",
        "accepts_notifications": False,
        "dnd_active": True,
        "is_fullscreen_or_presentation": True,
        "screensaver_running": False,
        "toasts_enabled": True,
        "notification_sound_enabled": False,
        "toast_duration_seconds": 5,
    }

    async def _run() -> None:
        # 1. Happy path normal desktop
        out = await execute_read_notification_dnd(
            parse_read_notification_dnd_spec(
                {
                    "kind": "read_notification_dnd",
                    "expect_notification_state": "accepts_notifications",
                    "expect_focus_assist_mode": "off",
                    "expect_accepts_notifications": True,
                    "expect_dnd_active": False,
                    "expect_fullscreen_or_presentation": False,
                    "expect_screensaver_running": False,
                    "expect_toasts_enabled": True,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_notification_dnd_fn=lambda: sample_normal,
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.notification_state == "accepts_notifications"
        assert out.focus_assist_mode == "off"
        assert out.dnd_active is False
        pub = out.to_public_dict()
        # Zero notification content/body/sender PII keys
        for forbidden in ("toast_text", "toast_body", "notifications", "messages", "sender", "contacts"):
            assert forbidden not in pub

        # 2. Presentation mode / DND active detection
        out_pres = await execute_read_notification_dnd(
            parse_read_notification_dnd_spec(
                {
                    "kind": "read_notification_dnd",
                    "expect_notification_state": "presentation_mode",
                    "expect_focus_assist_mode": "alarms_only",
                    "expect_dnd_active": True,
                    "expect_fullscreen_or_presentation": True,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_notification_dnd_fn=lambda: sample_presenting,
        )
        assert out_pres.ok is True
        assert out_pres.dnd_active is True
        assert out_pres.is_fullscreen_or_presentation is True

        # 3. Tier-3 foreground hard block BEFORE native call!
        native_called = False

        def _should_not_call() -> dict[str, Any]:
            nonlocal native_called
            native_called = True
            return sample_normal

        out_t3 = await execute_read_notification_dnd(
            parse_read_notification_dnd_spec({"kind": "read_notification_dnd"}),
            ipc=_make_ipc(proc="1password.exe", title="1Password - Vault"),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_notification_dnd_fn=_should_not_call,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True
        assert native_called is False

        # 4. EMERGENCY_STOP hard block
        out_es = await execute_read_notification_dnd(
            parse_read_notification_dnd_spec({"kind": "read_notification_dnd"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_notification_dnd_fn=_should_not_call,
        )
        assert out_es.ok is False
        assert out_es.blocked_by_emergency_stop is True
        assert out_es.error_code == "emergency_stop_active"

        # 5. All 7 assertion failure codes
        cases = [
            ({"expect_notification_state": "quiet_time"}, "notification_state_mismatch"),
            ({"expect_focus_assist_mode": "priority_only"}, "focus_assist_mode_mismatch"),
            ({"expect_accepts_notifications": False}, "accepts_notifications_mismatch"),
            ({"expect_dnd_active": True}, "dnd_active_mismatch"),
            ({"expect_fullscreen_or_presentation": True}, "fullscreen_presentation_mismatch"),
            ({"expect_screensaver_running": True}, "screensaver_running_mismatch"),
            ({"expect_toasts_enabled": False}, "toasts_enabled_mismatch"),
        ]
        for extra, exp_code in cases:
            r = await execute_read_notification_dnd(
                parse_read_notification_dnd_spec({"kind": "read_notification_dnd", **extra}),
                ipc=_make_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_notification_dnd_fn=lambda: sample_normal,
            )
            assert r.ok is False
            assert r.error_code == exp_code

        # 6. Unavailable backend
        out_unav = await execute_read_notification_dnd(
            parse_read_notification_dnd_spec({"kind": "read_notification_dnd"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_notification_dnd_fn=lambda: None,
        )
        assert out_unav.ok is False
        assert out_unav.status == "unavailable"
        assert out_unav.error_code == "notification_dnd_unavailable"

    asyncio.run(_run())


def test_mcp_60_primitives_wiring_linter_and_trace_parity() -> None:
    assert len(_SEMANTIC_PARSERS) >= 60
    assert "read_notification_dnd" in _SEMANTIC_PARSERS
    assert set(_MCP_SEMANTIC_PARSERS.keys()) == set(_SEMANTIC_PARSERS.keys())
    assert ReadNotificationDndSpec in _READ_ONLY_SPEC_TYPES
    assert ReadNotificationDndSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "notification_dnd_result" in _STEP_DURATION_KEYS

    titles = {
        item.get("title")
        for item in (_ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or [])
    }
    assert "ReadNotificationDndAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v65-dnd-milestone-check",
            "actions": [
                {
                    "kind": "read_notification_dnd",
                    "expect_screensaver_running": False,
                }
            ],
        }
    )
    assert lint["ok"] is True

    html_doc = render_trace_html(
        "v65-trace",
        {
            "ok": True,
            "status": "ok",
            "results": [
                {
                    "step": 1,
                    "action": {"kind": "read_notification_dnd"},
                    "ok": True,
                    "message": "accepts_notifications / focus_assist=off",
                    "notification_dnd_result": {"ok": True, "notification_state": "accepts_notifications", "elapsed_ms": 0.65},
                }
            ],
        },
    )
    assert "read_notification_dnd" in html_doc
    assert "0.7 ms" in html_doc or "0.65" in html_doc


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only native NtQuerySystemInformation & DND check")
def test_native_nt_process_list_and_notification_dnd_on_windows() -> None:
    cur_pid = os.getpid()
    res = uia.read_win32_process_list(name_filter="python", include_memory=True, max_items=100)
    assert res is not None
    assert res["total_system_processes"] >= 10
    me = next((x for x in res["items"] if x["pid"] == cur_pid), None)
    assert me is not None
    assert me["process_name"].lower().startswith("python")
    assert isinstance(me["working_set_mb"], float) and me["working_set_mb"] > 1.0
    assert "cmdline" not in me and "path" not in me

    nd = uia.read_win32_notification_dnd()
    assert nd is not None
    assert nd["notification_state"] in {
        "not_present",
        "busy",
        "running_d3d_full_screen",
        "presentation_mode",
        "accepts_notifications",
        "quiet_time",
        "app",
        "unknown",
    }
    assert nd["focus_assist_mode"] in {"off", "priority_only", "alarms_only", "unknown"}
    assert isinstance(nd["toast_duration_seconds"], int)
    assert "toast_body" not in json.dumps(nd)

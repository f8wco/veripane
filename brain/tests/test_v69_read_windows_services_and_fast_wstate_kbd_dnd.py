"""Unit & integration tests for v0.69.0 (64th primitive `read_windows_services` + fast wstate/kbd/dnd)."""

from __future__ import annotations

import asyncio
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
    ReadWindowsServicesSpec,
    execute_read_windows_services,
    parse_read_windows_services_spec,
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


def test_v69_spec_parsing_whitelist_and_wiring() -> None:
    sp = parse_read_windows_services_spec({"kind": "read_windows_services"})
    assert sp == ReadWindowsServicesSpec()

    # Case-insensitive canonicalization + dedup
    sp2 = parse_read_windows_services_spec(
        {
            "kind": "read_windows_services",
            "services": ["spooler", "AUDIOSRV", "Spooler", "MPSSVC"],
            "expect_running": ["spooler", "audiosrv"],
            "expect_stopped": ["wuauserv"],
            "expect_audio_ready": True,
            "expect_print_spooler_running": True,
            "expect_firewall_running": True,
        }
    )
    assert sp2.services == ("Spooler", "Audiosrv", "mpssvc")
    assert sp2.expect_running == ("Spooler", "Audiosrv")
    assert sp2.expect_stopped == ("wuauserv",)

    # Privacy redline: arbitrary / third-party service probing MUST be rejected
    for bad in (
        {"kind": "wrong"},
        {"kind": "read_windows_services", "extra_key": 1},
        {"kind": "read_windows_services", "services": ["MyPrivateEnterpriseEDR"]},
        {"kind": "read_windows_services", "expect_running": ["SomeThirdPartyVPN"]},
        {"kind": "read_windows_services", "expect_running": ["Spooler"], "expect_stopped": ["spooler"]},
        {"kind": "read_windows_services", "expect_audio_ready": "yes"},
        {"kind": "read_windows_services", "services": "Spooler"},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_services_spec(bad)

    assert "read_windows_services" in _MCP_SEMANTIC_PARSERS
    assert "read_windows_services" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 64
    assert _READ_ONLY_SPEC_TYPES.count(ReadWindowsServicesSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadWindowsServicesSpec) == 1
    assert "windows_services_result" in _STEP_DURATION_KEYS

    schema_items = _ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or []
    titles = [item.get("title") for item in schema_items if isinstance(item, dict)]
    assert "ReadWindowsServicesAction" in titles


def test_v69_execute_assertions_and_security_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    sample = {
        "checked_count": 4,
        "running_count": 3,
        "stopped_count": 1,
        "audio_ready": True,
        "print_spooler_running": True,
        "windows_search_running": True,
        "firewall_running": True,
        "defender_running": True,
        "windows_update_running": False,
        "services": [
            {"name": "Spooler", "category": "print", "state": "running", "is_running": True, "is_stopped": False, "is_pending": False},
            {"name": "Audiosrv", "category": "audio", "state": "running", "is_running": True, "is_stopped": False, "is_pending": False},
            {"name": "AudioEndpointBuilder", "category": "audio", "state": "running", "is_running": True, "is_stopped": False, "is_pending": False},
            {"name": "wuauserv", "category": "update", "state": "stopped", "is_running": False, "is_stopped": True, "is_pending": False},
        ],
    }

    captured_calls: list[Any] = []

    def _fake_reader(*, services: tuple[str, ...] | None = None) -> dict[str, Any]:
        captured_calls.append(services)
        return sample

    async def _run() -> None:
        ipc = _DummyIpc()
        out_ok = await execute_read_windows_services(
            ReadWindowsServicesSpec(
                services=("Spooler",),
                expect_running=("Spooler",),
                expect_stopped=("wuauserv",),
                expect_audio_ready=True,
                expect_print_spooler_running=True,
                expect_firewall_running=True,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_services_fn=_fake_reader,
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert "wuauserv" in (captured_calls[0] or ())
        assert "Audiosrv" in (captured_calls[0] or ())
        assert "mpssvc" in (captured_calls[0] or ())

        # Failure codes
        for spec_fail, exp_code in (
            (ReadWindowsServicesSpec(expect_running=("wuauserv",)), "windows_service_not_running"),
            (ReadWindowsServicesSpec(expect_stopped=("Spooler",)), "windows_service_not_stopped"),
            (ReadWindowsServicesSpec(expect_audio_ready=False), "windows_services_audio_mismatch"),
            (ReadWindowsServicesSpec(expect_print_spooler_running=False), "windows_services_spooler_mismatch"),
            (ReadWindowsServicesSpec(expect_firewall_running=False), "windows_services_firewall_mismatch"),
        ):
            out_f = await execute_read_windows_services(
                spec_fail,
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_services_fn=_fake_reader,
            )
            assert out_f.ok is False
            assert out_f.status == "assertion_failed"
            assert out_f.error_code == exp_code

        # Unavailable
        out_unav = await execute_read_windows_services(
            ReadWindowsServicesSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_services_fn=lambda services=None: None,
        )
        assert out_unav.ok is False
        assert out_unav.error_code == "windows_services_unavailable"

        # EMERGENCY_STOP hard block
        out_estop = await execute_read_windows_services(
            ReadWindowsServicesSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_services_fn=_fake_reader,
        )
        assert out_estop.ok is False
        assert out_estop.status == "blocked_by_emergency_stop"

        # Tier-3 privacy hard block
        ipc_t3 = _DummyIpc(
            ForegroundWindowInfo(hwnd=999, pid=9999, process_name="KeePassXC.exe", window_title="Vault - KeePassXC")
        )
        out_t3 = await execute_read_windows_services(
            ReadWindowsServicesSpec(),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_services_fn=_fake_reader,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True

    asyncio.run(_run())


def test_v69_playbook_linter_trace_and_native_zero_pii() -> None:
    report = validate_playbook_payload(
        {
            "version": "1.0",
            "name": "v69_services_check",
            "actions": [
                {
                    "kind": "read_windows_services",
                    "services": ["Spooler", "Audiosrv", "AudioEndpointBuilder"],
                    "expect_audio_ready": True,
                }
            ],
        }
    )
    assert report["ok"] is True
    assert report["errors"] == []

    html = render_trace_html(
        "v69_svc_trace",
        {
            "ok": True,
            "mode": "dry_run",
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_windows_services"},
                    "windows_services_result": {
                        "ok": True,
                        "status": "ok",
                        "checked_count": 14,
                        "running_count": 11,
                        "elapsed_ms": 1.45,
                    },
                }
            ],
        },
    )
    assert "1.45" in html or "read_windows_services" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_services

        full = read_win32_windows_services()
        assert isinstance(full, dict)
        assert full["checked_count"] == 14
        for e in full["services"]:
            assert set(e.keys()) == {"name", "category", "state", "is_running", "is_stopped", "is_pending"}
        sub = read_win32_windows_services(services=("Spooler", "NotAWhitelistedService"))
        assert isinstance(sub, dict)
        assert sub["checked_count"] == 1
        assert sub["services"][0]["name"] == "Spooler"


def test_v69_fast_tls_window_kbd_dnd_repeat_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_core_py.uia import (
        read_win32_keyboard_state,
        read_win32_notification_dnd,
        read_win32_window_state,
    )

    ws1 = read_win32_window_state()
    ws2 = read_win32_window_state()
    if ws1 is not None and ws2 is not None:
        assert ws1["hwnd"] == ws2["hwnd"]
        assert ws1["dpi"] == ws2["dpi"]
        assert ws1["scale_pct"] == ws2["scale_pct"]

    kb1 = read_win32_keyboard_state()
    kb2 = read_win32_keyboard_state()
    assert isinstance(kb1, dict) and isinstance(kb2, dict)
    assert kb1["locale"] == kb2["locale"]
    assert kb1["lang_id"] == kb2["lang_id"]

    dn1 = read_win32_notification_dnd()
    dn2 = read_win32_notification_dnd()
    assert isinstance(dn1, dict) and isinstance(dn2, dict)
    assert dn1["notification_state"] == dn2["notification_state"]
    assert dn1["focus_assist_mode"] == dn2["focus_assist_mode"]

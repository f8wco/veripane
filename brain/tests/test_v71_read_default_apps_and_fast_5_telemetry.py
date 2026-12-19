"""Unit & integration tests for v0.71.0 (66th primitive `read_default_apps` + 5x 2.36x-4.35x TLS telemetry speedups)."""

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
    ReadDefaultAppsSpec,
    execute_read_default_apps,
    parse_read_default_apps_spec,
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
from veripane_core_py.uia import _sanitize_friendly_app_name


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=4242, process_name="notepad.exe", window_title="Untitled - Notepad"
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> Any:
        return SimpleNamespace(foreground=self._fg, elements=[])


def test_v71_spec_parsing_whitelist_sanitizer_and_wiring() -> None:
    sp = parse_read_default_apps_spec({"kind": "read_default_apps"})
    assert sp == ReadDefaultAppsSpec()

    sp2 = parse_read_default_apps_spec(
        {
            "kind": "read_default_apps",
            "targets": ["HTTPS", ".PDF", "https", ".TXT"],
            "expect_browser_contains": "Chrome",
            "expect_pdf_viewer_contains": "Chrome",
            "expect_text_editor_contains": "Notepad",
            "expect_handled": ["https", ".txt"],
        }
    )
    assert sp2.targets == ("https", ".pdf", ".txt")
    assert sp2.expect_handled == ("https", ".txt")

    # Path sanitizer MUST strip drive & user-profile paths
    assert _sanitize_friendly_app_name(r"C:\Users\Alice\AppData\Local\Programs\App\tool.exe") == "tool.exe"
    assert _sanitize_friendly_app_name("Google Chrome") == "Google Chrome"
    assert _sanitize_friendly_app_name("") == ""

    # Privacy redline: reject non-whitelisted custom URL schemes / proprietary extensions
    for bad in (
        {"kind": "wrong"},
        {"kind": "read_default_apps", "extra": 1},
        {"kind": "read_default_apps", "targets": ["corp-internal-sso"]},
        {"kind": "read_default_apps", "targets": [".secretvault"]},
        {"kind": "read_default_apps", "expect_handled": [".kdbx"]},
        {"kind": "read_default_apps", "targets": "https"},
        {"kind": "read_default_apps", "expect_browser_contains": 123},
    ):
        with pytest.raises(ValueError):
            parse_read_default_apps_spec(bad)

    assert "read_default_apps" in _MCP_SEMANTIC_PARSERS
    assert "read_default_apps" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 66
    assert _READ_ONLY_SPEC_TYPES.count(ReadDefaultAppsSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadDefaultAppsSpec) == 1
    assert "default_apps_result" in _STEP_DURATION_KEYS

    schema_items = _ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or []
    titles = [item.get("title") for item in schema_items if isinstance(item, dict)]
    assert "ReadDefaultAppsAction" in titles


def test_v71_execute_assertions_and_security_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    sample = {
        "checked_count": 4,
        "handled_count": 3,
        "unhandled_count": 1,
        "default_browser": "Google Chrome",
        "default_email_client": "Outlook",
        "default_pdf_viewer": "Google Chrome",
        "default_text_editor": "Notepad",
        "associations": [
            {"target": "https", "target_kind": "protocol", "app_name": "Google Chrome", "prog_id": "ChromeHTML", "has_handler": True, "open_with_picker": False},
            {"target": ".pdf", "target_kind": "extension", "app_name": "Google Chrome", "prog_id": "ChromePDF", "has_handler": True, "open_with_picker": False},
            {"target": ".txt", "target_kind": "extension", "app_name": "Notepad", "prog_id": "txtfile", "has_handler": True, "open_with_picker": False},
            {"target": ".docx", "target_kind": "extension", "app_name": "", "prog_id": "Unknown", "has_handler": False, "open_with_picker": True},
        ],
    }

    seen_targets: list[Any] = []

    def _fake_reader(*, targets: tuple[str, ...] | None = None) -> dict[str, Any]:
        seen_targets.append(targets)
        return sample

    async def _run() -> None:
        ipc = _DummyIpc()
        out_ok = await execute_read_default_apps(
            ReadDefaultAppsSpec(
                targets=(".txt",),
                expect_browser_contains="chrome",
                expect_pdf_viewer_contains="Chrome",
                expect_text_editor_contains="notepad",
                expect_handled=("https", ".txt"),
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_defapps_fn=_fake_reader,
        )
        assert out_ok.ok is True
        assert out_ok.status == "ok"
        assert "https" in (seen_targets[0] or ())
        assert ".pdf" in (seen_targets[0] or ())

        for spec_fail, exp_code in (
            (ReadDefaultAppsSpec(expect_browser_contains="Firefox"), "default_browser_mismatch"),
            (ReadDefaultAppsSpec(expect_pdf_viewer_contains="Acrobat"), "default_pdf_viewer_mismatch"),
            (ReadDefaultAppsSpec(expect_text_editor_contains="Vim"), "default_text_editor_mismatch"),
            (ReadDefaultAppsSpec(expect_handled=(".docx",)), "default_app_target_unhandled"),
        ):
            out_f = await execute_read_default_apps(
                spec_fail,
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_defapps_fn=_fake_reader,
            )
            assert out_f.ok is False
            assert out_f.status == "assertion_failed"
            assert out_f.error_code == exp_code

        out_unav = await execute_read_default_apps(
            ReadDefaultAppsSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_defapps_fn=lambda targets=None: None,
        )
        assert out_unav.ok is False
        assert out_unav.error_code == "default_apps_unavailable"

        out_estop = await execute_read_default_apps(
            ReadDefaultAppsSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_defapps_fn=_fake_reader,
        )
        assert out_estop.ok is False
        assert out_estop.status == "blocked_by_emergency_stop"

        ipc_t3 = _DummyIpc(
            ForegroundWindowInfo(hwnd=999, pid=9999, process_name="KeePassXC.exe", window_title="Vault - KeePassXC")
        )
        out_t3 = await execute_read_default_apps(
            ReadDefaultAppsSpec(),
            ipc=ipc_t3,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_defapps_fn=_fake_reader,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True

    asyncio.run(_run())


def test_v71_playbook_linter_trace_and_native_zero_path_pii() -> None:
    report = validate_playbook_payload(
        {
            "version": "1.0",
            "name": "v71_defapps_check",
            "actions": [
                {
                    "kind": "read_default_apps",
                    "targets": ["https", ".txt", ".pdf"],
                    "expect_handled": ["https", ".txt"],
                }
            ],
        }
    )
    assert report["ok"] is True
    assert report["errors"] == []

    html = render_trace_html(
        "v71_defapps_trace",
        {
            "ok": True,
            "mode": "dry_run",
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "action": {"kind": "read_default_apps"},
                    "default_apps_result": {
                        "ok": True,
                        "status": "ok",
                        "checked_count": 3,
                        "handled_count": 3,
                        "elapsed_ms": 2.45,
                    },
                }
            ],
        },
    )
    assert "2.45" in html or "read_default_apps" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_default_apps

        da = read_win32_default_apps()
        assert isinstance(da, dict)
        assert da["checked_count"] == 13
        for rec in da["associations"]:
            assert "\\" not in rec["app_name"]
            assert "/" not in rec["app_name"]
        txt = json.dumps(da).lower()
        assert "c:\\users" not in txt


def test_v71_fast_5_tls_telemetry_repeat_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_core_py.uia import (
        read_win32_clipboard_meta,
        read_win32_cursor_state,
        read_win32_input_devices,
        read_win32_screen_orientation,
        read_win32_system_locale,
    )

    for fn, keys in (
        (read_win32_system_locale, ("ui_language", "user_locale", "utc_offset_minutes")),
        (read_win32_input_devices, ("mouse_present", "mouse_buttons", "total_raw_devices")),
        (read_win32_screen_orientation, ("monitor_count", "primary_orientation", "primary_width_px")),
        (read_win32_cursor_state, ("is_visible", "monitor_index")),
        (read_win32_clipboard_meta, ("sequence_number", "format_count")),
    ):
        r1 = fn()
        r2 = fn()
        assert isinstance(r1, dict) and isinstance(r2, dict)
        for k in keys:
            assert r1[k] == r2[k]

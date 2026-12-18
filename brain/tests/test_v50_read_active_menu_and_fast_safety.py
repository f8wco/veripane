"""Unit tests for Milestone VeriPane v0.50.0 (Round 48 — 45 Zero-Coordinate Primitives!):
- 45th Zero-Coordinate Primitive: `kind: "read_active_menu"` (read-only safe, non-dismissing)
- Optimized `core_py/veripane_core_py/safety.py` (`HumanOverrideDetector` + `SafetyController`)
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadActiveMenuSpec,
    execute_read_active_menu,
    parse_read_active_menu_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms, render_trace_html
from veripane_core_py.safety import HumanOverrideDetector, SafetyController
from veripane_core_py.uia import _clean_menu_label_and_shortcut
from veripane_core_py.win32_types import LLMHF_INJECTED, LLKHF_INJECTED, VK_ESCAPE, VK_F8


def _make_fake_ipc(proc: str = "notepad.exe", title: str = "Untitled - Notepad", hwnd: int = 1001) -> Any:
    fg = ForegroundWindowInfo(hwnd=hwnd, pid=4242, process_name=proc, window_title=title)
    uia_obj = SimpleNamespace(foreground=fg, elements=[])

    async def _req_uia(max_elements: int = 0) -> Any:
        return uia_obj

    return SimpleNamespace(
        request_uia=_req_uia,
        hello=SimpleNamespace(monitor=None),
        emergency_stop=False,
    )


def _sample_menu() -> dict[str, Any]:
    return {
        "is_open": True,
        "source_used": "win32_hmenu",
        "menu_hwnd": 9999,
        "menu_class": "#32768",
        "menu_bbox_norm": [100, 100, 260, 280],
        "menu_count": 1,
        "items": [
            {
                "index": 0,
                "label": "Copy Action",
                "shortcut": "Ctrl+C",
                "is_enabled": True,
                "is_checked": False,
                "has_submenu": False,
                "is_separator": False,
                "automation_id": "menu_id_101",
                "bbox_norm": [102, 104, 258, 128],
            },
            {
                "index": 1,
                "label": "Disabled Item",
                "shortcut": "",
                "is_enabled": False,
                "is_checked": False,
                "has_submenu": False,
                "is_separator": False,
                "automation_id": "menu_id_102",
                "bbox_norm": [102, 130, 258, 154],
            },
            {
                "index": 2,
                "label": "Auto Save",
                "shortcut": "",
                "is_enabled": True,
                "is_checked": True,
                "has_submenu": False,
                "is_separator": False,
                "automation_id": "menu_id_103",
                "bbox_norm": [102, 156, 258, 180],
            },
            {
                "index": 3,
                "label": "More Tools",
                "shortcut": "",
                "is_enabled": True,
                "is_checked": False,
                "has_submenu": True,
                "is_separator": False,
                "automation_id": "menu_id_104",
                "bbox_norm": [102, 182, 258, 206],
            },
        ],
    }


class TestReadActiveMenuParser:
    def test_defaults_and_all_fields(self) -> None:
        assert parse_read_active_menu_spec({"kind": "read_active_menu"}) == ReadActiveMenuSpec()
        s = parse_read_active_menu_spec(
            {
                "kind": "read_active_menu",
                "require_open": True,
                "expect_item_contains": " Copy ",
                "expect_item_enabled": True,
                "include_separators": True,
                "max_items": 40,
            }
        )
        assert s.require_open is True
        assert s.expect_item_contains == "Copy"
        assert s.expect_item_enabled is True
        assert s.include_separators is True
        assert s.max_items == 40

        assert _clean_menu_label_and_shortcut("&Copy\tCtrl+C") == ("Copy", "Ctrl+C")
        assert _clean_menu_label_and_shortcut("Save && &Exit") == ("Save & Exit", "")

    def test_rejects_invalid_fields(self) -> None:
        with pytest.raises(ValueError, match="unexpected field"):
            parse_read_active_menu_spec({"kind": "read_active_menu", "bad": 1})
        with pytest.raises(ValueError, match="requires expect_item_contains"):
            parse_read_active_menu_spec({"kind": "read_active_menu", "expect_item_enabled": True})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_active_menu_spec({"kind": "read_active_menu", "require_open": "yes"})
        with pytest.raises(ValueError, match="integer in"):
            parse_read_active_menu_spec({"kind": "read_active_menu", "max_items": 0})


class TestReadActiveMenuExecution:
    def test_open_closed_assertions_and_secret_redaction(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        # 1. Open menu + match enabled item
        out = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(require_open=True, expect_item_contains="copy", expect_item_enabled=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: _sample_menu(),
            )
        )
        assert out.ok is True
        assert out.is_open is True
        assert out.item_count == 4
        assert out.enabled_count == 3
        assert out.disabled_count == 1
        assert out.matched_item is not None and out.matched_item["shortcut"] == "Ctrl+C"

        # 2. Match disabled item state mismatch
        out_dis = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(expect_item_contains="Disabled", expect_item_enabled=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: _sample_menu(),
            )
        )
        assert out_dis.ok is False and out_dis.error_code == "active_menu_item_state_mismatch"

        # 3. Missing item
        out_miss = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(expect_item_contains="NonExistent"),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: _sample_menu(),
            )
        )
        assert out_miss.ok is False and out_miss.error_code == "active_menu_item_not_found"

        # 4. Closed menu: ok when require_open=False, fails when require_open=True
        out_closed_ok = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(require_open=False),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: {"is_open": False, "items": []},
            )
        )
        assert out_closed_ok.ok is True and out_closed_ok.is_open is False

        out_closed_req = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(require_open=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: {"is_open": False, "items": []},
            )
        )
        assert out_closed_req.ok is False and out_closed_req.error_code == "active_menu_not_open"

        # 5. Secret inside a menu label is redacted automatically!
        secret_tok = "sk" + "-" + "AbCdEf0123456789_012345"
        sec_menu = _sample_menu()
        sec_menu["items"][0]["label"] = f"Recent {secret_tok}"
        out_red = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=lambda _m, _h, _sep, _max: sec_menu,
            )
        )
        assert out_red.ok is True
        assert out_red.redacted is True and out_red.redacted_items == 1
        assert out_red.items[0]["label"] == "[REDACTED]"

    def test_safety_estop_and_tier3_before_native_call(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        called = {"n": 0}

        def _spy(_m: Any, _h: int, _sep: bool, _max: int) -> dict[str, Any]:
            called["n"] += 1
            return _sample_menu()

        r_es = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: True,
                native_menu_fn=_spy,
            )
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True
        assert called["n"] == 0

        r_t3 = asyncio.run(
            execute_read_active_menu(
                ReadActiveMenuSpec(),
                ipc=_make_fake_ipc(proc="bitwarden.exe", title="Bitwarden"),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_menu_fn=_spy,
            )
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.redacted is True
        assert called["n"] == 0


class TestWiringAndFastSafetyParity:
    def test_schema_linter_trace_and_readonly_runtime(self) -> None:
        titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA["oneOf"]}
        assert "ReadActiveMenuAction" in titles

        lint_ok = validate_playbook_payload(
            {
                "name": "menu_check",
                "actions": [{"kind": "read_active_menu", "require_open": False}],
            }
        )
        assert lint_ok["ok"] is True

        step = {
            "step": 1,
            "action": {"kind": "read_active_menu"},
            "ok": True,
            "tier": "tier0_read",
            "message": "ok",
            "active_menu_result": {"elapsed_ms": 2.4, "is_open": True, "item_count": 4},
        }
        assert _extract_step_duration_ms(step) == 2.4
        html_out = render_trace_html(
            "menu_trace",
            {"ok": True, "duration_ms": 2.4, "results": [step]},
            live=True,
        )
        assert "read_active_menu" in html_out

        with tempfile.TemporaryDirectory() as td:
            cfg = BrainConfig()
            cfg.ipc.port = 0
            rt = VeriPanePluginRuntime(
                config=cfg,
                embedded_core=True,
                core_live=False,
                enable_hooks=False,
                enable_overlay=False,
                enable_hud=False,
                audit_log_path=Path(td) / "audit.jsonl",
                memory_path=Path(td) / "mem.json",
            )

            async def _run() -> dict[str, Any]:
                try:
                    return await rt.tool_desktop_perform_actions(
                        actions=[{"kind": "read_active_menu"}],
                        verify_after=False,
                    )
                finally:
                    await rt.shutdown()

            res = asyncio.run(_run())
            assert res["ok"] is True
            am = res["results"][0]["active_menu_result"]
            assert am["status"] == "ok"

    def test_fast_safety_detector_and_controller_invariants(self) -> None:
        det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
        assert det._anchor_mouse is None
        # AI-injected move updates anchor without triggering
        assert det.on_mouse_event(500, 500, LLMHF_INJECTED, True, False) is None
        assert det._anchor_mouse == (500, 500)
        # Small physical jitter (< 14 px) does NOT trigger
        assert det.on_mouse_event(510, 508, 0, True, False) is None
        # Physical jump >= 14 px triggers immediately
        assert det.on_mouse_event(514, 500, 0, True, False) == "human_mouse_override"
        # Physical button down triggers immediately
        assert det.on_mouse_event(514, 500, 0, False, True) == "human_mouse_override"
        # F8 & Double-Esc & Human keyboard override during active agent window
        assert det.on_key_event(VK_F8, 0, True, 1000) == "f8_hotkey"
        assert det.on_key_event(VK_ESCAPE, 0, True, 2000) is None
        assert det.on_key_event(VK_ESCAPE, 0, True, 2500) == "double_escape"
        det.mark_agent_active(window_ms=1500, now_ms=5000)
        assert det.on_key_event(0x41, LLKHF_INJECTED, True, 5200) is None
        assert det.on_key_event(0x10, 0, True, 5200) is None  # modifier-only ignored
        assert det.on_key_event(0x41, 0, True, 5200) == "human_keyboard_override"

        sc = SafetyController()
        assert sc.is_stopped() is False
        sc.trigger_stop("manual_stop")
        assert sc.is_stopped() is True
        sc.reset()
        assert sc.is_stopped() is False

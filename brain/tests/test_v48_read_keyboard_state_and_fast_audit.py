"""Unit tests for VeriPane v0.48.0 (Round 46):
- 43rd Zero-Coordinate Primitive: `kind: "read_keyboard_state"` (read-only safe)
- Optimized copy-on-write `_sanitize()` & `AuditLogger.record()` in `veripane_brain.audit`
"""

from __future__ import annotations

import asyncio
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.audit import AuditLogger, _sanitize
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadKeyboardStateSpec,
    execute_read_keyboard_state,
    parse_read_keyboard_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms, render_trace_html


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


def _sample_kbd(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "caps_lock": False,
        "num_lock": True,
        "scroll_lock": False,
        "modifiers": {"ctrl": False, "shift": False, "alt": False, "win": False},
        "pressed_modifiers": [],
        "any_modifier_pressed": False,
        "hkl_hex": "0x08040804",
        "lang_id": 0x0804,
        "lang_id_hex": "0x0804",
        "layout_id": 0x0804,
        "locale": "zh-CN",
        "language_name": "Chinese (Simplified)",
        "ime_open": True,
        "ime_native_mode": True,
        "ime_fullshape": False,
        "ime_conversion_mode": 1,
        "thread_id": 1234,
    }
    base.update(overrides)
    return base


class TestReadKeyboardStateParser:
    def test_defaults_and_all_fields(self) -> None:
        s0 = parse_read_keyboard_state_spec({"kind": "read_keyboard_state"})
        assert s0 == ReadKeyboardStateSpec()

        s1 = parse_read_keyboard_state_spec(
            {
                "kind": "read_keyboard_state",
                "expect_caps_lock": False,
                "expect_num_lock": True,
                "expect_scroll_lock": False,
                "expect_no_modifiers_pressed": True,
                "expect_locale_prefix": " en-US ",
                "expect_ime_open": False,
            }
        )
        assert s1.expect_caps_lock is False
        assert s1.expect_num_lock is True
        assert s1.expect_scroll_lock is False
        assert s1.expect_no_modifiers_pressed is True
        assert s1.expect_locale_prefix == "en-US"
        assert s1.expect_ime_open is False

    def test_rejects_invalid_fields(self) -> None:
        with pytest.raises(ValueError, match="unexpected field"):
            parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "bogus": 1})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_caps_lock": "no"})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_no_modifiers_pressed": 1})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_ime_open": "true"})
        with pytest.raises(ValueError, match="max length"):
            parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_locale_prefix": "x" * 40})


class TestReadKeyboardStateExecution:
    def test_happy_path_and_all_assertions(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        out = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(
                    expect_caps_lock=False,
                    expect_num_lock=True,
                    expect_scroll_lock=False,
                    expect_no_modifiers_pressed=True,
                    expect_locale_prefix="ZH",
                    expect_ime_open=True,
                ),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _hwnd: _sample_kbd(),
            )
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.locale == "zh-CN"
        assert out.lang_id == 0x0804
        assert out.ime_open is True
        assert out.ime_native_mode is True
        assert out.any_modifier_pressed is False
        pub = out.to_public_dict()
        assert pub["hkl_hex"] == "0x08040804"
        assert pub["foreground"]["process_name"] == "notepad.exe"

    def test_assertion_failures(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        # Caps Lock mismatch
        r_caps = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(expect_caps_lock=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: _sample_kbd(caps_lock=False),
            )
        )
        assert r_caps.ok is False and r_caps.error_code == "keyboard_state_assertion_failed"

        # Modifier pressed
        r_mod = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(expect_no_modifiers_pressed=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: _sample_kbd(
                    modifiers={"ctrl": True, "shift": False, "alt": False, "win": False}
                ),
            )
        )
        assert r_mod.ok is False and r_mod.error_code == "keyboard_modifiers_pressed"
        assert r_mod.pressed_modifiers == ["ctrl"]

        # Locale mismatch
        r_loc = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(expect_locale_prefix="en-US"),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: _sample_kbd(locale="zh-CN"),
            )
        )
        assert r_loc.ok is False and r_loc.error_code == "keyboard_locale_mismatch"

        # IME mismatch (and None)
        r_ime = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(expect_ime_open=False),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: _sample_kbd(ime_open=True),
            )
        )
        assert r_ime.ok is False and r_ime.error_code == "keyboard_ime_assertion_failed"

        r_ime_none = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(expect_ime_open=False),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: _sample_kbd(ime_open=None),
            )
        )
        assert r_ime_none.ok is False and r_ime_none.error_code == "keyboard_ime_assertion_failed"

    def test_safety_estop_and_tier3_shield_before_native_call(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        called = {"n": 0}

        def _spy(_hwnd: int) -> dict[str, Any]:
            called["n"] += 1
            return _sample_kbd()

        # 1. EMERGENCY_STOP blocks immediately
        r_estop = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: True,
                native_keyboard_fn=_spy,
            )
        )
        assert r_estop.ok is False
        assert r_estop.blocked_by_emergency_stop is True
        assert called["n"] == 0

        # 2. Tier-3 foreground (password manager) hard-denied BEFORE native Win32/IMM call
        r_t3 = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(),
                ipc=_make_fake_ipc(proc="1password.exe", title="1Password Vault"),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=_spy,
            )
        )
        assert r_t3.ok is False
        assert r_t3.status == "denied"
        assert r_t3.redacted is True
        assert called["n"] == 0

        # 3. Native reader returns None -> clean read_failed
        r_none = asyncio.run(
            execute_read_keyboard_state(
                ReadKeyboardStateSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_keyboard_fn=lambda _h: None,
            )
        )
        assert r_none.ok is False and r_none.error_code == "keyboard_state_read_failed"


class TestWiringSchemaLinterTrace:
    def test_schema_linter_trace_and_readonly_whitelist(self) -> None:
        titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA["oneOf"]}
        assert "ReadKeyboardStateAction" in titles

        lint_ok = validate_playbook_payload(
            {
                "name": "kbd_check",
                "actions": [
                    {
                        "kind": "read_keyboard_state",
                        "expect_caps_lock": False,
                        "expect_no_modifiers_pressed": True,
                        "expect_locale_prefix": "en",
                    }
                ],
            }
        )
        assert lint_ok["ok"] is True

        lint_bad = validate_playbook_payload(
            {
                "name": "kbd_bad",
                "actions": [{"kind": "read_keyboard_state", "expect_caps_lock": "invalid"}],
            }
        )
        assert lint_bad["ok"] is False

        step = {
            "step": 1,
            "action": {"kind": "read_keyboard_state"},
            "ok": True,
            "tier": "tier0_read",
            "message": "ok",
            "keyboard_state_result": {"elapsed_ms": 1.25, "locale": "zh-CN"},
        }
        assert _extract_step_duration_ms(step) == 1.25
        html_out = render_trace_html(
            "kbd_trace",
            {"ok": True, "duration_ms": 1.25, "results": [step]},
            live=True,
        )
        assert "read_keyboard_state" in html_out
        assert "1.2 ms" in html_out or "1.3 ms" in html_out

        # MCP runtime read_only_mode allows read_keyboard_state cleanly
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
                        actions=[{"kind": "read_keyboard_state"}],
                        verify_after=False,
                    )
                finally:
                    await rt.shutdown()

            res = asyncio.run(_run())
            assert res["ok"] is True
            ks = res["results"][0]["keyboard_state_result"]
            assert ks["status"] == "ok"
            assert isinstance(ks["caps_lock"], bool)
            assert isinstance(ks["modifiers"], dict)


class TestFastAuditSanitizeAndLogger:
    def test_redaction_parity_cow_and_immutability(self) -> None:
        # Clean payload -> zero-allocation copy-on-write returns exact object
        clean = {
            "action": "read_keyboard_state",
            "locale": "zh-CN",
            "locks": [False, True, False],
            "nested": {"msg": "regular benign message longer than nineteen characters"},
            "count": 42,
            "none_val": None,
        }
        assert _sanitize(clean) is clean

        # Dynamically assemble all 4 secret formats (zero hardcoded secrets)
        toks = [
            "sk" + "-" + "AbCdEf0123456789_x",
            "AI" + "za" + "0123456789abcdef0123456789ABCD",
            "gh" + "p_" + "0123456789abcdefghij",
            "github" + "_pat_" + "0123456789abcdefghij_KL",
        ]
        for tk in toks:
            payload = {"top": "safe", "deep": {"arr": [1, f"leak={tk}!", "ok"]}}
            san = _sanitize(payload)
            assert san is not payload
            assert san["deep"] is not payload["deep"]
            assert san["deep"]["arr"] is not payload["deep"]["arr"]
            assert san["deep"]["arr"][1] == "leak=[REDACTED]!"
            # Original caller payload MUST NOT be mutated!
            assert tk in payload["deep"]["arr"][1]

        # String subclass also redacted safely
        class _MyStr(str):
            pass

        sub = _MyStr(f"prefix {toks[0]} suffix")
        assert _sanitize(sub) == "prefix [REDACTED] suffix"

    def test_audit_logger_record_recent_and_dir_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sub_dir = Path(td) / "logs"
            log_file = sub_dir / "audit.jsonl"
            logger = AuditLogger(log_file)
            tok = "sk" + "-" + "AbCdEf0123456789_yz"

            e1 = logger.record(
                event_type="tool_call",
                tool="desktop_perform_actions",
                client_name="pytest",
                session_id="s1",
                ok=True,
                duration_ms=1.234,
                details={"note": f"key={tok}"},
            )
            assert e1["details"]["note"] == "key=[REDACTED]"
            assert log_file.exists()

            # Simulate external directory cleanup -> AuditLogger must recover cleanly
            shutil.rmtree(sub_dir)
            assert not sub_dir.exists()
            e2 = logger.record(
                event_type="tool_call",
                tool="safety_status",
                ok=True,
                details={"ok": True},
            )
            assert e2["ok"] is True
            recent = logger.recent(limit=5)
            assert len(recent) == 1
            assert recent[0]["tool"] == "safety_status"

"""Tests for v0.33.0: 28th primitive `focus_control` (zero-cursor COM UIA SetFocus) & 2.2x faster text grounding."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.control_invoke import (
    FocusControlSpec,
    execute_focus_control,
    parse_focus_control_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.text_grounding import (
    SelectOptionSpec,
    SetToggleSpec,
    TypeIntoSpec,
    _matches_text,
    select_best_combobox_uia_match,
    select_best_input_uia_match,
    select_best_toggle_uia_match,
)


def test_parse_focus_control_spec_validation() -> None:
    s1 = parse_focus_control_spec({"kind": "focus_control", "target": "查找什么", "control_type": "Edit"})
    assert s1.target == "查找什么" and s1.control_type == "Edit" and s1.verify_focus is True and s1.fallback_click is False

    s2 = parse_focus_control_spec(
        {
            "kind": "focus_control",
            "automation_id": "^edt_[0-9]+$",
            "match_mode": "regex",
            "verify_focus": False,
            "fallback_click": True,
            "post_delay_ms": 40,
        }
    )
    assert s2.compiled_regex is not None and s2.compiled_regex.search("edt_42")
    assert s2.verify_focus is False and s2.fallback_click is True and s2.post_delay_ms == 40

    with pytest.raises(ValueError, match="specify at least one"):
        parse_focus_control_spec({"kind": "focus_control"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_focus_control_spec({"kind": "focus_control", "target": "Box", "extra": 1})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_focus_control_spec({"kind": "focus_control", "target": "[bad", "match_mode": "regex"})
    with pytest.raises(ValueError, match="verify_focus"):
        parse_focus_control_spec({"kind": "focus_control", "target": "Box", "verify_focus": "yes"})


def test_execute_focus_control_zero_cursor_idempotent_and_security() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        st = {"proc": "msinfo32.exe", "title": "系统信息", "focused": False, "set_calls": 0, "clicks": 0}

        class _FakeIpc:
            hello = SimpleNamespace(monitor=None)

            async def request_uia(self, max_elements: int = 80):
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=888, pid=4321, process_name=st["proc"], window_title=st["title"]
                    ),
                    elements=[],
                )

            async def execute_action(self, act: Any):
                st["clicks"] += 1
                st["focused"] = True
                return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, message="clicked")

        def _native_ok(_hwnd, _mon, spec, *, dry_run, pre_focus_check):
            meta = {
                "matched_name": "查找什么(W):",
                "control_type": "Edit",
                "automation_id": "201",
                "is_enabled": True,
                "is_keyboard_focusable": True,
                "before_focused": st["focused"],
                "after_focused": st["focused"],
                "bbox_norm": [100, 880, 420, 910],
            }
            ok_c, why = pre_focus_check(meta)
            if not ok_c:
                return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}
            if st["focused"]:
                return {**meta, "ok": True, "status": "already_focused", "method": "com_uia_set_focus", "cursor_moved": False, "changed": False}
            if dry_run:
                return {**meta, "ok": True, "status": "dry_run", "method": "com_uia_set_focus", "cursor_moved": False, "changed": False}
            st["set_calls"] += 1
            st["focused"] = True
            return {**meta, "ok": True, "status": "focused", "after_focused": True, "method": "com_uia_set_focus", "cursor_moved": False, "changed": True}

        # 1. Dry-Run previews with 0 SetFocus calls
        r_dry = await execute_focus_control(
            FocusControlSpec(target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=False,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_ok,
        )
        assert r_dry.ok is True and r_dry.status == "dry_run" and st["set_calls"] == 0

        # 2. Live SetFocus succeeds with zero cursor movement
        r_foc = await execute_focus_control(
            FocusControlSpec(target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_ok,
        )
        assert r_foc.ok is True and r_foc.status == "focused" and r_foc.after_focused is True
        assert r_foc.cursor_moved is False and r_foc.changed is True and st["set_calls"] == 1

        # 3. Idempotent second call returns already_focused with 0 extra SetFocus calls!
        r_idem = await execute_focus_control(
            FocusControlSpec(target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_ok,
        )
        assert r_idem.ok is True and r_idem.status == "already_focused" and r_idem.changed is False and st["set_calls"] == 1

        # 4. Explicit PasswordBox is Tier-3 HARD DENIED before calling native COM!
        called = {"n": 0}
        def _never(*_a, **_kw):
            called["n"] += 1
            return None

        r_pwd1 = await execute_focus_control(
            FocusControlSpec(control_type="PasswordBox"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_never,
        )
        assert r_pwd1.ok is False and r_pwd1.tier == AuthTier.TIER_3_NEVER_TOUCH.value and called["n"] == 0

        # 5. Adversarial automation_id-only PasswordBox smuggling is CAUGHT in post-match audit!
        def _native_pwd_smuggle(_hwnd, _mon, spec, *, dry_run, pre_focus_check):
            meta = {
                "matched_name": "PIN",
                "control_type": "PasswordBox",
                "automation_id": "txtPin",
                "is_enabled": True,
                "is_keyboard_focusable": True,
                "bbox_norm": [200, 300, 400, 340],
            }
            ok_c, why = pre_focus_check(meta)
            assert ok_c is False
            return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}

        r_pwd2 = await execute_focus_control(
            FocusControlSpec(automation_id="txtPin"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_pwd_smuggle,
        )
        assert r_pwd2.ok is False and r_pwd2.status == "denied" and r_pwd2.tier == AuthTier.TIER_3_NEVER_TOUCH.value

        # 6. verify_focus=True fails cleanly when SetFocus doesn't stick; fallback_click recovers!
        def _native_unverified(_hwnd, _mon, spec, *, dry_run, pre_focus_check):
            return {
                "ok": True, "status": "focused", "matched_name": "CustomEdit", "control_type": "Custom",
                "automation_id": "c1", "is_enabled": True, "before_focused": False, "after_focused": False,
                "changed": True, "bbox_norm": [100, 100, 200, 130], "cursor_moved": False,
            }

        r_unv = await execute_focus_control(
            FocusControlSpec(target="CustomEdit", verify_focus=True, fallback_click=False),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_unverified,
        )
        assert r_unv.ok is False and r_unv.status == "focus_not_verified"

        r_fb = await execute_focus_control(
            FocusControlSpec(target="CustomEdit", verify_focus=True, fallback_click=True),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_native_unverified,
        )
        assert r_fb.ok is True and r_fb.status == "focused_via_click" and r_fb.cursor_moved is True and st["clicks"] == 1

        # 7. Tier-3 foreground & EMERGENCY_STOP hard-block with 0 native calls!
        st["proc"] = "1password.exe"
        r_t3 = await execute_focus_control(
            FocusControlSpec(target="Search"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_focus_fn=_never,
        )
        assert r_t3.ok is False and r_t3.tier == AuthTier.TIER_3_NEVER_TOUCH.value and called["n"] == 0

        st["proc"] = "msinfo32.exe"
        r_es = await execute_focus_control(
            FocusControlSpec(target="查找什么"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: True, native_focus_fn=_never,
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True and called["n"] == 0

    asyncio.run(_run())


def test_fast_text_grounding_matchers_parity_exact_regex_and_kerning() -> None:
    import re as _re

    # Kerning resilience preserved in _matches_text
    assert _matches_text("D RAG ITEM", "DRAG ITEM", "contains", None) == (True, False)
    assert _matches_text("O K", "OK", "exact", None) == (True, False)
    assert _matches_text("Short", "LongerTarget", "contains", None) == (False, False)

    els = [
        UiaElementInfo(name="查找内容", control_type="Text", automation_id="lbl1", bbox_norm=(20, 40, 90, 60), bbox_px=(0,0,0,0), is_enabled=True),
        UiaElementInfo(name="", control_type="Edit", automation_id="edt1", bbox_norm=(100, 40, 280, 60), bbox_px=(0,0,0,0), is_enabled=True),
        UiaElementInfo(name="自动换行", control_type="CheckBox", automation_id="chk1", bbox_norm=(20, 80, 120, 100), bbox_px=(0,0,0,0), is_enabled=True, toggle_state="off"),
        UiaElementInfo(name="字体大小", control_type="Text", automation_id="lbl2", bbox_norm=(20, 120, 90, 140), bbox_px=(0,0,0,0), is_enabled=True),
        UiaElementInfo(name="", control_type="ComboBox", automation_id="cmb1", bbox_norm=(100, 120, 240, 140), bbox_px=(0,0,0,0), is_enabled=True),
    ]

    e_in, strat, _lbl, cnt = select_best_input_uia_match(els, TypeIntoSpec(target="查找内容", text="x"))
    assert e_in is not None and e_in.automation_id == "edt1" and strat == "adjacent_input" and cnt == 1

    e_in_rx, strat_rx, _, _ = select_best_input_uia_match(
        els, TypeIntoSpec(target="^查找", text="x", match_mode="regex", compiled_regex=_re.compile("^查找"))
    )
    assert e_in_rx is not None and e_in_rx.automation_id == "edt1" and strat_rx == "adjacent_input"

    e_tg, cnt_tg = select_best_toggle_uia_match(els, SetToggleSpec(target="自动换行", state="on", match_mode="exact"))
    assert e_tg is not None and e_tg.automation_id == "chk1" and cnt_tg == 1

    e_cb, cnt_cb = select_best_combobox_uia_match(els, SelectOptionSpec(target="字体大小", option="12"))
    assert e_cb is not None and e_cb.automation_id == "cmb1" and cnt_cb == 1


def test_11_mcp_tools_include_focus_control_read_only_guard_and_linter(tmp_path: Path) -> None:
    ok_lint = validate_playbook_payload(
        {"name": "Focus Demo", "actions": [{"kind": "focus_control", "target": "查找什么", "control_type": "Edit"}]}
    )
    assert ok_lint["ok"] is True and ok_lint["semantic_action_count"] == 1

    bad_lint = validate_playbook_payload(
        {"name": "Pwd Focus", "actions": [{"kind": "focus_control", "control_type": "PasswordBox"}]}
    )
    assert bad_lint["ok"] is False
    assert any(e["code"] == "tier3_password_control" for e in bad_lint["errors"])

    async def _check() -> None:
        async def _deny(_req: Any) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="ro")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        cfg.safety.auto_prompt_one_time_auth = True
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=True,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_deny,
        )
        try:
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "focus_control" in kinds

            # focus_control is MUTATING -> MUST be blocked in read_only_mode!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro")
            res_ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "focus_control", "control_type": "Edit"}], verify_after=False
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())

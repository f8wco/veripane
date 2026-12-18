"""Tests for v0.31.0: 26th semantic primitive `invoke_control` (zero-cursor COM UIA invoke) & fast HTML reports."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.audit_replay import render_audit_replay_html
from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.control_invoke import (
    InvokeControlSpec,
    execute_invoke_control,
    parse_invoke_control_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _sanitize_for_trace, render_trace_html


def test_parse_invoke_control_spec_validation() -> None:
    s1 = parse_invoke_control_spec({"kind": "invoke_control", "target": "等于", "control_type": "Button"})
    assert s1.target == "等于" and s1.control_type == "Button" and s1.allow_pattern_fallback is True
    assert s1.fallback_click is False and s1.index == 0

    s2 = parse_invoke_control_spec(
        {
            "kind": "invoke_control",
            "automation_id": "^num[0-9]Button$",
            "match_mode": "regex",
            "fallback_click": True,
            "post_delay_ms": 50,
        }
    )
    assert s2.compiled_regex is not None and s2.compiled_regex.search("num7Button")
    assert s2.fallback_click is True and s2.post_delay_ms == 50

    with pytest.raises(ValueError, match="specify at least one"):
        parse_invoke_control_spec({"kind": "invoke_control"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_invoke_control_spec({"kind": "invoke_control", "target": "OK", "bogus": 1})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_invoke_control_spec({"kind": "invoke_control", "target": "[bad", "match_mode": "regex"})
    with pytest.raises(ValueError, match="index"):
        parse_invoke_control_spec({"kind": "invoke_control", "target": "OK", "index": -1})
    with pytest.raises(ValueError, match="post_delay_ms"):
        parse_invoke_control_spec({"kind": "invoke_control", "target": "OK", "post_delay_ms": 99999})


def test_execute_invoke_control_zero_cursor_and_safety_invariants() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        state = {"proc": "CalculatorApp.exe", "title": "计算器", "clicks": 0, "invokes": 0}

        class _FakeIpc:
            hello = SimpleNamespace(monitor=None)

            async def request_uia(self, max_elements: int = 80):
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=777, pid=1234, process_name=state["proc"], window_title=state["title"]
                    ),
                    elements=[],
                )

            async def execute_action(self, act: Any):
                state["clicks"] += 1
                return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, message="clicked")

        # 1. Zero-cursor native COM UIA InvokePattern success
        def _native_ok(_hwnd, _mon, spec, *, dry_run, pre_invoke_check):
            meta = {
                "matched_name": "七",
                "control_type": "Button",
                "automation_id": "num7Button",
                "is_enabled": True,
                "bbox_norm": [100, 200, 180, 260],
                "pattern_used": "InvokePattern",
            }
            ok_chk, why = pre_invoke_check(meta)
            if not ok_chk:
                return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}
            if dry_run:
                return {**meta, "ok": True, "status": "dry_run", "method": "com_uia_pattern", "cursor_moved": False}
            state["invokes"] += 1
            return {**meta, "ok": True, "status": "invoked", "method": "com_uia_pattern", "cursor_moved": False}

        r_ok = await execute_invoke_control(
            InvokeControlSpec(target="七", control_type="Button"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_native_ok,
        )
        assert r_ok.ok is True and r_ok.status == "invoked" and r_ok.cursor_moved is False
        assert r_ok.pattern_used == "InvokePattern" and state["invokes"] == 1 and state["clicks"] == 0

        # 2. Dry-Run performs zero invocations
        r_dry = await execute_invoke_control(
            InvokeControlSpec(target="七"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_native_ok,
        )
        assert r_dry.ok is True and r_dry.status == "dry_run" and state["invokes"] == 1

        # 3. CRITICAL SECURITY: automation_id-only call CANNOT smuggle past Tier-2 dangerous button ("确认付款")!
        def _native_danger_smuggle(_hwnd, _mon, spec, *, dry_run, pre_invoke_check):
            meta = {
                "matched_name": "确认付款",
                "control_type": "Button",
                "automation_id": "btnPrimaryAction",
                "is_enabled": True,
                "bbox_norm": [300, 400, 420, 450],
                "pattern_used": "InvokePattern",
            }
            ok_chk, why = pre_invoke_check(meta)
            assert ok_chk is False  # Gatekeeper MUST reject BEFORE Invoke() fires!
            return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}

        r_smuggle = await execute_invoke_control(
            InvokeControlSpec(automation_id="btnPrimaryAction", control_type="Button"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_native_danger_smuggle,
        )
        assert r_smuggle.ok is False and r_smuggle.status == "confirmation_required"
        assert r_smuggle.tier == AuthTier.TIER_2_CONFIRM_EACH.value
        assert r_smuggle.matched_name == "确认付款" and state["invokes"] == 1

        # 4. Disabled control refused cleanly
        def _native_disabled(_hwnd, _mon, spec, *, dry_run, pre_invoke_check):
            return {
                "ok": False,
                "status": "control_disabled",
                "matched_name": "Apply",
                "control_type": "Button",
                "automation_id": "btnApply",
                "is_enabled": False,
                "bbox_norm": [10, 20, 50, 40],
                "pattern_used": "InvokePattern",
                "cursor_moved": False,
                "reason": "Matched control is disabled.",
            }

        r_dis = await execute_invoke_control(
            InvokeControlSpec(target="Apply"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_native_disabled,
        )
        assert r_dis.ok is False and r_dis.status == "control_disabled"

        # 5. Optional fallback_click=True triggers click when pattern_unsupported
        def _native_no_pat(_hwnd, _mon, spec, *, dry_run, pre_invoke_check):
            return {
                "ok": False,
                "status": "pattern_unsupported",
                "matched_name": "CustomBtn",
                "control_type": "Custom",
                "automation_id": "custom1",
                "is_enabled": True,
                "bbox_norm": [200, 300, 280, 340],
                "pattern_used": "",
                "cursor_moved": False,
                "reason": "No pattern",
            }

        r_fb = await execute_invoke_control(
            InvokeControlSpec(target="CustomBtn", fallback_click=True),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_native_no_pat,
        )
        assert r_fb.ok is True and r_fb.status == "invoked_via_click" and r_fb.cursor_moved is True and state["clicks"] == 1

        # 6. Tier-3 protected foreground is HARD DENIED before native invoke is even called
        state["proc"] = "1password.exe"
        state["title"] = "1Password"
        called = {"n": 0}

        def _never_call(*_a, **_kw):
            called["n"] += 1
            return None

        r_t3 = await execute_invoke_control(
            InvokeControlSpec(target="Unlock"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_invoke_fn=_never_call,
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.tier == AuthTier.TIER_3_NEVER_TOUCH.value
        assert called["n"] == 0

        # 7. EMERGENCY_STOP blocks immediately
        state["proc"] = "CalculatorApp.exe"
        r_es = await execute_invoke_control(
            InvokeControlSpec(target="七"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            native_invoke_fn=_never_call,
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True and called["n"] == 0

    asyncio.run(_run())


def test_fast_trace_and_audit_html_reports_cow_sanitize_and_xss() -> None:
    # Copy-on-write zero-allocation guarantee on clean dicts/lists
    clean = {"a": 1, "b": "hello", "nested": {"x": [1, 2, "ok"], "flag": True}}
    assert _sanitize_for_trace(clean) is clean

    # Dirty tree strips image_base64/raw_title & truncates >2000-char string WITHOUT mutating input!
    dirty = {
        "keep": "ok",
        "image_base64": "SECRET_IMG_DATA",
        "nested": {"raw_title": "SECRET_TITLE", "long": "x" * 2500},
    }
    san = _sanitize_for_trace(dirty)
    assert san is not dirty
    assert "image_base64" not in san and "raw_title" not in san["nested"]
    assert "truncated 500 chars" in san["nested"]["long"]
    assert "image_base64" in dirty and "raw_title" in dirty["nested"]  # original untouched!

    # HTML trace & audit reports escape XSS cleanly, contain lazy pretty-printer, and have zero external URLs
    trace_doc = render_trace_html(
        "Invoke <Demo>",
        {
            "ok": True,
            "status": "completed",
            "version": "0.31.0",
            "duration_ms": 42.0,
            "requested_count": 1,
            "executed_count": 1,
            "results": [
                {
                    "step": 1,
                    "action": {"kind": "invoke_control", "target": "七"},
                    "ok": True,
                    "tier": "tier0_default_open",
                    "message": "Invoked </pre><script>alert(1)</script>",
                    "invoke_result": {"status": "invoked", "elapsed_ms": 18.5},
                }
            ],
        },
        live=True,
    )
    assert "</pre><script>alert(1)</script>" not in trace_doc
    assert "&lt;/pre&gt;&lt;script&gt;alert(1)&lt;/script&gt;" in trace_doc
    assert "JSON.stringify(JSON.parse" in trace_doc
    assert "http://" not in trace_doc and "https://" not in trace_doc
    # Extract <pre> content and confirm it parses as valid JSON once unescaped
    m_pre = re.search(r'<pre class="json-pre">(.*?)</pre>', trace_doc, re.S)
    assert m_pre is not None
    raw_json = m_pre.group(1).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
    parsed = json.loads(raw_json)
    assert parsed["invoke_result"]["elapsed_ms"] == 18.5

    audit_doc = render_audit_replay_html(
        [
            {
                "timestamp": "2026-12-19T00:05:00Z",
                "event_type": "perform_actions",
                "tool": "desktop_perform_actions",
                "verdict": "allow",
                "auth_tier": "tier0_default_open",
                "ok": True,
                "duration_ms": 21.0,
                "details": {"note": "<img onerror=alert(2)>", "raw_title": "SECRET_RAW"},
            }
        ]
    )
    assert "<img onerror=alert(2)>" not in audit_doc
    assert "SECRET_RAW" not in audit_doc
    assert "JSON.stringify(JSON.parse" in audit_doc
    assert "http://" not in audit_doc and "https://" not in audit_doc


def test_11_mcp_tools_include_invoke_control_read_only_guard_and_linter(tmp_path: Path) -> None:
    # Playbook linter validates invoke_control and flags Tier-2 dangerous button!
    ok_lint = validate_playbook_payload(
        {"name": "Calc Zero-Cursor", "actions": [{"kind": "invoke_control", "target": "七", "control_type": "Button"}]}
    )
    assert ok_lint["ok"] is True and ok_lint["semantic_action_count"] == 1

    warn_lint = validate_playbook_payload(
        {"name": "Danger Invoke", "actions": [{"kind": "invoke_control", "target": "永久删除"}]},
        strict=True,
    )
    assert warn_lint["ok"] is False
    assert any(w["code"] == "tier2_dangerous_invoke" for w in warn_lint["warnings"])

    async def _check_mcp() -> None:
        async def _deny_consent(_req: Any) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="test_readonly")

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
            consent_handler=_deny_consent,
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
            assert "invoke_control" in kinds

            # invoke_control is MUTATING -> MUST trigger One-Time Auth denial & read_only_mode guard!
            res_ungranted = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "invoke_control", "target": "七"}], verify_after=False
            )
            assert res_ungranted["ok"] is False and res_ungranted["status"] == "denied"

            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_readonly_guard")
            res_ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "invoke_control", "target": "七"}], verify_after=False
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check_mcp())

"""Tests for v0.17.0: idempotent COM UIA `select_option`, `veripane audit-replay`, and fast clipboard `type_text`."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.audit_replay import (
    export_replay_playbook,
    load_audit_entries,
    render_audit_replay_html,
    summarize_audit_entries,
)
from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.setup_cli import main as cli_main
from veripane_brain.text_grounding import (
    SelectOptionSpec,
    execute_select_option,
    parse_select_option_spec,
)
from veripane_core_py.input_exec import should_use_clipboard_paste


def test_clipboard_paste_predicate_and_select_option_spec_validation() -> None:
    assert should_use_clipboard_paste("VeriPane fast typing", "notepad.exe") is True
    assert should_use_clipboard_paste("中文", "notepad.exe") is True
    assert should_use_clipboard_paste("abc", "notepad.exe") is False  # short ASCII stays KEYEVENTF_UNICODE
    assert should_use_clipboard_paste("123456*789", "CalculatorApp.exe") is False
    assert should_use_clipboard_paste("dir /s", "cmd.exe") is False
    assert should_use_clipboard_paste("hello\x03world", "notepad.exe") is False

    s1 = parse_select_option_spec({"kind": "select_option", "target": "字体", "option": "Calibri"})
    assert s1.target == "字体" and s1.option == "Calibri" and s1.verify_value is True

    with pytest.raises(ValueError, match="target"):
        parse_select_option_spec({"kind": "select_option", "target": " ", "option": "Arial"})
    with pytest.raises(ValueError, match="option"):
        parse_select_option_spec({"kind": "select_option", "target": "字体", "option": ""})
    with pytest.raises(ValueError, match="unknown field"):
        parse_select_option_spec({"kind": "select_option", "target": "字体", "option": "Arial", "foo": 1})


def test_execute_select_option_idempotent_list_click_and_safety() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        st: dict[str, Any] = {
            "val": "Arial",
            "open": False,
            "clicks": 0,
            "proc": "charmap.exe",
            "title": "字符映射表",
        }

        class _FakeIpc:
            async def request_uia(self, max_elements: int = 100):
                els = [
                    UiaElementInfo(
                        name="字体(F):",
                        control_type="ComboBox",
                        automation_id="105",
                        bbox_norm=(34, 74, 159, 95),
                        bbox_px=(34, 74, 159, 95),
                        is_enabled=True,
                        value=st["val"],
                    )
                ]
                if st["open"]:
                    els.append(
                        UiaElementInfo(
                            name="Calibri",
                            control_type="ListItem",
                            automation_id="",
                            bbox_norm=(34, 110, 159, 128),
                            bbox_px=(34, 110, 159, 128),
                            is_enabled=True,
                        )
                    )
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=55, pid=99, process_name=st["proc"], window_title=st["title"]
                    ),
                    elements=els,
                )

            async def execute_action(self, act: Any):
                st["clicks"] += 1
                if getattr(act, "kind", "") == "click":
                    if act.y <= 100:
                        st["open"] = True
                    else:
                        st["val"] = "Calibri"
                        st["open"] = False
                return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, dry_run=False, message="ok")

        # 1. Idempotent fast-path: already "Arial" -> ZERO clicks!
        r_same = await execute_select_option(
            SelectOptionSpec(target="字体", option="Arial"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_same.ok is True and r_same.status == "already_selected" and r_same.clicks_performed == 0
        assert st["clicks"] == 0

        # 2. Dry-Run never clicks!
        r_dry = await execute_select_option(
            SelectOptionSpec(target="字体", option="Calibri"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
        )
        assert r_dry.ok is True and r_dry.status == "dry_run" and st["clicks"] == 0

        # 3. Live open + click ListItem + verify ValuePattern updated to "Calibri"!
        r_sel = await execute_select_option(
            SelectOptionSpec(target="字体", option="Calibri"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_sel.ok is True
        assert r_sel.status == "selected"
        assert r_sel.before_value == "Arial" and r_sel.after_value == "Calibri"
        assert r_sel.strategy == "uia_list_item" and r_sel.clicks_performed == 2

        # 4. Tier-3 protected window is HARD DENIED!
        st["proc"] = "1password.exe"
        st["title"] = "1Password"
        r_t3 = await execute_select_option(
            SelectOptionSpec(target="字体", option="Arial"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.tier == AuthTier.TIER_3_NEVER_TOUCH.value

        # 5. E-Stop blocks immediately!
        st["proc"] = "charmap.exe"
        r_es = await execute_select_option(
            SelectOptionSpec(target="字体", option="Arial"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_audit_replay_html_safe_playbook_export_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    audit_file = tmp_path / "mcp_audit.jsonl"
    sample_entries = [
        {
            "timestamp": "2026-12-18T20:20:00Z",
            "event_type": "one_time_auth",
            "tool": "local_grant_one_time_auth",
            "session_id": "ota-123",
            "auth_tier": "tier1_session_grant",
            "verdict": "approved_by_local_user",
            "ok": True,
            "duration_ms": 12.5,
            "details": {"scope": "all"},
        },
        {
            "timestamp": "2026-12-18T20:20:01Z",
            "event_type": "perform_actions",
            "tool": "desktop_perform_actions",
            "session_id": "ota-123",
            "auth_tier": "",
            "verdict": "allow",
            "ok": True,
            "duration_ms": 55.2,
            "details": {
                "results": [
                    {"step": 1, "action": {"kind": "launch_app", "app": "charmap"}, "ok": True, "executed": True, "tier": "tier0_default_open"},
                    {"step": 2, "action": {"kind": "select_option", "target": "字体", "option": "Arial"}, "ok": True, "executed": True, "tier": "tier0_default_open"},
                    {"step": 3, "action": {"kind": "click", "x": 100, "y": 100}, "ok": False, "executed": False, "tier": "tier3_never_touch"},
                    {"step": 4, "action": {"kind": "hotkey", "keys": ["shift", "delete"]}, "ok": False, "executed": False, "confirmation_required": True, "tier": "tier2_confirm_each"},
                ]
            },
        },
        {
            "timestamp": "2026-12-18T20:20:02Z",
            "event_type": "safety",
            "tool": "safety_emergency_stop",
            "session_id": "",
            "auth_tier": "",
            "verdict": "stopped",
            "ok": True,
            "duration_ms": 1.1,
            "details": {"note": "<script>alert(1)</script>"},
        },
    ]
    audit_file.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in sample_entries), encoding="utf-8")

    entries = load_audit_entries(audit_file, limit=50)
    assert len(entries) == 3
    summ = summarize_audit_entries(entries)
    assert summ["total_events"] == 3
    assert summ["one_time_auth_events"] == 1
    assert summ["estop_count"] == 1

    # Exported playbook keeps ONLY safe executed steps (drops Tier-3 and Tier-2 blocked steps!)
    pb = export_replay_playbook(entries)
    assert pb["exported_action_count"] == 2
    assert pb["skipped_blocked_or_unsafe_steps"] == 2
    assert [a["kind"] for a in pb["actions"]] == ["launch_app", "select_option"]

    # Offline HTML escapes XSS cleanly and has zero external script/stylesheet links!
    html_doc = render_audit_replay_html(entries)
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "http://" not in html_doc and "https://" not in html_doc

    # CLI `veripane audit-replay` writes both HTML and JSON playbook cleanly!
    html_out = tmp_path / "timeline.html"
    pb_out = tmp_path / "replay.json"
    rc = cli_main(["audit-replay", str(audit_file), "--html", str(html_out), "--export-playbook", str(pb_out), "--json"])
    assert rc == 0
    out_json = json.loads(capsys.readouterr().out)
    assert out_json["ok"] is True
    assert out_json["exported_action_count"] == 2
    assert html_out.is_file() and pb_out.is_file()


def test_11_mcp_tools_include_select_option(tmp_path: Path) -> None:
    async def _check() -> None:
        async def _ok(_req: Any) -> ConsentResult:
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
            consent_handler=_ok,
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
            assert "select_option" in kinds
            assert "set_toggle" in kinds
        finally:
            await rt.shutdown()

    asyncio.run(_check())

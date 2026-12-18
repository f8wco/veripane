"""Round 36 (v0.38.0) tests: 33rd Zero-Coordinate Primitive `read_text_selection` & Fast File Dialog."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    execute_read_text_selection,
    parse_read_text_selection_spec,
)
from veripane_brain.file_dialog import find_file_dialog_controls, is_sensitive_file_path
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo


def _fake_ipc(fg: ForegroundWindowInfo | None) -> Any:
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440))
        emergency_stop = False

        async def request_uia(self, max_elements: int = 80) -> Any:
            return snap

    return _FakeIpc()


def test_parse_read_text_selection_spec_valid_and_invalid() -> None:
    s1 = parse_read_text_selection_spec({"kind": "read_text_selection"})
    assert s1.scope == "selection"
    assert s1.max_chars == 8000
    assert s1.normalize_newlines is True
    assert s1.require_non_empty is False

    s2 = parse_read_text_selection_spec(
        {
            "kind": "read_text_selection",
            "scope": "both",
            "max_chars": 4096,
            "normalize_newlines": False,
            "require_non_empty": True,
            "expect_contains": "hello",
        }
    )
    assert s2.scope == "both"
    assert s2.max_chars == 4096
    assert s2.require_non_empty is True
    assert s2.expect_contains == "hello"

    for bad in [
        {"kind": "read_text_selection", "scope": "all"},
        {"kind": "read_text_selection", "max_chars": 0},
        {"kind": "read_text_selection", "max_chars": 99999},
        {"kind": "read_text_selection", "normalize_newlines": "yes"},
        {"kind": "read_text_selection", "require_non_empty": 1},
        {"kind": "read_text_selection", "expect_contains": 123},
        {"kind": "read_text_selection", "extra": True},
    ]:
        with pytest.raises(ValueError):
            parse_read_text_selection_spec(bad)


def test_execute_read_text_selection_scopes_redaction_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    fg_ok = ForegroundWindowInfo(hwnd=777, pid=42, process_name="Notepad.exe", window_title="notes.txt - Notepad")
    ipc = _fake_ipc(fg_ok)

    def _mock_doc(_hwnd: int, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "source_used": "focused_element_text_pattern",
            "control_type": "Document",
            "control_name": "Text Editor",
            "automation_id": "",
            "password_control_detected": False,
            "selected_text": "Selected Snippet",
            "document_text": "Full Document\nSelected Snippet",
            "selection_count": 1,
        }

    # 1. scope="both" + assertion passing
    spec_both = parse_read_text_selection_spec(
        {"kind": "read_text_selection", "scope": "both", "require_non_empty": True, "expect_contains": "Selected"}
    )
    out = asyncio.run(
        execute_read_text_selection(
            spec_both, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_text_fn=_mock_doc
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    assert out.selected_text == "Selected Snippet"
    assert out.document_text == "Full Document\nSelected Snippet"
    assert out.clipboard_touched is False
    assert out.cursor_moved is False
    assert out.redacted is False

    # 2. PasswordBox hard deny + synthetic API-key redaction
    def _mock_pwd(_hwnd: int, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "control_type": "PasswordBox",
            "control_name": "Password",
            "automation_id": "pwd",
            "password_control_detected": True,
            "selected_text": "",
            "document_text": "",
            "selection_count": 0,
        }

    out_pwd = asyncio.run(
        execute_read_text_selection(
            spec_both, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_text_fn=_mock_pwd
        )
    )
    assert out_pwd.ok is False and out_pwd.status == "denied" and out_pwd.redacted is True

    syn_key = "sk-" + "M1n2O3p4Q5r6S7t8U9v0W1x2Y3z4A5b6"

    def _mock_secret(_hwnd: int, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "control_type": "Document",
            "control_name": "Editor",
            "automation_id": "",
            "password_control_detected": False,
            "selected_text": syn_key,
            "document_text": f"key={syn_key}",
            "selection_count": 1,
        }

    out_sec = asyncio.run(
        execute_read_text_selection(
            parse_read_text_selection_spec({"kind": "read_text_selection", "scope": "both"}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_text_fn=_mock_secret,
        )
    )
    assert out_sec.ok is True and out_sec.redacted is True
    assert out_sec.selected_text == "[REDACTED]"
    assert out_sec.document_text == "[REDACTED]"
    assert syn_key not in str(out_sec.to_public_dict())

    # 3. Tier-3 foreground (KeePass) hard deny + EMERGENCY_STOP block (native reader NEVER called!)
    called = False

    def _never(_hwnd: int, _spec: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    fg_t3 = ForegroundWindowInfo(hwnd=999, pid=99, process_name="keepass.exe", window_title="KeePass")
    out_t3 = asyncio.run(
        execute_read_text_selection(
            spec_both, ipc=_fake_ipc(fg_t3), gatekeeper=gk, is_emergency_stopped=lambda: False, native_text_fn=_never
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False

    out_es = asyncio.run(
        execute_read_text_selection(
            spec_both, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: True, native_text_fn=_never
        )
    )
    assert out_es.ok is False and out_es.blocked_by_emergency_stop is True and called is False


def test_mcp_schema_read_only_allowed_and_linter_for_read_text_selection(tmp_path: Path) -> None:
    lint = validate_playbook_payload(
        {
            "name": "read_doc",
            "actions": [
                {"kind": "read_text_selection", "scope": "document", "max_chars": 4000},
            ],
        }
    )
    assert lint["ok"] is True and lint["semantic_action_count"] == 1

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
            assert len(tools) == 11  # Backward-compatible 11 MCP tool names
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            titles = {opt.get("title") for opt in perf.input_schema["properties"]["actions"]["items"]["oneOf"]}
            assert "ReadTextSelectionAction" in titles

            # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_text_selection!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro_allowed")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_text_selection", "scope": "selection"}],
                verify_after=False,
            )
            assert res.get("status") != "read_only_mode"
            assert res.get("error_code") != "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())


def test_fast_file_dialog_sensitive_path_and_control_finder() -> None:
    assert is_sensitive_file_path(Path(r"C:\Users\Li\Documents\ok.txt")) == ""
    assert is_sensitive_file_path(Path(r"C:\Users\Li\.ssh\id_ed25519")) == "sensitive_path:id_ed25519"
    assert is_sensitive_file_path(Path(r"C:\Users\Li\.secrets\cfg.toml")) == "sensitive_dir:.secrets"
    assert is_sensitive_file_path(Path(r"C:\Users\Li\app\.env.prod")) == "sensitive_file:.env.prod"
    assert is_sensitive_file_path(Path(r"C:\Users\Li\cert.pem")) == "sensitive_ext:.pem"
    assert is_sensitive_file_path(Path(r"C:\Windows\System32\cmd.exe")) == "sensitive_path:windows\\system32"

    els = [
        UiaElementInfo(name="文件名(N):", control_type="ComboBox", automation_id="1148", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="文件名(N):", control_type="Edit", automation_id="1148", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="取消", control_type="Button", automation_id="2", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="保存(S)", control_type="Button", automation_id="1", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
    ]
    ed, btn = find_file_dialog_controls(els, "save")
    assert ed is not None and ed.control_type == "Edit" and ed.automation_id == "1148"
    assert btn is not None and btn.control_type == "Button" and btn.automation_id == "1"

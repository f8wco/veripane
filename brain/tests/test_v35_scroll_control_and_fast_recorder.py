"""Round 33 (v0.35.0) tests: 30th Zero-Coordinate Primitive `scroll_control` & Fast Recorder."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_invoke import (
    execute_scroll_control,
    parse_scroll_control_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.recorder import (
    RecordedRawEvent,
    compile_events_to_playbook,
    find_enclosing_uia_element,
)


def _fake_ipc(fg: ForegroundWindowInfo | None, elements: list[UiaElementInfo] | None = None) -> Any:
    snap = SimpleNamespace(foreground=fg, elements=elements or [])

    class _FakeIpc:
        hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440))
        emergency_stop = False

        async def request_uia(self, max_elements: int = 80) -> Any:
            return snap

    return _FakeIpc()


def test_parse_scroll_control_spec_valid_and_invalid() -> None:
    s1 = parse_scroll_control_spec({"kind": "scroll_control", "vertical_percent": 75.5})
    assert s1.vertical_percent == 75.5
    assert s1.horizontal_percent is None
    assert s1.scroll_into_view is False

    s2 = parse_scroll_control_spec(
        {"kind": "scroll_control", "control_type": "List", "direction": "down", "amount": "small", "count": 3}
    )
    assert s2.direction == "down"
    assert s2.amount == "small"
    assert s2.count == 3

    s3 = parse_scroll_control_spec(
        {"kind": "scroll_control", "target": "系统概要", "scroll_into_view": True, "match_mode": "regex"}
    )
    assert s3.scroll_into_view is True
    assert s3.compiled_regex is not None

    # Invalid cases
    for bad in [
        {"kind": "scroll_control"},  # neither scroll_into_view nor percent nor direction
        {"kind": "scroll_control", "scroll_into_view": True},  # missing target/control_type/automation_id
        {"kind": "scroll_control", "scroll_into_view": True, "target": "Item", "vertical_percent": 50},
        {"kind": "scroll_control", "vertical_percent": 50, "direction": "down"},
        {"kind": "scroll_control", "vertical_percent": 105},
        {"kind": "scroll_control", "horizontal_percent": -1},
        {"kind": "scroll_control", "direction": "diagonal"},
        {"kind": "scroll_control", "direction": "down", "amount": "huge"},
        {"kind": "scroll_control", "direction": "down", "count": 0},
        {"kind": "scroll_control", "vertical_percent": 10, "unknown_flag": 1},
    ]:
        with pytest.raises(ValueError):
            parse_scroll_control_spec(bad)


def test_execute_scroll_control_percent_item_dryrun_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    fg_safe = ForegroundWindowInfo(hwnd=4242, pid=100, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _fake_ipc(fg_safe)

    # 1. Live vertical_percent scroll with zero cursor movement & post-match check invoked
    checked_metas: list[dict[str, Any]] = []

    def _mock_native_scroll(hwnd: int, mon: Any, spec: Any, *, dry_run: bool, pre_scroll_check: Any) -> dict[str, Any]:
        meta = {
            "matched_name": "系统概要",
            "control_type": "List",
            "automation_id": "201",
            "is_enabled": True,
            "bbox_norm": [300, 100, 990, 950],
            "before_vertical_percent": 0.0,
            "after_vertical_percent": 0.0 if dry_run else (spec.vertical_percent or 0.0),
            "before_horizontal_percent": 0.0,
            "after_horizontal_percent": 0.0,
            "vertically_scrollable": True,
            "horizontally_scrollable": False,
        }
        checked_metas.append(meta)
        ok_chk, msg_chk = pre_scroll_check(meta)
        if not ok_chk:
            return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": msg_chk}
        if dry_run:
            return {**meta, "ok": True, "status": "dry_run", "changed": False, "cursor_moved": False}
        return {**meta, "ok": True, "status": "scrolled", "changed": True, "cursor_moved": False}

    spec_pct = parse_scroll_control_spec({"kind": "scroll_control", "control_type": "List", "vertical_percent": 100})
    out_live = asyncio.run(
        execute_scroll_control(
            spec_pct,
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_scroll_fn=_mock_native_scroll,
        )
    )
    assert out_live.ok is True
    assert out_live.status == "scrolled"
    assert out_live.before_vertical_percent == 0.0
    assert out_live.after_vertical_percent == 100.0
    assert out_live.cursor_moved is False
    assert out_live.changed is True
    assert len(checked_metas) == 1

    # 2. Dry-Run preview
    out_dry = asyncio.run(
        execute_scroll_control(
            spec_pct,
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
            native_scroll_fn=_mock_native_scroll,
        )
    )
    assert out_dry.ok is True
    assert out_dry.status == "dry_run"
    assert out_dry.changed is False
    assert out_dry.cursor_moved is False

    # 3. ScrollItemPattern scroll_into_view mode
    def _mock_native_siv(hwnd: int, mon: Any, spec: Any, *, dry_run: bool, pre_scroll_check: Any) -> dict[str, Any]:
        meta = {
            "matched_name": "BIOS 版本",
            "control_type": "ListItem",
            "automation_id": "",
            "is_enabled": True,
            "before_offscreen": True,
            "after_offscreen": False,
            "bbox_norm": [310, 420, 620, 445],
        }
        ok_chk, msg_chk = pre_scroll_check(meta)
        assert ok_chk, msg_chk
        return {
            **meta,
            "ok": True,
            "status": "scrolled_into_view",
            "method": "com_uia_scroll_item_pattern",
            "changed": True,
            "cursor_moved": False,
        }

    spec_siv = parse_scroll_control_spec(
        {"kind": "scroll_control", "target": "BIOS 版本", "scroll_into_view": True}
    )
    out_siv = asyncio.run(
        execute_scroll_control(
            spec_siv,
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_scroll_fn=_mock_native_siv,
        )
    )
    assert out_siv.ok is True
    assert out_siv.status == "scrolled_into_view"
    assert out_siv.method == "com_uia_scroll_item_pattern"
    assert out_siv.before_offscreen is True
    assert out_siv.after_offscreen is False
    assert out_siv.cursor_moved is False

    # 4. EMERGENCY_STOP hard block (never invokes native scroller)
    called = False

    def _must_not_call(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"ok": True}

    out_estop = asyncio.run(
        execute_scroll_control(
            spec_pct,
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            native_scroll_fn=_must_not_call,
        )
    )
    assert out_estop.ok is False
    assert out_estop.status == "blocked_by_emergency_stop"
    assert out_estop.blocked_by_emergency_stop is True
    assert called is False

    # 5. Tier-3 foreground (KeePass) hard deny (never invokes native scroller)
    fg_t3 = ForegroundWindowInfo(hwnd=9999, pid=500, process_name="keepass.exe", window_title="KeePass Password Safe")
    out_t3 = asyncio.run(
        execute_scroll_control(
            spec_pct,
            ipc=_fake_ipc(fg_t3),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_scroll_fn=_must_not_call,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert called is False


def test_mcp_schema_read_only_mode_and_playbook_linter_for_scroll_control(tmp_path: Path) -> None:
    # Playbook linter validates scroll_control cleanly
    lint = validate_playbook_payload(
        {
            "name": "scroll_demo",
            "actions": [
                {"kind": "scroll_control", "control_type": "List", "vertical_percent": 100},
                {"kind": "scroll_control", "target": "BIOS", "scroll_into_view": True},
                {"kind": "scroll_control", "direction": "up", "amount": "large", "count": 2},
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []
    assert lint["semantic_action_count"] == 3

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
            assert len(tools) == 11  # Backward-compatible 11 MCP tool surface
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            action_titles = {opt.get("title") for opt in perf.input_schema["properties"]["actions"]["items"]["oneOf"]}
            assert "ScrollControlAction" in action_titles
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "scroll_control" in kinds

            # One-Time Auth revoked -> read_only_mode blocks scroll_control immediately
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_readonly")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "scroll_control", "vertical_percent": 50}],
                verify_after=False,
            )
            assert res["ok"] is False
            assert res["status"] == "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())


def test_fast_recorder_tier3_mutation_safety_and_enclosing_ranking() -> None:
    fg = ForegroundWindowInfo(hwnd=100, pid=200, process_name="notepad.exe", window_title="Notes - Notepad")
    el_edit = UiaElementInfo(
        name="Text Editor", control_type="Edit", automation_id="ed1", bbox_norm=(10, 10, 800, 800), bbox_px=(0, 0, 10, 10), is_enabled=True
    )
    el_pwd = UiaElementInfo(
        name="Master Password", control_type="PasswordBox", automation_id="pwd1", bbox_norm=(10, 10, 200, 40), bbox_px=(0, 0, 10, 10), is_enabled=True
    )
    el_btn_small = UiaElementInfo(
        name="Save", control_type="Button", automation_id="btnSave", bbox_norm=(50, 50, 100, 90), bbox_px=(0, 0, 10, 10), is_enabled=True
    )
    el_pane_big = UiaElementInfo(
        name="Container", control_type="Pane", automation_id="pane1", bbox_norm=(0, 0, 900, 900), bbox_px=(0, 0, 10, 10), is_enabled=True
    )

    hit = find_enclosing_uia_element([el_pane_big, el_edit, el_btn_small], 75, 70)
    assert hit is not None and hit.name == "Save"

    # Synthetic secret constructed dynamically so repo stays SECRET_HITS: 0
    syn_secret = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    fg_t3 = ForegroundWindowInfo(hwnd=101, pid=201, process_name="keepass.exe", window_title="KeePass")
    events = [
        RecordedRawEvent(kind="click", timestamp_ms=100, x_norm=50, y_norm=50, foreground=fg, target_element=el_edit),
        *[RecordedRawEvent(kind="key_char", timestamp_ms=120 + i * 10, char=ch, foreground=fg, target_element=el_edit) for i, ch in enumerate(syn_secret)],
        RecordedRawEvent(kind="key_enter", timestamp_ms=900, foreground=fg, target_element=el_edit),
        RecordedRawEvent(kind="key_char", timestamp_ms=1000, char="z", foreground=fg, target_element=el_pwd),
        RecordedRawEvent(kind="key_char", timestamp_ms=1010, char="k", foreground=fg_t3),
    ]
    res = compile_events_to_playbook(events)
    assert res.ok is True
    assert res.redacted_event_count == 2
    assert res.parameterized_secret_count == 1
    assert any(a.get("kind") == "type_into" and a.get("text") == "{{secret_1}}" for a in res.playbook["actions"])
    assert syn_secret not in str(res.playbook)

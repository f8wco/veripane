"""Tests for v0.84.0 (Round 82):
- 79th Zero-Coordinate Primitive: `read_scheduled_maintenance_and_update_state`
- C `member_descriptor.__set__` fast slot factories across all 11 `window_manager.py` (6) &
  `control_invoke.py` (5) Spec parsers (100% frozen, parity-verified, zero caching).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_invoke import (
    FocusControlSpec,
    InvokeControlSpec,
    ScrollControlSpec,
    SelectListItemSpec,
    SetValueSpec,
    parse_focus_control_spec,
    parse_invoke_control_spec,
    parse_scroll_control_spec,
    parse_select_list_item_spec,
    parse_set_value_spec,
)
from veripane_brain.control_state import (
    ReadScheduledMaintenanceAndUpdateStateSpec,
    execute_read_scheduled_maintenance_and_update_state,
    parse_read_scheduled_maintenance_and_update_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.window_manager import (
    CloseWindowSpec,
    FocusWindowSpec,
    LaunchAppSpec,
    ReadMonitorsSpec,
    ReadWindowListSpec,
    WindowArrangeSpec,
    parse_close_window_spec,
    parse_focus_window_spec,
    parse_launch_app_spec,
    parse_read_monitors_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
)


def test_parse_read_scheduled_maintenance_and_update_state_spec_and_cslot_11_wm_ci_parity() -> None:
    # 1. 79th primitive spec + C-slot immutability + validation
    s_def = parse_read_scheduled_maintenance_and_update_state_spec(
        {"kind": "read_scheduled_maintenance_and_update_state"}
    )
    assert isinstance(s_def, ReadScheduledMaintenanceAndUpdateStateSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadScheduledMaintenanceAndUpdateStateSpec.__dict__
    assert s_def == ReadScheduledMaintenanceAndUpdateStateSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_reboot_pending = True  # type: ignore[misc]

    s_full = parse_read_scheduled_maintenance_and_update_state_spec(
        {
            "kind": "read_scheduled_maintenance_and_update_state",
            "expect_reboot_pending": False,
            "expect_in_active_hours": True,
            "expect_updates_paused": False,
            "expect_safe_from_imminent_update_reboot": True,
            "expect_auto_reboot_blocked": False,
        }
    )
    assert s_full == ReadScheduledMaintenanceAndUpdateStateSpec(
        expect_reboot_pending=False,
        expect_in_active_hours=True,
        expect_updates_paused=False,
        expect_safe_from_imminent_update_reboot=True,
        expect_auto_reboot_blocked=False,
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_scheduled_maintenance_and_update_state_spec(
            {"kind": "read_scheduled_maintenance_and_update_state", "bogus": 1}
        )
    with pytest.raises(ValueError, match="boolean"):
        parse_read_scheduled_maintenance_and_update_state_spec(
            {"kind": "read_scheduled_maintenance_and_update_state", "expect_reboot_pending": "yes"}
        )

    # 2. All 11 upgraded window_manager (6) & control_invoke (5) C-slot parsers parity + FrozenInstanceError
    parity_cases: list[tuple[Any, dict[str, Any], Any]] = [
        (parse_launch_app_spec, {"kind": "launch_app", "app": "notepad"}, LaunchAppSpec("notepad")),
        (
            parse_launch_app_spec,
            {"kind": "launch_app", "app": "notepad", "args": ["a.txt"], "reuse_existing": False, "wait_ms": 3000, "focus": False},
            LaunchAppSpec("notepad", ("a.txt",), False, 3000, False),
        ),
        (parse_focus_window_spec, {"kind": "focus_window", "process_name": "notepad.exe"}, FocusWindowSpec(None, "notepad.exe", "", True, 1500)),
        (
            parse_focus_window_spec,
            {"kind": "focus_window", "hwnd": 123, "restore_minimized": False, "timeout_ms": 2500},
            FocusWindowSpec(123, "", "", False, 2500),
        ),
        (parse_close_window_spec, {"kind": "close_window", "process_name": "notepad.exe"}, CloseWindowSpec(None, "notepad.exe", "", 2000, False)),
        (
            parse_close_window_spec,
            {"kind": "close_window", "title_contains": "Demo", "wait_ms": 4000, "allow_missing": True},
            CloseWindowSpec(None, "", "Demo", 4000, True),
        ),
        (
            parse_window_arrange_spec,
            {"kind": "window_arrange", "process_name": "notepad.exe", "layout": "maximize"},
            WindowArrangeSpec("maximize", None, "notepad.exe", "", None, None),
        ),
        (
            parse_window_arrange_spec,
            {"kind": "window_arrange", "process_name": "notepad.exe", "layout": "move_resize", "monitor_index": 0, "rect_norm": [10, 20, 800, 900]},
            WindowArrangeSpec("move_resize", None, "notepad.exe", "", 0, (10, 20, 800, 900)),
        ),
        (parse_read_window_list_spec, {"kind": "read_window_list"}, ReadWindowListSpec()),
        (parse_read_window_list_spec, {"kind": "read_window_list", "max_windows": 30}, ReadWindowListSpec(max_windows=30)),
        (
            parse_read_window_list_spec,
            {"kind": "read_window_list", "process_name": "notepad.exe", "include_minimized": False, "require_match": True},
            ReadWindowListSpec("notepad.exe", "", False, None, 40, True),
        ),
        (parse_read_monitors_spec, {"kind": "read_monitors"}, ReadMonitorsSpec()),
        (parse_read_monitors_spec, {"kind": "read_monitors", "include_cursor": False, "primary_only": True}, ReadMonitorsSpec(False, True)),
        (parse_invoke_control_spec, {"kind": "invoke_control", "target": "OK"}, InvokeControlSpec(target="OK")),
        (
            parse_invoke_control_spec,
            {"kind": "invoke_control", "target": "OK", "match_mode": "exact", "index": 2, "allow_pattern_fallback": False, "fallback_click": True, "post_delay_ms": 50},
            InvokeControlSpec("OK", "", "", "exact", 2, False, True, 50, None),
        ),
        (parse_focus_control_spec, {"kind": "focus_control", "target": "Search"}, FocusControlSpec(target="Search")),
        (
            parse_focus_control_spec,
            {"kind": "focus_control", "automation_id": "txt1", "verify_focus": False, "fallback_click": True, "post_delay_ms": 20},
            FocusControlSpec("", "", "txt1", "contains", 0, False, True, 20, None),
        ),
        (parse_set_value_spec, {"kind": "set_value", "target": "Name", "value": "VeriPane"}, SetValueSpec("VeriPane", "Name")),
        (
            parse_set_value_spec,
            {"kind": "set_value", "target": "Name", "value": "VP", "verify_value": False, "skip_if_unchanged": False, "post_delay_ms": 10},
            SetValueSpec("VP", "Name", "", "", "contains", 0, False, False, 10, None),
        ),
        (parse_scroll_control_spec, {"kind": "scroll_control", "target": "List", "direction": "down"}, ScrollControlSpec(target="List", direction="down")),
        (
            parse_scroll_control_spec,
            {"kind": "scroll_control", "target": "List", "vertical_percent": 50.0, "amount": "small", "count": 3, "skip_if_unchanged": False},
            ScrollControlSpec("List", "", "", "contains", 0, False, 50.0, None, "", "small", 3, False, 0, None),
        ),
        (parse_select_list_item_spec, {"kind": "select_list_item", "target": "Item 1"}, SelectListItemSpec(target="Item 1")),
        (
            parse_select_list_item_spec,
            {"kind": "select_list_item", "target": "Item 1", "mode": "add", "scroll_into_view": False, "verify_selected": False, "skip_if_unchanged": False},
            SelectListItemSpec("Item 1", "", "", "contains", 0, "add", False, False, False, 0, None),
        ),
    ]
    for fn, raw, expected in parity_cases:
        got = fn(raw)
        assert type(got) is type(expected)
        assert dataclasses.is_dataclass(got)
        assert got == expected
        assert hash(got) == hash(expected)
        with pytest.raises(FrozenInstanceError):
            setattr(got, got.__slots__[0], None)

    assert len(_SEMANTIC_PARSERS) >= 79
    assert len(_MCP_SEMANTIC_PARSERS) >= 79
    lint = validate_playbook_payload(
        {
            "name": "v84-maint-check",
            "actions": [
                {
                    "kind": "read_scheduled_maintenance_and_update_state",
                    "expect_safe_from_imminent_update_reboot": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_scheduled_maintenance_and_update_state_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "active_hours_start_hour": 9,
        "active_hours_end_hour": 22,
        "smart_active_hours_enabled": False,
        "current_local_hour": 12,
        "in_active_hours": True,
        "hours_until_active_hours_end": 10,
        "updates_paused": False,
        "reboot_pending": True,
        "windows_update_reboot_required": True,
        "cbs_reboot_pending": True,
        "cbs_reboot_in_progress": False,
        "cbs_packages_pending": True,
        "pending_file_rename_ops_present": True,
        "auto_reboot_blocked_when_logged_on": False,
        "au_policy_mode": "default",
        "safe_from_imminent_update_reboot": True,
    }

    async def _run() -> None:
        out = await execute_read_scheduled_maintenance_and_update_state(
            parse_read_scheduled_maintenance_and_update_state_spec(
                {
                    "kind": "read_scheduled_maintenance_and_update_state",
                    "expect_reboot_pending": True,
                    "expect_in_active_hours": True,
                    "expect_updates_paused": False,
                    "expect_safe_from_imminent_update_reboot": True,
                    "expect_auto_reboot_blocked": False,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_maint_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["active_hours_start_hour"] == 9
        assert pub["active_hours_end_hour"] == 22
        assert pub["in_active_hours"] is True
        assert pub["hours_until_active_hours_end"] == 10
        assert pub["reboot_pending"] is True
        assert pub["safe_from_imminent_update_reboot"] is True
        # Strict zero PII audit
        pub_s = json.dumps(pub).lower()
        for bad in ("wsus", "kb50", "c:\\", "rename_path", "username", "hostname"):
            assert bad not in pub_s

        # Assertion mismatch matrix
        mismatches = [
            ({"expect_reboot_pending": False}, "reboot_pending_mismatch"),
            ({"expect_in_active_hours": False}, "active_hours_mismatch"),
            ({"expect_updates_paused": True}, "updates_paused_mismatch"),
            ({"expect_safe_from_imminent_update_reboot": False}, "imminent_update_reboot_safety_mismatch"),
            ({"expect_auto_reboot_blocked": True}, "auto_reboot_blocked_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_scheduled_maintenance_and_update_state(
                parse_read_scheduled_maintenance_and_update_state_spec(
                    {"kind": "read_scheduled_maintenance_and_update_state", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_maint_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        # Unavailable fallback
        u_out = await execute_read_scheduled_maintenance_and_update_state(
            ReadScheduledMaintenanceAndUpdateStateSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_maint_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "maintenance_update_unavailable"

    asyncio.run(_run())


def test_execute_read_scheduled_maintenance_and_update_state_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_scheduled_maintenance_and_update_state(
            ReadScheduledMaintenanceAndUpdateStateSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_maint_fn=_never_called,
        )
        assert es_out.ok is False
        assert es_out.status == "blocked_by_emergency_stop"
        assert es_out.blocked_by_emergency_stop is True
        assert called is False

        class _FakeIpc:
            async def request_uia(self, max_elements: int = 0) -> Any:
                _ = max_elements
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=999,
                        pid=4321,
                        process_name="KeePass.exe",
                        window_title="KeePass - Master Vault",
                    )
                )

        t3_out = await execute_read_scheduled_maintenance_and_update_state(
            ReadScheduledMaintenanceAndUpdateStateSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_maint_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v84(tmp_path: Any) -> None:
    assert ReadScheduledMaintenanceAndUpdateStateSpec in _READ_ONLY_SPEC_TYPES
    assert ReadScheduledMaintenanceAndUpdateStateSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "maintenance_update_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_scheduled_maintenance_and_update_state" in consts

    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
        )
        try:
            # Must work in read_only_mode without One-Time Auth!
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_scheduled_maintenance_and_update_state"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            mu = step0["maintenance_update_result"]
            assert mu["ok"] is True
            assert 0 <= mu["active_hours_start_hour"] <= 23
            assert 0 <= mu["active_hours_end_hour"] <= 23
            assert isinstance(mu["reboot_pending"], bool)
            assert isinstance(mu["safe_from_imminent_update_reboot"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

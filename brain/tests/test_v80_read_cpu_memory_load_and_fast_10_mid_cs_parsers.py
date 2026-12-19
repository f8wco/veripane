"""Unit tests for VeriPane v0.80.0 (Round 78 — 75-Primitive Milestone):
- 75th Zero-Coordinate Primitive: `read_cpu_and_memory_load`
- Strict validation parity across all 10 optimized mid `control_state.py` parsers
  (`read_scroll_position` through `read_network_state`)
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.control_state import (
    ReadCpuAndMemoryLoadSpec,
    execute_read_cpu_and_memory_load,
    parse_read_active_menu_spec,
    parse_read_audio_state_spec,
    parse_read_clipboard_meta_spec,
    parse_read_cpu_and_memory_load_spec,
    parse_read_cursor_state_spec,
    parse_read_keyboard_state_spec,
    parse_read_network_state_spec,
    parse_read_scroll_position_spec,
    parse_read_system_metrics_spec,
    parse_read_tray_icons_spec,
    parse_read_window_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS


class _DummyIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg

    async def request_uia(self, *, max_elements: int = 0) -> Any:
        _ = max_elements
        return SimpleNamespace(
            foreground=self._fg
            or ForegroundWindowInfo(hwnd=1234, pid=42, process_name="notepad.exe", window_title="Notes"),
            elements=[],
        )


def test_parse_read_cpu_and_memory_load_spec_validation() -> None:
    s0 = parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load"})
    assert isinstance(s0, ReadCpuAndMemoryLoadSpec)
    assert s0.sample_window_ms == 0
    assert s0.expect_max_cpu_percent is None
    assert s0.expect_max_memory_load_percent is None
    assert s0.expect_min_available_ram_gib is None
    assert s0.expect_pressure_level == ""

    s1 = parse_read_cpu_and_memory_load_spec(
        {
            "kind": "read_cpu_and_memory_load",
            "sample_window_ms": 50,
            "expect_max_cpu_percent": 85.5,
            "expect_max_memory_load_percent": 90,
            "expect_min_available_ram_gib": 2.0,
            "expect_pressure_level": "NORMAL",
        },
        index=1,
    )
    assert s1.sample_window_ms == 50
    assert s1.expect_max_cpu_percent == 85.5
    assert s1.expect_max_memory_load_percent == 90
    assert s1.expect_min_available_ram_gib == 2.0
    assert s1.expect_pressure_level == "normal"

    with pytest.raises(ValueError, match="unsupported"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "include_processes": True})
    with pytest.raises(ValueError, match="500"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "sample_window_ms": 1000})
    with pytest.raises(ValueError, match="100"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "expect_max_cpu_percent": 101})
    with pytest.raises(ValueError, match="100"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "expect_max_memory_load_percent": 0})
    with pytest.raises(ValueError, match="16384"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "expect_min_available_ram_gib": 0})
    with pytest.raises(ValueError, match="elevated"):
        parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load", "expect_pressure_level": "critical"})


def test_execute_read_cpu_and_memory_load_assertions_estop_and_tier3() -> None:
    gk = PreActionGatekeeper()
    fake_load = {
        "cpu_usage_percent": 12.4,
        "memory_load_percent": 34,
        "total_ram_gib": 31.89,
        "available_ram_gib": 21.05,
        "used_ram_gib": 10.84,
        "commit_used_gib": 14.2,
        "commit_limit_gib": 36.89,
        "commit_load_percent": 38.5,
        "kernel_paged_mb": 640.5,
        "kernel_nonpaged_mb": 220.1,
        "system_handle_count": 142000,
        "system_process_count": 265,
        "system_thread_count": 4620,
        "pressure_level": "normal",
    }

    out = asyncio.run(
        execute_read_cpu_and_memory_load(
            parse_read_cpu_and_memory_load_spec(
                {
                    "kind": "read_cpu_and_memory_load",
                    "expect_max_cpu_percent": 80.0,
                    "expect_max_memory_load_percent": 85,
                    "expect_min_available_ram_gib": 4.0,
                    "expect_pressure_level": "normal",
                }
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cpu_mem_fn=lambda _w: fake_load,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    pub = out.to_public_dict()
    assert pub["cpu_usage_percent"] == 12.4
    assert pub["memory_load_percent"] == 34
    assert pub["available_ram_gib"] == 21.05
    assert pub["pressure_level"] == "normal"
    pub_s = json.dumps(pub).lower()
    for forbidden in ("process_name", "cmdline", "command_line", "username", "c:\\users"):
        assert forbidden not in pub_s

    # Assertion failure: CPU above max
    fail_cpu = asyncio.run(
        execute_read_cpu_and_memory_load(
            parse_read_cpu_and_memory_load_spec(
                {"kind": "read_cpu_and_memory_load", "expect_max_cpu_percent": 5.0}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cpu_mem_fn=lambda _w: fake_load,
        )
    )
    assert fail_cpu.ok is False
    assert fail_cpu.status == "assertion_failed"
    assert fail_cpu.error_code == "cpu_usage_above_max"

    # Assertion failure: available RAM below min
    fail_ram = asyncio.run(
        execute_read_cpu_and_memory_load(
            parse_read_cpu_and_memory_load_spec(
                {"kind": "read_cpu_and_memory_load", "expect_min_available_ram_gib": 30.0}
            ),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cpu_mem_fn=lambda _w: fake_load,
        )
    )
    assert fail_ram.ok is False
    assert fail_ram.status == "assertion_failed"
    assert fail_ram.error_code == "available_ram_below_min"

    # E-Stop hard block
    es_out = asyncio.run(
        execute_read_cpu_and_memory_load(
            ReadCpuAndMemoryLoadSpec(),
            ipc=_DummyIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_cpu_mem_fn=lambda _w: fake_load,
        )
    )
    assert es_out.ok is False
    assert es_out.status == "blocked_by_emergency_stop"
    assert es_out.blocked_by_emergency_stop is True

    # Tier-3 privacy guard
    t3_fg = ForegroundWindowInfo(hwnd=999, pid=99, process_name="KeePass.exe", window_title="KeePass Password Safe")
    t3_out = asyncio.run(
        execute_read_cpu_and_memory_load(
            ReadCpuAndMemoryLoadSpec(),
            ipc=_DummyIpc(fg=t3_fg),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_cpu_mem_fn=lambda _w: fake_load,
        )
    )
    assert t3_out.ok is False
    assert t3_out.status == "denied"
    assert t3_out.redacted is True


def test_read_cpu_and_memory_load_wired_into_mcp_schema_linter_and_trace() -> None:
    assert "read_cpu_and_memory_load" in _SEMANTIC_PARSERS
    assert len(_SEMANTIC_PARSERS) >= 75
    assert ReadCpuAndMemoryLoadSpec in _READ_ONLY_SPEC_TYPES
    assert ReadCpuAndMemoryLoadSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "cpu_memory_load_result" in _STEP_DURATION_KEYS

    one_of = _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
    kinds = {item.get("properties", {}).get("kind", {}).get("const") for item in one_of}
    assert "read_cpu_and_memory_load" in kinds

    lint_res = validate_playbook_payload(
        {
            "name": "v80_cpu_mem_load_check",
            "actions": [
                {
                    "kind": "read_cpu_and_memory_load",
                    "expect_max_memory_load_percent": 95,
                    "expect_min_available_ram_gib": 1.0,
                }
            ],
        }
    )
    assert lint_res["ok"] is True


def test_fast_10_mid_control_state_parsers_strict_parity() -> None:
    sp = parse_read_scroll_position_spec(
        {
            "kind": "read_scroll_position",
            "target": "Document",
            "expect_min_vertical_percent": 10,
            "expect_max_vertical_percent": 90,
        }
    )
    assert sp.target == "Document" and sp.expect_min_vertical_percent == 10.0 and sp.expect_max_vertical_percent == 90.0
    with pytest.raises(ValueError):
        parse_read_scroll_position_spec(
            {"kind": "read_scroll_position", "expect_min_vertical_percent": 80, "expect_max_vertical_percent": 20}
        )

    cs = parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_shape": "ARROW", "expect_not_busy": True})
    assert cs.expect_shape == "arrow" and cs.expect_not_busy is True
    with pytest.raises(ValueError):
        parse_read_cursor_state_spec({"kind": "read_cursor_state", "expect_shape": "unicorn"})

    ks = parse_read_keyboard_state_spec(
        {"kind": "read_keyboard_state", "expect_caps_lock": False, "expect_locale_prefix": "en"}
    )
    assert ks.expect_caps_lock is False and ks.expect_locale_prefix == "en"
    with pytest.raises(ValueError):
        parse_read_keyboard_state_spec({"kind": "read_keyboard_state", "expect_caps_lock": "no"})

    sm = parse_read_system_metrics_spec(
        {"kind": "read_system_metrics", "expect_unlocked": True, "expect_max_memory_load_pct": 90}
    )
    assert sm.expect_unlocked is True and sm.expect_max_memory_load_pct == 90
    with pytest.raises(ValueError):
        parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_max_memory_load_pct": 150})

    am = parse_read_active_menu_spec({"kind": "read_active_menu", "require_open": False, "max_items": 40})
    assert am.require_open is False and am.max_items == 40
    with pytest.raises(ValueError):
        parse_read_active_menu_spec({"kind": "read_active_menu", "max_items": 0})

    ws = parse_read_window_state_spec(
        {"kind": "read_window_state", "process_name": "notepad.exe", "expect_state": "NORMAL"}
    )
    assert ws.process_name == "notepad.exe" and ws.expect_state == "normal"
    with pytest.raises(ValueError):
        parse_read_window_state_spec({"kind": "read_window_state", "expect_state": "exploded"})

    cm = parse_read_clipboard_meta_spec(
        {"kind": "read_clipboard_meta", "expect_has_format": "TEXT", "max_files": 10}
    )
    assert cm.expect_has_format == "text" and cm.max_files == 10
    with pytest.raises(ValueError):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_has_format": "video"})

    au = parse_read_audio_state_spec(
        {"kind": "read_audio_state", "include_capture": True, "expect_min_volume": 10, "expect_max_volume": 80}
    )
    assert au.include_capture is True and au.expect_min_volume == 10.0 and au.expect_max_volume == 80.0
    with pytest.raises(ValueError):
        parse_read_audio_state_spec({"kind": "read_audio_state", "expect_min_volume": 90, "expect_max_volume": 10})

    ti = parse_read_tray_icons_spec({"kind": "read_tray_icons", "category": "SYSTEM_TRAY", "max_items": 30})
    assert ti.category == "system_tray" and ti.max_items == 30
    with pytest.raises(ValueError):
        parse_read_tray_icons_spec({"kind": "read_tray_icons", "category": "bogus"})

    ns = parse_read_network_state_spec(
        {"kind": "read_network_state", "expect_online": True, "expect_interface_type": "ETHERNET"}
    )
    assert ns.expect_online is True and ns.expect_interface_type == "ethernet"
    with pytest.raises(ValueError):
        parse_read_network_state_spec({"kind": "read_network_state", "expect_interface_type": "dialup"})

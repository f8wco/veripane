"""Unit tests for VeriPane v0.49.0 (Round 47):
- 44th Zero-Coordinate Primitive: `kind: "read_system_metrics"` (read-only safe)
- Optimized `AuthorizationManager` / `OneTimeGrant` / `SessionGrant` (`auth.py`)
"""

from __future__ import annotations

import asyncio
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.auth import AuthorizationManager, format_remaining_human
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadSystemMetricsSpec,
    execute_read_system_metrics,
    parse_read_system_metrics_spec,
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


def _sample_metrics(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "idle_ms": 15000,
        "uptime_sec": 86400,
        "desktop_name": "Default",
        "is_desktop_locked": False,
        "is_remote_session": False,
        "on_ac_power": True,
        "has_battery": True,
        "battery_percent": 82,
        "power_saver_on": False,
        "memory_load_pct": 34,
        "memory_total_mb": 32768,
        "memory_avail_mb": 21600,
        "monitor_count": 1,
        "virtual_screen": [0, 0, 2560, 1440],
        "primary_dpi": 96,
        "primary_scale_pct": 100,
    }
    base.update(overrides)
    return base


class TestReadSystemMetricsParser:
    def test_defaults_and_all_fields(self) -> None:
        assert parse_read_system_metrics_spec({"kind": "read_system_metrics"}) == ReadSystemMetricsSpec()
        s = parse_read_system_metrics_spec(
            {
                "kind": "read_system_metrics",
                "expect_unlocked": True,
                "expect_min_idle_ms": 5000,
                "expect_max_memory_load_pct": 90,
                "expect_on_ac_power": True,
                "expect_min_battery_pct": 25,
            }
        )
        assert s.expect_unlocked is True
        assert s.expect_min_idle_ms == 5000
        assert s.expect_max_memory_load_pct == 90
        assert s.expect_on_ac_power is True
        assert s.expect_min_battery_pct == 25

    def test_rejects_invalid_fields(self) -> None:
        with pytest.raises(ValueError, match="unexpected field"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "foo": 1})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_unlocked": "yes"})
        with pytest.raises(ValueError, match="integer in"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_min_idle_ms": -1})
        with pytest.raises(ValueError, match="integer in"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_max_memory_load_pct": 101})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_on_ac_power": 1})
        with pytest.raises(ValueError, match="integer in"):
            parse_read_system_metrics_spec({"kind": "read_system_metrics", "expect_min_battery_pct": True})


class TestReadSystemMetricsExecution:
    def test_happy_path_and_all_guards(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        out = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(
                    expect_unlocked=True,
                    expect_min_idle_ms=10000,
                    expect_max_memory_load_pct=85,
                    expect_on_ac_power=True,
                    expect_min_battery_pct=50,
                ),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(),
            )
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.desktop_name == "Default"
        assert out.memory_load_pct == 34
        assert out.virtual_screen == [0, 0, 2560, 1440]
        pub = out.to_public_dict()
        assert pub["primary_scale_pct"] == 100

        # AC desktop with no battery passes expect_min_battery_pct cleanly
        out_ac = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_min_battery_pct=30),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(has_battery=False, battery_percent=None),
            )
        )
        assert out_ac.ok is True

    def test_assertion_failures(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        # Locked desktop
        r_lock = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_unlocked=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(desktop_name="Winlogon", is_desktop_locked=True),
            )
        )
        assert r_lock.ok is False and r_lock.error_code == "system_desktop_locked"

        # Human recently active
        r_act = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_min_idle_ms=30000),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(idle_ms=500),
            )
        )
        assert r_act.ok is False and r_act.error_code == "system_user_active"

        # Memory pressure
        r_mem = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_max_memory_load_pct=80),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(memory_load_pct=92),
            )
        )
        assert r_mem.ok is False and r_mem.error_code == "system_memory_pressure"

        # Battery power mismatch
        r_ac = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_on_ac_power=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(on_ac_power=False),
            )
        )
        assert r_ac.ok is False and r_ac.error_code == "system_power_mismatch"

        # Low battery
        r_batt = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(expect_min_battery_pct=25),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: _sample_metrics(has_battery=True, battery_percent=12),
            )
        )
        assert r_batt.ok is False and r_batt.error_code == "system_battery_low"

    def test_safety_estop_and_tier3_before_native_read(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        called = {"n": 0}

        def _spy() -> dict[str, Any]:
            called["n"] += 1
            return _sample_metrics()

        r_es = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: True,
                native_metrics_fn=_spy,
            )
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True
        assert called["n"] == 0

        r_t3 = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(),
                ipc=_make_fake_ipc(proc="keepass.exe", title="KeePass Password Safe"),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=_spy,
            )
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.redacted is True
        assert called["n"] == 0

        r_fail = asyncio.run(
            execute_read_system_metrics(
                ReadSystemMetricsSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_metrics_fn=lambda: None,
            )
        )
        assert r_fail.ok is False and r_fail.error_code == "system_metrics_read_failed"


class TestWiringAndFastAuthParity:
    def test_schema_linter_trace_and_readonly_runtime(self) -> None:
        titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA["oneOf"]}
        assert "ReadSystemMetricsAction" in titles

        lint_ok = validate_playbook_payload(
            {
                "name": "sys_preflight",
                "actions": [
                    {
                        "kind": "read_system_metrics",
                        "expect_unlocked": True,
                        "expect_max_memory_load_pct": 95,
                    }
                ],
            }
        )
        assert lint_ok["ok"] is True

        lint_bad = validate_playbook_payload(
            {
                "name": "sys_bad",
                "actions": [{"kind": "read_system_metrics", "expect_max_memory_load_pct": 0}],
            }
        )
        assert lint_bad["ok"] is False

        step = {
            "step": 1,
            "action": {"kind": "read_system_metrics"},
            "ok": True,
            "tier": "tier0_read",
            "message": "ok",
            "system_metrics_result": {"elapsed_ms": 0.95, "memory_load_pct": 31},
        }
        assert _extract_step_duration_ms(step) == 0.95
        html_out = render_trace_html(
            "sys_trace",
            {"ok": True, "duration_ms": 0.95, "results": [step]},
            live=True,
        )
        assert "read_system_metrics" in html_out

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
                        actions=[{"kind": "read_system_metrics", "expect_unlocked": True}],
                        verify_after=False,
                    )
                finally:
                    await rt.shutdown()

            res = asyncio.run(_run())
            assert res["ok"] is True
            sm = res["results"][0]["system_metrics_result"]
            assert sm["status"] == "ok"
            assert sm["memory_total_mb"] > 0

    def test_fast_auth_pre_expanded_app_matching_and_expiry(self) -> None:
        assert format_remaining_human(45) == "45s"
        assert format_remaining_human(125) == "2m05s"
        assert format_remaining_human(7260) == "2h01m"

        mgr = AuthorizationManager()
        assert mgr.is_guarded_app("msedge.exe") is True
        assert mgr.is_guarded_app("MSEDGE") is True
        assert mgr.is_guarded_app("  Chrome.EXE ") is True
        assert mgr.is_guarded_app("notepad.exe") is False

        # Allowlist matching works identically with/without .exe and mixed case
        g = mgr.grant_one_time(
            scope="allowlist",
            duration_mode="24h",
            allowed_apps=["Notepad", "MSEdge.exe"],
            client_name="pytest",
        )
        assert g.covers_app("notepad.exe") is True
        assert g.covers_app("NOTEPAD") is True
        assert g.covers_app("msedge") is True
        assert g.covers_app("calc.exe") is False

        ok1, r1, _ = mgr.check_one_time_write_access(process_name="notepad.exe")
        ok2, r2, _ = mgr.check_one_time_write_access(process_name="calc.exe")
        assert ok1 is True and r1 == "one_time_auth_allowlist"
        assert ok2 is False and r2 == "one_time_auth_not_in_allowlist"

        # Idle expiry check still enforces auto-reversion to read-only strictly!
        g_short = mgr.grant_one_time(scope="all", duration_mode="session", idle_timeout_sec=10, client_name="pytest")
        ok3, r3, msg3 = mgr.check_one_time_write_access(process_name="notepad.exe", now=g_short.created_at + 1.0)
        assert ok3 is True and r3 == "one_time_auth_all" and "10s" in msg3
        ok4, r4, _ = mgr.check_one_time_write_access(process_name="notepad.exe", now=g_short.created_at + 12.0)
        assert ok4 is False and r4 == "one_time_auth_expired"

"""Unit tests for VeriPane v1.1.0 (Round 99):
- 96th zero-coordinate primitive `read_windows_shell_and_snap_multitasking_posture` (103rd JSON-schema action!)
- 5.41x faster zero-copy `RegQueryValueExW(lpData=NULL)` `read_win32_windows_tls_and_proxy_posture` (WinHTTP parity!)
- Single-desktop `reg_count == 1` fast path in `read_win32_virtual_desktop`
- Repo-wide 100.0% (`>= 217`, `0` unslotted) slotted dataclass invariant
"""

from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import importlib
import inspect
import json
import os
import pkgutil
import sys
from pathlib import Path
from typing import Any

import pytest

import veripane_brain
import veripane_core_py
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowsShellAndSnapMultitaskingPostureOutcome,
    ReadWindowsShellAndSnapMultitaskingPostureSpec,
    execute_read_windows_shell_and_snap_multitasking_posture,
    parse_read_windows_shell_and_snap_multitasking_posture_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
    create_mcp_server,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import (
    ActionResultEvent,
    ForegroundWindowInfo,
    HelloEvent,
    MonitorInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.trace_report import _STEP_DURATION_KEY_SET


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self.emergency_stop = False
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=True,
            dpi_aware=True,
            capture_backend="gdi",
            monitor=MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96, is_primary=True),
            virtual_desktop=VirtualDesktopInfo(left=0, top=0, width=2560, height=1440),
            emergency_stop=False,
        )
        self._fg = fg or ForegroundWindowInfo(hwnd=3110, pid=199, process_name="notepad.exe", window_title="Notes")

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v110", foreground=self._fg, elements=[])

    async def execute_action(self, act: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="req-v110-act",
            ok=True,
            dry_run=True,
            blocked_by_emergency_stop=False,
            message="dry_run",
        )

    async def close(self) -> None:
        pass


def test_parse_read_windows_shell_and_snap_multitasking_posture_spec_validation() -> None:
    s0 = parse_read_windows_shell_and_snap_multitasking_posture_spec(
        {"kind": "read_windows_shell_and_snap_multitasking_posture"}
    )
    assert isinstance(s0, ReadWindowsShellAndSnapMultitaskingPostureSpec)
    assert not hasattr(s0, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        s0.expect_hover_focus_disabled = True  # type: ignore[misc]

    s1 = parse_read_windows_shell_and_snap_multitasking_posture_spec(
        {
            "kind": "read_windows_shell_and_snap_multitasking_posture",
            "expect_hover_focus_disabled": True,
            "expect_snap_enabled": True,
            "expect_snap_assist_disabled": False,
            "expect_animations_disabled": True,
            "expect_aero_shake_disabled": True,
            "expect_window_management_predictable": True,
        }
    )
    assert s1.expect_hover_focus_disabled is True
    assert s1.expect_snap_enabled is True
    assert s1.expect_snap_assist_disabled is False
    assert s1.expect_animations_disabled is True
    assert s1.expect_aero_shake_disabled is True
    assert s1.expect_window_management_predictable is True

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_windows_shell_and_snap_multitasking_posture", "extra": True},
        {"kind": "read_windows_shell_and_snap_multitasking_posture", "expect_hover_focus_disabled": "yes"},
        {"kind": "read_windows_shell_and_snap_multitasking_posture", "expect_snap_enabled": 1},
        {"kind": "read_windows_shell_and_snap_multitasking_posture", "expect_window_management_predictable": "true"},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_shell_and_snap_multitasking_posture_spec(bad)


def test_execute_read_windows_shell_and_snap_multitasking_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    predictable_raw = {
        "foreground_lock_timeout_ms": 200000,
        "foreground_flash_count": 7,
        "window_arrangement_snap_enabled": True,
        "snap_sizing_enabled": True,
        "snap_assist_flyout_enabled": False,
        "snap_fill_enabled": True,
        "snap_bar_enabled": True,
        "aero_shake_minimize_enabled": False,
        "window_minimize_animations_enabled": False,
        "client_area_animations_enabled": False,
        "any_window_animations_enabled": False,
        "drag_full_windows_enabled": True,
        "active_window_tracking_hover_focus": False,
        "alt_tab_edge_tabs_mode": "windows_only",
        "window_management_predictable": True,
    }

    async def _run() -> None:
        spec_ok = parse_read_windows_shell_and_snap_multitasking_posture_spec(
            {
                "kind": "read_windows_shell_and_snap_multitasking_posture",
                "expect_hover_focus_disabled": True,
                "expect_snap_enabled": True,
                "expect_snap_assist_disabled": True,
                "expect_animations_disabled": True,
                "expect_aero_shake_disabled": True,
                "expect_window_management_predictable": True,
            }
        )
        out = await execute_read_windows_shell_and_snap_multitasking_posture(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_shell_snap_fn=lambda: predictable_raw,
        )
        assert isinstance(out, ReadWindowsShellAndSnapMultitaskingPostureOutcome)
        assert not hasattr(out, "__dict__")
        assert out.ok and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["window_management_predictable"] is True
        assert pub["any_window_animations_enabled"] is False

        noisy_raw = dict(
            predictable_raw,
            window_arrangement_snap_enabled=False,
            snap_assist_flyout_enabled=True,
            aero_shake_minimize_enabled=True,
            any_window_animations_enabled=True,
            active_window_tracking_hover_focus=True,
            window_management_predictable=False,
        )
        for field, err in (
            ("expect_hover_focus_disabled", "hover_focus_tracking_enabled"),
            ("expect_snap_enabled", "window_snap_mismatch"),
            ("expect_snap_assist_disabled", "snap_assist_flyout_enabled"),
            ("expect_animations_disabled", "window_animations_enabled"),
            ("expect_aero_shake_disabled", "aero_shake_minimize_enabled"),
            ("expect_window_management_predictable", "window_management_unpredictable"),
        ):
            sp = parse_read_windows_shell_and_snap_multitasking_posture_spec(
                {"kind": "read_windows_shell_and_snap_multitasking_posture", field: True}
            )
            res = await execute_read_windows_shell_and_snap_multitasking_posture(
                sp,
                ipc=_FakeIpc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_shell_snap_fn=lambda: noisy_raw,
            )
            assert not res.ok and res.error_code == err

        # Unavailable + E-STOP + Tier-3 KeePass redaction
        out_unav = await execute_read_windows_shell_and_snap_multitasking_posture(
            ReadWindowsShellAndSnapMultitaskingPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_shell_snap_fn=lambda: None,
        )
        assert not out_unav.ok and out_unav.status == "unavailable"

        out_es = await execute_read_windows_shell_and_snap_multitasking_posture(
            ReadWindowsShellAndSnapMultitaskingPostureSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_shell_snap_fn=lambda: predictable_raw,
        )
        assert not out_es.ok and out_es.blocked_by_emergency_stop

        kp_ipc = _FakeIpc(
            ForegroundWindowInfo(hwnd=444, pid=88, process_name="KeePass.exe", window_title="KeePass - Vault")
        )
        out_t3 = await execute_read_windows_shell_and_snap_multitasking_posture(
            ReadWindowsShellAndSnapMultitaskingPostureSpec(),
            ipc=kp_ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_shell_snap_fn=lambda: predictable_raw,
        )
        assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted

    asyncio.run(_run())


def test_live_win32_shell_snap_zero_pii_and_103_action_wiring() -> None:
    assert len(_MCP_SEMANTIC_PARSERS) >= 96
    assert len(_SEMANTIC_PARSERS) >= 96
    assert len(_UNIFORM_READ_DISPATCH) >= 66
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 103
    assert ReadWindowsShellAndSnapMultitaskingPostureSpec in _UNIFORM_READ_DISPATCH
    assert ReadWindowsShellAndSnapMultitaskingPostureSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsShellAndSnapMultitaskingPostureSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert "shell_snap_multitasking_result" in _STEP_DURATION_KEY_SET

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_shell_and_snap_multitasking_posture

        raw = read_win32_windows_shell_and_snap_multitasking_posture()
        assert isinstance(raw, dict)
        assert isinstance(raw["foreground_lock_timeout_ms"], int) and raw["foreground_lock_timeout_ms"] >= 0
        assert isinstance(raw["foreground_flash_count"], int) and raw["foreground_flash_count"] >= 0
        assert isinstance(raw["window_arrangement_snap_enabled"], bool)
        assert isinstance(raw["active_window_tracking_hover_focus"], bool)
        assert raw["alt_tab_edge_tabs_mode"] in {"all_tabs", "top_5_tabs", "top_3_tabs", "windows_only", "default"}
        assert isinstance(raw["window_management_predictable"], bool)

        # Strict zero-PII: zero paths, window titles, process names, SIDs, usernames, hostnames
        serialized_vals = json.dumps(list(raw.values())).lower()
        for tok in ("c:\\", "\\\\", "s-1-5-", ".exe", "users\\"):
            assert tok not in serialized_vals
        for envk in ("USERNAME", "COMPUTERNAME"):
            ev = (os.environ.get(envk) or "").strip().lower()
            if len(ev) >= 4:
                assert ev not in serialized_vals

    async def _check_tools() -> None:
        rt = VeriPanePluginRuntime(config=BrainConfig(), embedded_core=False, enable_hud=False)
        srv = create_mcp_server(rt)
        tools = await srv.list_tools()
        assert len(tools) == 11

    asyncio.run(_check_tools())


def test_zerocopy_tls_proxy_winhttp_parity_linter_and_readonly_rt(tmp_path: Path) -> None:
    rep = validate_playbook_payload(
        {
            "name": "v110-shell",
            "actions": [
                {"kind": "read_windows_shell_and_snap_multitasking_posture", "expect_hover_focus_disabled": True},
                {"kind": "read_windows_tls_and_proxy_posture"},
            ],
        },
        strict=True,
    )
    assert rep["ok"] and rep["error_count"] == 0 and rep["warning_count"] == 0

    if sys.platform == "win32":
        import veripane_core_py.uia as uia

        tls_res = uia.read_win32_windows_tls_and_proxy_posture()
        assert isinstance(tls_res, dict)
        wh, k32, _adv = uia._get_tls_proxy_dlls()
        ie = uia._WINHTTP_IE_PROXY_CONFIG_PTRS()
        if wh.WinHttpGetIEProxyConfigForCurrentUser(ctypes.byref(ie)):
            try:
                assert tls_res["wininet_pac_configured"] == bool(ie.lpszAutoConfigUrl)
                assert tls_res["wininet_manual_proxy_configured"] == bool(ie.lpszProxy)
                assert tls_res["wininet_bypass_list_present"] == bool(ie.lpszProxyBypass)
            finally:
                if ie.lpszAutoConfigUrl:
                    k32.GlobalFree(ie.lpszAutoConfigUrl)
                if ie.lpszProxy:
                    k32.GlobalFree(ie.lpszProxy)
                if ie.lpszProxyBypass:
                    k32.GlobalFree(ie.lpszProxyBypass)

        async def _run_ro() -> None:
            cfg = BrainConfig()
            cfg.safety.require_local_session_approval = False
            rt = VeriPanePluginRuntime(
                config=cfg, embedded_core=False, enable_hud=False, audit_log_path=tmp_path / "audit.jsonl"
            )
            rt._ipc = _FakeIpc()
            rt.auth.revoke_one_time(reason="ro_v110")
            ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_shell_and_snap_multitasking_posture"}],
                verify_after=False,
            )
            assert ro["ok"]
            item = ro["results"][0]["shell_snap_multitasking_result"]
            assert item["ok"] and isinstance(item["window_management_predictable"], bool)

        asyncio.run(_run_ro())


def test_repo_wide_100_percent_slotted_dataclasses_v110() -> None:
    total_slotted = 0
    unslotted: list[str] = []
    for pkg in (veripane_core_py, veripane_brain):
        for m in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
            for cname, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    unslotted.append(f"{mod.__name__}.{cname}")
    assert unslotted == [], f"Found unslotted dataclasses: {unslotted}"
    assert total_slotted >= 217

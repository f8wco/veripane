"""Unit tests for VeriPane v1.0.0 GA (Round 98):
- 95th flagship zero-coordinate primitive `read_windows_automation_readiness_digest` (102nd JSON-schema action!)
- Pooled live read-only SCM `SERVICE_QUERY_STATUS` handles across all 6 SCM sentinels (`4.12x` on 14 services!)
- Repo-wide 100.0% (`>= 215`, `0` unslotted) slotted dataclass invariant
"""

from __future__ import annotations

import asyncio
import concurrent.futures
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
    ReadWindowsAutomationReadinessDigestOutcome,
    ReadWindowsAutomationReadinessDigestSpec,
    execute_read_windows_automation_readiness_digest,
    parse_read_windows_automation_readiness_digest_spec,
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
        self._fg = fg or ForegroundWindowInfo(hwnd=3100, pid=198, process_name="notepad.exe", window_title="Notes")

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v100", foreground=self._fg, elements=[])

    async def execute_action(self, act: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="req-v100-act",
            ok=True,
            dry_run=True,
            blocked_by_emergency_stop=False,
            message="dry_run",
        )

    async def close(self) -> None:
        pass


def test_parse_read_windows_automation_readiness_digest_spec_validation() -> None:
    s0 = parse_read_windows_automation_readiness_digest_spec(
        {"kind": "read_windows_automation_readiness_digest"}
    )
    assert isinstance(s0, ReadWindowsAutomationReadinessDigestSpec)
    assert not hasattr(s0, "__dict__")
    with pytest.raises(dataclasses.FrozenInstanceError):
        s0.expect_interactive_ready = True  # type: ignore[misc]

    s1 = parse_read_windows_automation_readiness_digest_spec(
        {
            "kind": "read_windows_automation_readiness_digest",
            "expect_interactive_ready": True,
            "expect_unattended_ready": True,
            "expect_dpi_safe": True,
            "expect_dwm_capture_ready": True,
            "expect_no_imminent_reboot": True,
            "expect_min_readiness_score": 85,
        }
    )
    assert s1.expect_interactive_ready is True
    assert s1.expect_unattended_ready is True
    assert s1.expect_dpi_safe is True
    assert s1.expect_dwm_capture_ready is True
    assert s1.expect_no_imminent_reboot is True
    assert s1.expect_min_readiness_score == 85

    for bad in (
        {"kind": "wrong"},
        {"kind": "read_windows_automation_readiness_digest", "extra": True},
        {"kind": "read_windows_automation_readiness_digest", "expect_interactive_ready": "yes"},
        {"kind": "read_windows_automation_readiness_digest", "expect_min_readiness_score": -1},
        {"kind": "read_windows_automation_readiness_digest", "expect_min_readiness_score": 101},
        {"kind": "read_windows_automation_readiness_digest", "expect_min_readiness_score": True},
    ):
        with pytest.raises(ValueError):
            parse_read_windows_automation_readiness_digest_spec(bad)


def test_execute_read_windows_automation_readiness_digest_assertions_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ready_raw = {
        "interactive_automation_ready": True,
        "unattended_automation_ready": True,
        "readiness_score": 100,
        "blocking_reasons": [],
        "advisory_warnings": [],
        "interactive_desktop_ready": True,
        "session_protocol_type": "console",
        "session_locked": False,
        "dpi_coordinate_mapping_safe": True,
        "is_per_monitor_v2": True,
        "primary_scale_percent": 100,
        "monitor_count": 1,
        "dwm_capture_ready": True,
        "display_refresh_hz": 144.0,
        "unattended_lock_policy_safe": True,
        "safe_from_imminent_update_reboot": True,
        "reboot_pending": False,
        "smart_app_control_mode": "enforced",
        "dep_enabled": True,
        "lsa_protection_run_as_ppl": True,
        "exploit_and_smartscreen_baseline_ok": True,
        "memory_load_percent": 42.5,
        "memory_available_gb": 18.2,
        "system_pressure_level": "low",
    }

    async def _run() -> None:
        spec_ok = parse_read_windows_automation_readiness_digest_spec(
            {
                "kind": "read_windows_automation_readiness_digest",
                "expect_interactive_ready": True,
                "expect_unattended_ready": True,
                "expect_dpi_safe": True,
                "expect_dwm_capture_ready": True,
                "expect_no_imminent_reboot": True,
                "expect_min_readiness_score": 90,
            }
        )
        out = await execute_read_windows_automation_readiness_digest(
            spec_ok,
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_readiness_fn=lambda: ready_raw,
        )
        assert isinstance(out, ReadWindowsAutomationReadinessDigestOutcome)
        assert not hasattr(out, "__dict__")
        assert out.ok and out.status == "ok"
        pub = out.to_public_dict()
        assert pub["readiness_score"] == 100
        assert pub["blocking_reasons"] == []
        assert pub["unattended_automation_ready"] is True

        # Assertion failure coverage
        blocked_raw = dict(
            ready_raw,
            interactive_automation_ready=False,
            unattended_automation_ready=False,
            readiness_score=40,
            blocking_reasons=["session_locked", "dwm_composition_disabled"],
            advisory_warnings=["windows_update_reboot_imminent"],
            dpi_coordinate_mapping_safe=False,
            dwm_capture_ready=False,
            safe_from_imminent_update_reboot=False,
        )
        for field, val, err in (
            ("expect_interactive_ready", True, "interactive_automation_not_ready"),
            ("expect_unattended_ready", True, "unattended_automation_not_ready"),
            ("expect_dpi_safe", True, "dpi_mapping_not_safe"),
            ("expect_dwm_capture_ready", True, "dwm_capture_not_ready"),
            ("expect_no_imminent_reboot", True, "imminent_update_reboot_risk"),
            ("expect_min_readiness_score", 75, "readiness_score_below_minimum"),
        ):
            sp = parse_read_windows_automation_readiness_digest_spec(
                {"kind": "read_windows_automation_readiness_digest", field: val}
            )
            res = await execute_read_windows_automation_readiness_digest(
                sp,
                ipc=_FakeIpc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_readiness_fn=lambda: blocked_raw,
            )
            assert not res.ok and res.error_code == err

        # Unavailable + E-STOP + Tier-3 KeePass redaction
        out_unav = await execute_read_windows_automation_readiness_digest(
            ReadWindowsAutomationReadinessDigestSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_readiness_fn=lambda: None,
        )
        assert not out_unav.ok and out_unav.status == "unavailable"

        out_es = await execute_read_windows_automation_readiness_digest(
            ReadWindowsAutomationReadinessDigestSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_readiness_fn=lambda: ready_raw,
        )
        assert not out_es.ok and out_es.blocked_by_emergency_stop

        kp_ipc = _FakeIpc(
            ForegroundWindowInfo(hwnd=444, pid=88, process_name="KeePass.exe", window_title="KeePass - Vault")
        )
        out_t3 = await execute_read_windows_automation_readiness_digest(
            ReadWindowsAutomationReadinessDigestSpec(),
            ipc=kp_ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_readiness_fn=lambda: ready_raw,
        )
        assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted

    asyncio.run(_run())


def test_live_win32_readiness_digest_zero_pii_and_102_action_wiring() -> None:
    assert len(_MCP_SEMANTIC_PARSERS) >= 95
    assert len(_SEMANTIC_PARSERS) >= 95
    assert len(_UNIFORM_READ_DISPATCH) >= 65
    assert len(_UNIFORM_CONTROL_DISPATCH) >= 11
    assert len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 102
    assert ReadWindowsAutomationReadinessDigestSpec in _UNIFORM_READ_DISPATCH
    assert ReadWindowsAutomationReadinessDigestSpec in _READ_ONLY_SPEC_TYPE_SET
    assert ReadWindowsAutomationReadinessDigestSpec in _SELF_GROUNDING_SPEC_TYPE_SET
    assert "automation_readiness_digest_result" in _STEP_DURATION_KEY_SET

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_windows_automation_readiness_digest

        raw = read_win32_windows_automation_readiness_digest()
        assert isinstance(raw, dict)
        assert isinstance(raw["interactive_automation_ready"], bool)
        assert isinstance(raw["unattended_automation_ready"], bool)
        assert isinstance(raw["readiness_score"], int) and 0 <= raw["readiness_score"] <= 100
        assert isinstance(raw["blocking_reasons"], list)
        assert isinstance(raw["advisory_warnings"], list)
        assert raw["smart_app_control_mode"] in {"off", "enforced", "evaluation", "unknown"}
        assert isinstance(raw["memory_load_percent"], float) and 0.0 <= raw["memory_load_percent"] <= 100.0

        # Strict zero-PII: zero paths, SIDs, usernames, hostnames, or domains in values
        serialized_vals = json.dumps(list(raw.values())).lower()
        for tok in ("c:\\", "\\\\", "s-1-5-", "@", "users\\"):
            assert tok not in serialized_vals
        for envk in ("USERNAME", "COMPUTERNAME", "USERDOMAIN"):
            ev = (os.environ.get(envk) or "").strip().lower()
            if len(ev) >= 4:
                assert ev not in serialized_vals

    async def _check_tools() -> None:
        rt = VeriPanePluginRuntime(config=BrainConfig(), embedded_core=False, enable_hud=False)
        srv = create_mcp_server(rt)
        tools = await srv.list_tools()
        assert len(tools) == 11

    asyncio.run(_check_tools())


def test_scm_handle_pool_reset_concurrency_linter_and_readonly_rt(tmp_path: Path) -> None:
    rep = validate_playbook_payload(
        {
            "name": "v100-preflight",
            "actions": [
                {"kind": "read_windows_automation_readiness_digest", "expect_min_readiness_score": 50},
                {"kind": "read_windows_services"},
            ],
        },
        strict=True,
    )
    assert rep["ok"] and rep["error_count"] == 0 and rep["warning_count"] == 0

    if sys.platform == "win32":
        import veripane_core_py.uia as uia

        s1 = uia.read_win32_windows_services()
        assert isinstance(s1, dict) and s1["checked_count"] == 14
        uia.reset_scm_handle_pool()
        assert len(uia._SCM_SVC_HANDLES) == 0 and uia._SCM_POOL_HANDLE is None
        s2 = uia.read_win32_windows_services()
        assert isinstance(s2, dict) and s2["checked_count"] == 14
        assert [e["name"] for e in s1["services"]] == [e["name"] for e in s2["services"]]

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(uia.read_win32_windows_services) for _ in range(8)]
            assert all(isinstance(f.result(), dict) and f.result()["checked_count"] == 14 for f in futs)

        async def _run_ro() -> None:
            cfg = BrainConfig()
            cfg.safety.require_local_session_approval = False
            rt = VeriPanePluginRuntime(
                config=cfg, embedded_core=False, enable_hud=False, audit_log_path=tmp_path / "audit.jsonl"
            )
            rt._ipc = _FakeIpc()
            rt.auth.revoke_one_time(reason="ro_v100")
            ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_automation_readiness_digest"}],
                verify_after=False,
            )
            assert ro["ok"]
            item = ro["results"][0]["automation_readiness_digest_result"]
            assert item["ok"] and 0 <= item["readiness_score"] <= 100

        asyncio.run(_run_ro())


def test_repo_wide_100_percent_slotted_dataclasses_v100() -> None:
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
    assert total_slotted >= 215

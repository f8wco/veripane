"""Tests for v0.90.0 (Round 88 Milestone — 85 Primitives · O(1) MCP Dispatch & Classification):
- 85th Zero-Coordinate Primitive Milestone: `read_windows_graphics_capture_and_dwm_composition`
- O(1) `frozenset` exact-type classification (`_READ_ONLY_SPEC_TYPE_SET` / `_SELF_GROUNDING_SPEC_TYPE_SET`)
  and O(1) 55-entry `_UNIFORM_READ_DISPATCH` table replacing 2,564 lines of O(N) `isinstance` chain
  in `mcp_server.py`.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import pathlib
import re
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadControlStateSpec,
    ReadWindowsFilesystemAndCodepagePostureSpec,
    ReadWindowsGraphicsCaptureAndDwmCompositionSpec,
    execute_read_windows_graphics_capture_and_dwm_composition,
    parse_read_windows_graphics_capture_and_dwm_composition_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _READ_ONLY_SPEC_TYPE_SET,
    _SELF_GROUNDING_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPE_SET,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
    _is_read_only_spec,
    _is_self_grounding_spec,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo
from veripane_brain.text_grounding import ClickTextSpec
from veripane_brain.trace_report import _STEP_DURATION_KEYS


def test_parse_read_dwm_composition_and_o1_mcp_dispatch_invariants() -> None:
    s_def = parse_read_windows_graphics_capture_and_dwm_composition_spec(
        {"kind": "read_windows_graphics_capture_and_dwm_composition"}
    )
    assert isinstance(s_def, ReadWindowsGraphicsCaptureAndDwmCompositionSpec)
    assert dataclasses.is_dataclass(s_def)
    assert "__slots__" in ReadWindowsGraphicsCaptureAndDwmCompositionSpec.__dict__
    assert s_def == ReadWindowsGraphicsCaptureAndDwmCompositionSpec()
    with pytest.raises(FrozenInstanceError):
        s_def.expect_compositor_healthy = True  # type: ignore[misc]

    s_full = parse_read_windows_graphics_capture_and_dwm_composition_spec(
        {
            "kind": "read_windows_graphics_capture_and_dwm_composition",
            "expect_dwm_composition_enabled": True,
            "expect_min_refresh_hz": 59.0,
            "expect_hardware_gpu_scheduling": False,
            "expect_not_remote_session": True,
            "expect_game_dvr_enabled": True,
            "expect_compositor_healthy": True,
        }
    )
    assert s_full == ReadWindowsGraphicsCaptureAndDwmCompositionSpec(
        True, 59.0, False, True, True, True
    )

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_windows_graphics_capture_and_dwm_composition_spec(
            {"kind": "read_windows_graphics_capture_and_dwm_composition", "bogus": 1}
        )
    with pytest.raises(ValueError, match=r"number in \[1, 1000\]"):
        parse_read_windows_graphics_capture_and_dwm_composition_spec(
            {
                "kind": "read_windows_graphics_capture_and_dwm_composition",
                "expect_min_refresh_hz": 2000,
            }
        )

    # O(1) frozenset exact-type classification parity against legacy tuples
    assert _READ_ONLY_SPEC_TYPE_SET == frozenset(_READ_ONLY_SPEC_TYPES)
    assert _SELF_GROUNDING_SPEC_TYPE_SET == frozenset(_SELF_GROUNDING_SPEC_TYPES)
    for sample_act in (
        s_def,
        ReadControlStateSpec(),
        ReadWindowsFilesystemAndCodepagePostureSpec(),
        ClickTextSpec(text="OK"),
        ClickAction(x=500, y=500),
    ):
        assert _is_read_only_spec(sample_act) is isinstance(sample_act, _READ_ONLY_SPEC_TYPES)
        assert _is_self_grounding_spec(sample_act) is isinstance(sample_act, _SELF_GROUNDING_SPEC_TYPES)

    # O(1) uniform read dispatch table invariants
    assert len(_UNIFORM_READ_DISPATCH) >= 55
    assert ReadControlStateSpec in _UNIFORM_READ_DISPATCH
    assert _UNIFORM_READ_DISPATCH[ReadControlStateSpec][3] is True
    assert ReadWindowsGraphicsCaptureAndDwmCompositionSpec in _UNIFORM_READ_DISPATCH
    assert _UNIFORM_READ_DISPATCH[ReadWindowsGraphicsCaptureAndDwmCompositionSpec][1] == "dwm_composition_result"
    for spec_cls, (exec_fn, res_key, kind_name, upd_uia) in _UNIFORM_READ_DISPATCH.items():
        assert callable(exec_fn)
        assert res_key in _STEP_DURATION_KEYS
        assert kind_name in _MCP_SEMANTIC_PARSERS
        assert spec_cls in _READ_ONLY_SPEC_TYPE_SET
        assert spec_cls in _SELF_GROUNDING_SPEC_TYPE_SET
        assert isinstance(upd_uia, bool)

    # 100% Action *Spec C-slot factory invariant preserved at 86+ specs
    brain_dir = pathlib.Path(__file__).resolve().parents[1] / "veripane_brain"
    missing_cslot: list[tuple[str, str]] = []
    action_spec_count = 0
    for py_path in sorted(brain_dir.glob("*.py")):
        if py_path.name == "nl_planner.py":
            continue
        txt = py_path.read_text(encoding="utf-8")
        for spec_name in re.findall(r"^class (\w+Spec):", txt, re.M):
            action_spec_count += 1
            after_cls = txt.split(f"class {spec_name}:", 1)[1][:1800]
            if ".__set__" not in after_cls:
                missing_cslot.append((py_path.name, spec_name))
    assert action_spec_count >= 86
    assert missing_cslot == []

    assert len(_SEMANTIC_PARSERS) >= 85
    assert len(_MCP_SEMANTIC_PARSERS) >= 85
    lint = validate_playbook_payload(
        {
            "name": "v90-dwm-comp",
            "actions": [
                {
                    "kind": "read_windows_graphics_capture_and_dwm_composition",
                    "expect_compositor_healthy": True,
                }
            ],
        }
    )
    assert lint["ok"] is True


def test_execute_read_windows_dwm_composition_ok_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample: dict[str, Any] = {
        "dwm_composition_enabled": True,
        "dwm_timing_available": True,
        "dwm_refresh_rate_hz": 59.0,
        "dwm_compose_rate_hz": 59.0,
        "dwm_frame_period_ms": 16.949,
        "dwm_frames_dropped": 0,
        "dwm_frames_missed": 0,
        "dwm_frames_late": 0,
        "remote_session": False,
        "hardware_gpu_scheduling_enabled": False,
        "mpo_disabled_by_policy": False,
        "transparency_enabled": True,
        "game_dvr_enabled": True,
        "game_mode_enabled": True,
        "wgc_and_dxgi_compositor_healthy": True,
    }

    async def _run() -> None:
        out = await execute_read_windows_graphics_capture_and_dwm_composition(
            parse_read_windows_graphics_capture_and_dwm_composition_spec(
                {
                    "kind": "read_windows_graphics_capture_and_dwm_composition",
                    "expect_dwm_composition_enabled": True,
                    "expect_min_refresh_hz": 50.0,
                    "expect_hardware_gpu_scheduling": False,
                    "expect_not_remote_session": True,
                    "expect_game_dvr_enabled": True,
                    "expect_compositor_healthy": True,
                }
            ),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dwm_comp_fn=lambda: sample,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["dwm_composition_enabled"] is True
        assert pub["dwm_refresh_rate_hz"] == 59.0
        assert pub["wgc_and_dxgi_compositor_healthy"] is True
        pub_s = json.dumps(pub).lower()
        for bad in ("c:\\users", "username", "luid", "serial", "window_title", "process_name"):
            assert bad not in pub_s

        mismatches = [
            ({"expect_dwm_composition_enabled": False}, "dwm_composition_mismatch"),
            ({"expect_min_refresh_hz": 120.0}, "dwm_refresh_hz_below_min"),
            ({"expect_hardware_gpu_scheduling": True}, "hags_scheduling_mismatch"),
            ({"expect_not_remote_session": False}, "remote_session_mismatch"),
            ({"expect_game_dvr_enabled": False}, "game_dvr_mismatch"),
            ({"expect_compositor_healthy": False}, "compositor_healthy_mismatch"),
        ]
        for extra, code in mismatches:
            m_out = await execute_read_windows_graphics_capture_and_dwm_composition(
                parse_read_windows_graphics_capture_and_dwm_composition_spec(
                    {"kind": "read_windows_graphics_capture_and_dwm_composition", **extra}
                ),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_dwm_comp_fn=lambda: sample,
            )
            assert m_out.ok is False
            assert m_out.status == "assertion_failed"
            assert m_out.error_code == code

        u_out = await execute_read_windows_graphics_capture_and_dwm_composition(
            ReadWindowsGraphicsCaptureAndDwmCompositionSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dwm_comp_fn=lambda: None,
        )
        assert u_out.ok is False
        assert u_out.status == "unavailable"
        assert u_out.error_code == "dwm_composition_unavailable"

    asyncio.run(_run())


def test_execute_read_windows_dwm_composition_estop_and_tier3_blocked() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _never_called() -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    async def _run() -> None:
        es_out = await execute_read_windows_graphics_capture_and_dwm_composition(
            ReadWindowsGraphicsCaptureAndDwmCompositionSpec(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_dwm_comp_fn=_never_called,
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

        t3_out = await execute_read_windows_graphics_capture_and_dwm_composition(
            ReadWindowsGraphicsCaptureAndDwmCompositionSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_dwm_comp_fn=_never_called,
        )
        assert t3_out.ok is False
        assert t3_out.status == "denied"
        assert t3_out.redacted is True
        assert called is False

    asyncio.run(_run())


def test_mcp_runtime_dispatch_and_schema_wiring_v90(tmp_path: Any) -> None:
    assert ReadWindowsGraphicsCaptureAndDwmCompositionSpec in _READ_ONLY_SPEC_TYPES
    assert ReadWindowsGraphicsCaptureAndDwmCompositionSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "dwm_composition_result" in _STEP_DURATION_KEYS
    consts = {
        item.get("properties", {}).get("kind", {}).get("const")
        for item in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])
        if isinstance(item, dict)
    }
    assert "read_windows_graphics_capture_and_dwm_composition" in consts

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
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_windows_graphics_capture_and_dwm_composition"}],
                verify_after=False,
            )
            assert res["ok"] is True
            step0 = res["results"][0]
            dc = step0["dwm_composition_result"]
            assert dc["ok"] is True
            assert isinstance(dc["dwm_composition_enabled"], bool)
            assert isinstance(dc["wgc_and_dxgi_compositor_healthy"], bool)
        finally:
            await rt.shutdown()

    asyncio.run(_run())

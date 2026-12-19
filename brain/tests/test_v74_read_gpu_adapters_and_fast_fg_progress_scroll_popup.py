"""Unit tests for VeriPane v0.74.0 (Round 72 — 69th primitive `read_gpu_and_graphics_adapters` + fast fg/progress/scroll/popup/sleep)."""

from __future__ import annotations

import asyncio
import json
import sys
from types import SimpleNamespace

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadGpuAndGraphicsAdaptersSpec,
    execute_read_gpu_and_graphics_adapters,
    parse_read_gpu_and_graphics_adapters_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html


def test_v74_spec_parsing_and_69_primitive_wiring() -> None:
    assert len(_SEMANTIC_PARSERS) >= 69
    assert len(_MCP_SEMANTIC_PARSERS) >= 69
    assert "read_gpu_and_graphics_adapters" in _SEMANTIC_PARSERS
    assert "read_gpu_and_graphics_adapters" in _MCP_SEMANTIC_PARSERS
    assert _READ_ONLY_SPEC_TYPES.count(ReadGpuAndGraphicsAdaptersSpec) == 1
    assert _SELF_GROUNDING_SPEC_TYPES.count(ReadGpuAndGraphicsAdaptersSpec) == 1
    assert "gpu_adapters_result" in _STEP_DURATION_KEYS

    schema_titles = [s.get("title") for s in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert schema_titles.count("ReadGpuAndGraphicsAdaptersAction") == 1

    s0 = parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters"})
    assert s0.include_software is True
    assert s0.expect_hardware_gpu is None
    assert s0.expect_vendor == ""

    s1 = parse_read_gpu_and_graphics_adapters_spec(
        {
            "kind": "read_gpu_and_graphics_adapters",
            "include_software": False,
            "expect_hardware_gpu": True,
            "expect_dxgi_capture_ready": True,
            "expect_not_warp_only": True,
            "expect_vendor": "NVIDIA",
            "min_vram_gb": 4.0,
            "min_attached_outputs": 1,
        },
        index=2,
    )
    assert s1.include_software is False
    assert s1.expect_vendor == "nvidia"
    assert s1.min_vram_gb == 4.0
    assert s1.min_attached_outputs == 1

    with pytest.raises(ValueError, match="unsupported fields"):
        parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters", "bad": 1})
    with pytest.raises(ValueError, match="expect_vendor"):
        parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters", "expect_vendor": "bogus"})
    with pytest.raises(ValueError, match="min_vram_gb"):
        parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters", "min_vram_gb": -1})
    with pytest.raises(ValueError, match="min_attached_outputs"):
        parse_read_gpu_and_graphics_adapters_spec(
            {"kind": "read_gpu_and_graphics_adapters", "min_attached_outputs": True}
        )


def test_v74_execute_assertions_and_security_shields() -> None:
    sample_hw = {
        "adapter_count": 2,
        "hardware_gpu_count": 1,
        "software_adapter_count": 1,
        "hardware_gpu_present": True,
        "software_warp_only": False,
        "dxgi_capture_ready": True,
        "total_attached_outputs": 1,
        "primary_gpu_name": "NVIDIA GeForce RTX 2060",
        "primary_gpu_vendor": "nvidia",
        "primary_gpu_vram_mb": 5955.0,
        "primary_gpu_vram_gb": 5.82,
        "total_dedicated_vram_gb": 5.82,
        "adapters": [
            {
                "name": "NVIDIA GeForce RTX 2060",
                "vendor": "nvidia",
                "dedicated_vram_mb": 5955.0,
                "dedicated_vram_gb": 5.82,
                "shared_ram_mb": 16327.6,
                "shared_ram_gb": 15.94,
                "is_software_warp": False,
                "attached_output_count": 1,
                "is_primary": True,
            }
        ],
    }
    sample_warp_only = {
        "adapter_count": 1,
        "hardware_gpu_count": 0,
        "software_adapter_count": 1,
        "hardware_gpu_present": False,
        "software_warp_only": True,
        "dxgi_capture_ready": False,
        "total_attached_outputs": 0,
        "primary_gpu_name": "Microsoft Basic Render Driver",
        "primary_gpu_vendor": "microsoft_warp",
        "primary_gpu_vram_mb": 0.0,
        "primary_gpu_vram_gb": 0.0,
        "total_dedicated_vram_gb": 0.0,
        "adapters": [],
    }

    # 1. Passing assertions
    out_ok = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            parse_read_gpu_and_graphics_adapters_spec(
                {
                    "kind": "read_gpu_and_graphics_adapters",
                    "expect_hardware_gpu": True,
                    "expect_dxgi_capture_ready": True,
                    "expect_not_warp_only": True,
                    "expect_vendor": "nvidia",
                    "min_vram_gb": 4.0,
                    "min_attached_outputs": 1,
                }
            ),
            native_gpu_adapters_fn=lambda _inc: sample_hw,
        )
    )
    assert out_ok.ok and out_ok.status == "ok"
    pub = out_ok.to_public_dict()
    assert pub["dxgi_capture_ready"] is True
    assert pub["primary_gpu_vendor"] == "nvidia"

    # 2. Failing WARP-only / VRAM / vendor assertions
    out_warp = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            parse_read_gpu_and_graphics_adapters_spec(
                {"kind": "read_gpu_and_graphics_adapters", "expect_not_warp_only": True}
            ),
            native_gpu_adapters_fn=lambda _inc: sample_warp_only,
        )
    )
    assert not out_warp.ok and out_warp.status == "assertion_failed"
    assert out_warp.error_code == "software_warp_only_detected"

    out_vram = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            parse_read_gpu_and_graphics_adapters_spec(
                {"kind": "read_gpu_and_graphics_adapters", "min_vram_gb": 24.0}
            ),
            native_gpu_adapters_fn=lambda _inc: sample_hw,
        )
    )
    assert not out_vram.ok and out_vram.error_code == "gpu_vram_below_min"

    # 3. E-Stop blocks even read-only sentinel
    out_es = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            ReadGpuAndGraphicsAdaptersSpec(),
            is_emergency_stopped=lambda: True,
            native_gpu_adapters_fn=lambda _inc: sample_hw,
        )
    )
    assert not out_es.ok and out_es.blocked_by_emergency_stop
    assert out_es.status == "blocked_by_emergency_stop"

    # 4. Tier-3 password manager blocks
    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0):
            return SimpleNamespace(
                foreground=ForegroundWindowInfo(
                    hwnd=1, pid=2, process_name="keepass.exe", window_title="KeePass - Vault"
                ),
                elements=[],
            )

    out_t3 = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            ReadGpuAndGraphicsAdaptersSpec(),
            ipc=_FakeIpc(),
            gatekeeper=PreActionGatekeeper(SafetyConfig(strict_mode=False)),
            native_gpu_adapters_fn=lambda _inc: sample_hw,
        )
    )
    assert not out_t3.ok and out_t3.status == "denied" and out_t3.redacted is True

    # 5. Unavailable fallback
    out_un = asyncio.run(
        execute_read_gpu_and_graphics_adapters(
            ReadGpuAndGraphicsAdaptersSpec(),
            native_gpu_adapters_fn=lambda _inc: None,
        )
    )
    assert not out_un.ok and out_un.status == "unavailable"


def test_v74_playbook_linter_trace_and_native_zero_pii() -> None:
    pb = {
        "version": "1.0",
        "name": "dxgi_gpu_preflight",
        "actions": [
            {
                "kind": "read_gpu_and_graphics_adapters",
                "expect_hardware_gpu": True,
                "expect_dxgi_capture_ready": True,
            }
        ],
    }
    lint = validate_playbook_payload(pb)
    assert lint["ok"] is True
    assert lint["errors"] == []

    html = render_trace_html(
        "dxgi_gpu_preflight",
        {
            "ok": True,
            "status": "completed",
            "duration_ms": 1.2,
            "requested_count": 1,
            "executed_count": 1,
            "results": [
                {
                    "step": 1,
                    "ok": True,
                    "executed": True,
                    "action": {"kind": "read_gpu_and_graphics_adapters"},
                    "message": "dxgi_ready=True",
                    "gpu_adapters_result": {"ok": True, "elapsed_ms": 0.45},
                }
            ],
        },
    )
    assert "read_gpu_and_graphics_adapters" in html

    if sys.platform == "win32":
        from veripane_core_py.uia import read_win32_gpu_and_graphics_adapters

        raw = read_win32_gpu_and_graphics_adapters()
        assert isinstance(raw, dict)
        assert raw["adapter_count"] >= 1
        assert isinstance(raw["dxgi_capture_ready"], bool)
        txt = json.dumps(raw).lower()
        for forbidden in ("luid", "subsys", "device_id", "driver_path", "c:\\", "serial"):
            assert forbidden not in txt


def test_v74_fast_fg_progress_scroll_popup_sleep_consistency() -> None:
    if sys.platform != "win32":
        return
    from veripane_brain.window_manager import _default_win32_get_fg_hwnd
    from veripane_core_py.dpi import query_monitors
    from veripane_core_py.uia import (
        _enum_win32_progress_bars,
        _read_win32_scroll_info,
        query_popup_menu_elements,
        read_win32_sleep_and_display_timeouts,
    )

    fg = _default_win32_get_fg_hwnd()
    assert isinstance(fg, int) and fg > 0
    mon = query_monitors()[0]
    assert isinstance(_enum_win32_progress_bars(fg, mon), list)
    sc = _read_win32_scroll_info(fg, mon)
    assert sc is None or isinstance(sc, dict)
    assert isinstance(query_popup_menu_elements(mon), list)
    s1 = read_win32_sleep_and_display_timeouts()
    s2 = read_win32_sleep_and_display_timeouts()
    assert isinstance(s1, dict) and s1 == s2

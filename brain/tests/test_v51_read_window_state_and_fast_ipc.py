"""Unit tests for VeriPane v0.51.0 (Round 49 — 46 Zero-Coordinate Primitives!):
- 46th Zero-Coordinate Primitive: `kind: "read_window_state"` (read-only safe)
- Optimized Rust `pydantic_core` UIA serialization, zero-escape frame serialization & single-pass
  command parsing in `core_py/veripane_core_py/ipc.py` + monotonic request IDs in `ipc_client.py`
"""

from __future__ import annotations

import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadWindowStateSpec,
    execute_read_window_state,
    parse_read_window_state_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import CORE_EVENT_ADAPTER, ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms, render_trace_html
from veripane_core_py.ipc import _parse_brain_command, _serialize_frame_event, _serialize_uia_snapshot
from veripane_core_py.protocol import ForegroundWindowInfo as CoreFg, UiaElementInfo as CoreUia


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


def _sample_win_state(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "hwnd": 1001,
        "pid": 4242,
        "thread_id": 888,
        "process_name": "Notepad.exe",
        "exe_path": r"C:\Windows\System32\notepad.exe",
        "window_title": "Untitled - Notepad",
        "class_name": "Notepad",
        "window_state": "normal",
        "is_foreground": True,
        "is_visible": True,
        "is_enabled": True,
        "is_minimized": False,
        "is_maximized": False,
        "is_fullscreen": False,
        "is_hung": False,
        "is_topmost": False,
        "is_cloaked": False,
        "cloak_reason": "",
        "is_elevated": False,
        "working_set_mb": 42.5,
        "dpi": 96,
        "scale_pct": 100,
        "monitor_index": 0,
        "rect_px": [100, 100, 900, 700],
        "rect_norm": [39, 69, 352, 486],
        "dwm_rect_px": [107, 100, 893, 693],
        "dwm_rect_norm": [42, 69, 349, 481],
        "client_rect_px": [108, 132, 892, 692],
    }
    base.update(overrides)
    return base


class TestReadWindowStateParser:
    def test_defaults_and_all_fields(self) -> None:
        assert parse_read_window_state_spec({"kind": "read_window_state"}) == ReadWindowStateSpec()
        s = parse_read_window_state_spec(
            {
                "kind": "read_window_state",
                "hwnd": 12345,
                "process_name": " notepad.exe ",
                "title_contains": " Notepad ",
                "expect_not_hung": True,
                "expect_not_elevated": True,
                "expect_state": "Maximized",
                "expect_visible": True,
                "expect_enabled": True,
                "expect_not_cloaked": True,
            }
        )
        assert s.hwnd == 12345
        assert s.process_name == "notepad.exe"
        assert s.title_contains == "Notepad"
        assert s.expect_state == "maximized"
        assert s.expect_not_hung is True
        assert s.expect_not_elevated is True
        assert s.expect_not_cloaked is True

    def test_rejects_invalid_fields(self) -> None:
        with pytest.raises(ValueError, match="unexpected field"):
            parse_read_window_state_spec({"kind": "read_window_state", "foo": 1})
        with pytest.raises(ValueError, match="positive integer"):
            parse_read_window_state_spec({"kind": "read_window_state", "hwnd": 0})
        with pytest.raises(ValueError, match="must be one of"):
            parse_read_window_state_spec({"kind": "read_window_state", "expect_state": "floating"})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_window_state_spec({"kind": "read_window_state", "expect_not_hung": "yes"})
        with pytest.raises(ValueError, match="boolean required"):
            parse_read_window_state_spec({"kind": "read_window_state", "expect_enabled": 1})


class TestReadWindowStateExecution:
    def test_happy_path_and_all_assertions(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        ipc = _make_fake_ipc()

        out = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(
                    expect_not_hung=True,
                    expect_not_elevated=True,
                    expect_state="normal",
                    expect_visible=True,
                    expect_enabled=True,
                    expect_not_cloaked=True,
                ),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(),
            )
        )
        assert out.ok is True
        assert out.window_state == "normal"
        assert out.is_hung is False
        assert out.is_elevated is False
        assert out.dwm_rect_px == [107, 100, 893, 693]
        assert out.working_set_mb == 42.5

        # Hung window guard
        r_hung = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(expect_not_hung=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(is_hung=True),
            )
        )
        assert r_hung.ok is False and r_hung.error_code == "window_hung"

        # Elevated / UIPI guard
        r_elev = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(expect_not_elevated=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(is_elevated=True),
            )
        )
        assert r_elev.ok is False and r_elev.error_code == "window_elevated_uipi"

        # State mismatch
        r_st = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(expect_state="maximized"),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(window_state="normal"),
            )
        )
        assert r_st.ok is False and r_st.error_code == "window_state_mismatch"

        # Cloaked virtual desktop window
        r_clk = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(expect_not_cloaked=True),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(is_cloaked=True, cloak_reason="shell"),
            )
        )
        assert r_clk.ok is False and r_clk.error_code == "window_cloaked"

        # Secret inside window title gets redacted automatically
        tok = "sk" + "-" + "AbCdEf0123456789_012345"
        r_red = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(),
                ipc=ipc,
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(window_title=f"Notes {tok}"),
            )
        )
        assert r_red.ok is True and r_red.redacted is True and r_red.window_title == "[REDACTED]"

    def test_safety_estop_and_tier3_before_native_read(self) -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        called = {"n": 0}

        def _spy(_h: int, _m: Any) -> dict[str, Any]:
            called["n"] += 1
            return _sample_win_state()

        r_es = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(),
                ipc=_make_fake_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: True,
                native_window_state_fn=_spy,
            )
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True
        assert called["n"] == 0

        r_t3 = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(),
                ipc=_make_fake_ipc(proc="1password.exe", title="1Password"),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=_spy,
            )
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.redacted is True
        assert called["n"] == 0

        # Explicit HWND pointing to Tier-3 process is ALSO denied by second-chance guard!
        r_t3_hwnd = asyncio.run(
            execute_read_window_state(
                ReadWindowStateSpec(hwnd=99999),
                ipc=_make_fake_ipc(proc="notepad.exe", title="Notepad", hwnd=1001),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_window_state_fn=lambda _h, _m: _sample_win_state(
                    hwnd=99999, process_name="keepass.exe", window_title="KeePass"
                ),
            )
        )
        assert r_t3_hwnd.ok is False and r_t3_hwnd.status == "denied" and r_t3_hwnd.redacted is True


class TestWiringAndFastIpcParity:
    def test_schema_linter_trace_and_readonly_runtime(self) -> None:
        titles = {item.get("title") for item in _ACTION_ITEM_JSON_SCHEMA["oneOf"]}
        assert "ReadWindowStateAction" in titles

        lint_ok = validate_playbook_payload(
            {
                "name": "win_health",
                "actions": [{"kind": "read_window_state", "expect_not_hung": True, "expect_not_elevated": True}],
            }
        )
        assert lint_ok["ok"] is True

        step = {
            "step": 1,
            "action": {"kind": "read_window_state"},
            "ok": True,
            "tier": "tier0_read",
            "message": "ok",
            "window_state_result": {"elapsed_ms": 1.15, "window_state": "normal"},
        }
        assert _extract_step_duration_ms(step) == 1.15
        html_out = render_trace_html(
            "win_trace",
            {"ok": True, "duration_ms": 1.15, "results": [step]},
            live=True,
        )
        assert "read_window_state" in html_out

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
                        actions=[{"kind": "read_window_state", "expect_not_hung": True}],
                        verify_after=False,
                    )
                finally:
                    await rt.shutdown()

            res = asyncio.run(_run())
            assert res["ok"] is True
            ws = res["results"][0]["window_state_result"]
            assert ws["status"] == "ok" and ws["hwnd"] > 0

    def test_fast_ipc_serialization_and_single_pass_parse_parity(self) -> None:
        fg = CoreFg(hwnd=42, pid=99, process_name="notepad.exe", window_title='测试 "引号" 标题')
        els = [
            CoreUia(
                name="确定按钮",
                control_type="Button",
                automation_id="ok_btn",
                bbox_norm=(10, 20, 110, 60),
                bbox_px=(25, 28, 280, 86),
                is_enabled=True,
                value="v1",
                toggle_state="on",
            )
        ]
        raw_u = _serialize_uia_snapshot("req-7", fg, els)
        ev_u = CORE_EVENT_ADAPTER.validate_json(raw_u)
        assert ev_u.request_id == "req-7"
        assert ev_u.foreground.window_title == '测试 "引号" 标题'
        assert ev_u.elements[0].name == "确定按钮"

        pkt = SimpleNamespace(
            frame_id=9, timestamp_ms=1700000000000, backend="dxgi",
            physical_width=2560, physical_height=1440, encoded_width=1280, encoded_height=720,
            mime_type="image/jpeg", dirty_rect_count=2, dirty_ratio=0.05,
            capture_latency_ms=4.2, image_base64="YWJjMTIz",
        )
        ev_f = CORE_EVENT_ADAPTER.validate_json(_serialize_frame_event(pkt))
        assert ev_f.frame_id == 9 and ev_f.image_base64 == "YWJjMTIz"

        cmd = _parse_brain_command(json.dumps({"type": "ping", "request_id": "req-1"}))
        assert cmd.request_id == "req-1"

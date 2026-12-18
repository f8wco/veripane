"""Round 40 (v0.42.0) unit tests:
- 37th Zero-Coordinate Primitive: `read_status_bar` (COM UIA StatusBar 50017 + WinUI 3 bottom status strip)
- `core_py/veripane_core_py/dpi.py` bit-exact parity across all 4 coordinate transforms
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadStatusBarSpec,
    execute_read_status_bar,
    parse_read_status_bar_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_core_py.dpi import (
    norm_box_to_monitor_local_px,
    norm_to_physical,
    physical_to_norm,
    physical_to_virtual_absolute,
)
from veripane_core_py.protocol import MonitorInfo, VirtualDesktopInfo


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_secret() -> str:
    return "gh" + "o_" + ("M9n8B7v6C5" * 4)


def test_parse_read_status_bar_spec_validation() -> None:
    s0 = parse_read_status_bar_spec({"kind": "read_status_bar"})
    assert s0 == ReadStatusBarSpec(
        include_bottom_strip_fallback=True,
        max_segments=24,
        require_non_empty=False,
        expect_contains="",
    )

    s1 = parse_read_status_bar_spec(
        {
            "kind": "read_status_bar",
            "include_bottom_strip_fallback": False,
            "max_segments": 12,
            "require_non_empty": True,
            "expect_contains": "UTF-8",
        }
    )
    assert s1.include_bottom_strip_fallback is False
    assert s1.max_segments == 12
    assert s1.require_non_empty is True
    assert s1.expect_contains == "UTF-8"

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_status_bar_spec({"kind": "read_status_bar", "foo": 1})
    with pytest.raises(ValueError, match="integer in \\[1, 60\\]"):
        parse_read_status_bar_spec({"kind": "read_status_bar", "max_segments": 0})
    with pytest.raises(ValueError, match="string required"):
        parse_read_status_bar_spec({"kind": "read_status_bar", "expect_contains": 123})


def test_read_status_bar_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_hwnd: int, _mon: Any, _spec: ReadStatusBarSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"found": True, "segments": []}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt")
    out_es = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_status_bar_fn=_reader,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert called is False

    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="1password.exe", window_title="1Password")
    out_t3 = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_status_bar_fn=_reader,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False


def test_read_status_bar_segments_assertions_and_secret_redaction() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="notepad.exe", window_title="Notes.txt")
    sec = _syn_secret()

    def _reader(_hwnd: int, _mon: Any, _spec: ReadStatusBarSpec) -> dict[str, Any]:
        return {
            "found": True,
            "source_used": "com_uia_bottom_strip",
            "status_bar_name": "",
            "automation_id": "",
            "bbox_norm": [18, 418, 326, 441],
            "segments": [
                {"text": "行 1，列 27", "control_type": "Text", "automation_id": "ContentTextBlock", "bbox_norm": [24, 424, 52, 435]},
                {"text": "26 个字符", "control_type": "Text", "automation_id": "ContentTextBlock", "bbox_norm": [59, 424, 80, 435]},
                {"text": f"token={sec}", "control_type": "Text", "automation_id": "SecretSeg", "bbox_norm": [120, 424, 180, 435]},
                {"text": "Windows (CRLF)", "control_type": "Text", "automation_id": "ContentTextBlock", "bbox_norm": [211, 424, 246, 435]},
                {"text": "UTF-8", "control_type": "Text", "automation_id": "ContentTextBlock", "bbox_norm": [273, 424, 287, 435]},
            ],
        }

    out = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(require_non_empty=True, expect_contains="utf-8"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_status_bar_fn=_reader,
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    assert out.segment_count == 5
    assert "UTF-8" in out.texts
    assert "[REDACTED]" in out.texts
    assert sec not in out.joined_text
    assert out.redacted is True
    assert out.redacted_segments == 1

    # Failed assertion
    out_fail = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(expect_contains="SHIFT-JIS"),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_status_bar_fn=_reader,
        )
    )
    assert out_fail.ok is False
    assert out_fail.status == "assertion_failed"
    assert out_fail.error_code == "status_bar_assertion_failed"

    # Not found with/without require_non_empty
    out_nf_soft = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(require_non_empty=False),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_status_bar_fn=lambda _h, _m, _s: {"found": False, "segments": []},
        )
    )
    assert out_nf_soft.ok is True
    assert out_nf_soft.status == "not_found"

    out_nf_hard = asyncio.run(
        execute_read_status_bar(
            ReadStatusBarSpec(require_non_empty=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_status_bar_fn=lambda _h, _m, _s: {"found": False, "segments": []},
        )
    )
    assert out_nf_hard.ok is False
    assert out_nf_hard.status == "not_found"
    assert out_nf_hard.error_code == "status_bar_not_found"


def test_read_status_bar_mcp_linter_and_trace_integration() -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA.get("oneOf", [])]
    assert "ReadStatusBarAction" in titles

    pb = {"name": "Status bar lint", "actions": [{"kind": "read_status_bar", "expect_contains": "UTF-8"}]}
    lint = validate_playbook_payload(pb, strict=True)
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_status_bar"] == 1
    assert _extract_step_duration_ms({"status_bar_result": {"elapsed_ms": 5.2}}) == 5.2

    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    srv = create_mcp_server(rt)
    assert srv is not None
    tools = asyncio.run(srv.list_tools())
    assert len(tools) == 11


def test_fast_dpi_bit_exact_parity() -> None:
    def _ref_n2p(xn, yn, mon):
        return (
            mon.left + int(round((max(0, min(1000, xn)) / 1000.0) * max(0, mon.width - 1))),
            mon.top + int(round((max(0, min(1000, yn)) / 1000.0) * max(0, mon.height - 1))),
        )

    def _ref_p2n(px, py, mon):
        rx = max(0, min(max(0, mon.width - 1), px - mon.left))
        ry = max(0, min(max(0, mon.height - 1), py - mon.top))
        dx = max(1, mon.width - 1)
        dy = max(1, mon.height - 1)
        return (
            max(0, min(1000, int(round((rx / dx) * 1000.0)))),
            max(0, min(1000, int(round((ry / dy) * 1000.0)))),
        )

    def _ref_va(px, py, vd):
        rx = max(0, min(max(0, vd.width - 1), px - vd.left))
        ry = max(0, min(max(0, vd.height - 1), py - vd.top))
        dx = max(1, vd.width - 1)
        dy = max(1, vd.height - 1)
        return (
            max(0, min(65535, int(round((rx * 65535.0) / dx)))),
            max(0, min(65535, int(round((ry * 65535.0) / dy)))),
        )

    def _ref_box(box, mon):
        x1n, x2n = min(box[0], box[2]), max(box[0], box[2])
        y1n, y2n = min(box[1], box[3]), max(box[1], box[3])
        x1n, y1n = max(0, min(1000, x1n)), max(0, min(1000, y1n))
        x2n, y2n = max(0, min(1000, x2n)), max(0, min(1000, y2n))
        w, h = max(1, mon.width), max(1, mon.height)
        x1 = min(w - 1, int((x1n / 1000.0) * w))
        y1 = min(h - 1, int((y1n / 1000.0) * h))
        x2 = max(x1 + 1, min(w, int((x2n / 1000.0) * w + 0.999999)))
        y2 = max(y1 + 1, min(h, int((y2n / 1000.0) * h + 0.999999)))
        return (x1, y1, x2, y2)

    monitors = [
        MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96, is_primary=True),
        MonitorInfo(index=1, left=-1920, top=0, width=1920, height=1080, dpi_x=144, dpi_y=144, is_primary=False),
        MonitorInfo(index=2, left=0, top=0, width=1, height=1, dpi_x=96, dpi_y=96, is_primary=False),
    ]
    vdesk = VirtualDesktopInfo(left=-1920, top=0, width=4480, height=1440)

    for mon in monitors:
        for xn in (-50, 0, 1, 250, 500, 750, 999, 1000, 1200):
            for yn in (-10, 0, 333, 500, 1000, 1100):
                assert norm_to_physical(xn, yn, mon) == _ref_n2p(xn, yn, mon)
        for px in (mon.left - 100, mon.left, mon.left + 1, mon.left + mon.width // 2, mon.left + mon.width - 1, mon.left + mon.width + 50):
            for py in (mon.top - 50, mon.top, mon.top + mon.height // 3, mon.top + mon.height - 1, mon.top + mon.height + 50):
                assert physical_to_norm(px, py, mon) == _ref_p2n(px, py, mon)
        for box in ((0, 0, 1000, 1000), (800, 700, 200, 100), (-50, -50, 1050, 1050), (500, 500, 500, 500)):
            assert norm_box_to_monitor_local_px(box, mon) == _ref_box(box, mon)

    for px in (-2000, -1920, -100, 0, 1280, 2559, 3000):
        for py in (-10, 0, 720, 1439, 1600):
            assert physical_to_virtual_absolute(px, py, vdesk) == _ref_va(px, py, vdesk)

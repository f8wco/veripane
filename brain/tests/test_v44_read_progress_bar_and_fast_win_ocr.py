"""Round 42 (v0.44.0) unit tests:
- 39th Zero-Coordinate Primitive: `read_progress_bar` (COM UIA ProgressBar 50012 + RangeValuePattern 10003 + Win32 PBS_MARQUEE)
- `brain/veripane_brain/win_ocr.py` bit-exact single-pass CJK `normalize_ocr_text`, streaming `cluster_ocr_lines_to_boxes`, and slotted `OcrBox.to_dict()`.
"""

from __future__ import annotations

import asyncio
import re
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadProgressBarSpec,
    execute_read_progress_bar,
    parse_read_progress_bar_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.win_ocr import OcrBox, cluster_ocr_lines_to_boxes, normalize_ocr_text, ocr_boxes_to_uia_elements


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None) -> None:
        self.fg = fg
        self.hello = SimpleNamespace(monitor=None)
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def _syn_secret() -> str:
    return "gh" + "p_" + ("A1b2C3d4E5" * 4)


def test_parse_read_progress_bar_spec_validation() -> None:
    s0 = parse_read_progress_bar_spec({"kind": "read_progress_bar"})
    assert s0 == ReadProgressBarSpec(
        target="",
        match_mode="contains",
        max_items=16,
        require_found=False,
        expect_min_percent=None,
        expect_max_percent=None,
    )

    s1 = parse_read_progress_bar_spec(
        {
            "kind": "read_progress_bar",
            "target": "Download",
            "match_mode": "exact",
            "max_items": 8,
            "require_found": True,
            "expect_min_percent": 25.5,
            "expect_max_percent": 90,
        }
    )
    assert s1.target == "Download"
    assert s1.match_mode == "exact"
    assert s1.max_items == 8
    assert s1.require_found is True
    assert s1.expect_min_percent == 25.5
    assert s1.expect_max_percent == 90.0

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_progress_bar_spec({"kind": "read_progress_bar", "bad": 1})
    with pytest.raises(ValueError, match="integer in \\[1, 40\\]"):
        parse_read_progress_bar_spec({"kind": "read_progress_bar", "max_items": 0})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_progress_bar_spec({"kind": "read_progress_bar", "target": "[unclosed", "match_mode": "regex"})
    with pytest.raises(ValueError, match="number in \\[0, 100\\]"):
        parse_read_progress_bar_spec({"kind": "read_progress_bar", "expect_min_percent": 101})
    with pytest.raises(ValueError, match="expect_min_percent must be <= expect_max_percent"):
        parse_read_progress_bar_spec(
            {"kind": "read_progress_bar", "expect_min_percent": 80, "expect_max_percent": 20}
        )


def test_read_progress_bar_estop_and_tier3_hard_deny() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    called = False

    def _reader(_hwnd: int, _mon: Any, _spec: ReadProgressBarSpec) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"found": True, "items": []}

    fg_ok = ForegroundWindowInfo(hwnd=101, pid=10, process_name="explorer.exe", window_title="Copying 5 items")
    out_es = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_progress_bar_fn=_reader,
        )
    )
    assert out_es.ok is False
    assert out_es.status == "blocked_by_emergency_stop"
    assert called is False

    fg_t3 = ForegroundWindowInfo(hwnd=202, pid=20, process_name="keepass.exe", window_title="KeePass")
    out_t3 = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(),
            ipc=_FakeIpc(fg_t3),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=_reader,
        )
    )
    assert out_t3.ok is False
    assert out_t3.status == "denied"
    assert out_t3.redacted is True
    assert called is False


def test_read_progress_bar_items_filtering_assertions_and_redaction() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    fg_ok = ForegroundWindowInfo(hwnd=303, pid=30, process_name="installer.exe", window_title="Setup")
    sample_payload = {
        "found": True,
        "items": [
            {
                "name": f"Download {_syn_secret()}",
                "automation_id": "PbDownload",
                "control_type": "ProgressBar",
                "value": 73.0,
                "minimum": 0.0,
                "maximum": 100.0,
                "percent": 73.0,
                "value_text": "73%",
                "is_indeterminate": False,
                "is_enabled": True,
                "bbox_norm": [100, 200, 600, 230],
                "source": "com_uia_range_value",
            },
            {
                "name": "Verify Signature",
                "automation_id": "PbVerify",
                "control_type": "ProgressBar",
                "value": None,
                "minimum": 0.0,
                "maximum": 100.0,
                "percent": None,
                "value_text": "",
                "is_indeterminate": True,
                "is_enabled": True,
                "bbox_norm": [100, 260, 600, 290],
                "source": "win32_marquee",
            },
        ],
    }

    out_all = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(require_found=True, expect_min_percent=70.0, expect_max_percent=75.0),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=lambda _h, _m, _s: sample_payload,
        )
    )
    assert out_all.ok is True
    assert out_all.status == "ok"
    assert out_all.count == 2
    assert out_all.primary_percent == 73.0
    assert out_all.any_indeterminate is True
    assert out_all.redacted is True
    assert out_all.items[0]["name"] == "[REDACTED]"

    # Filter by automation_id + regex
    out_filt = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(target=r"pbverify", match_mode="regex", require_found=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=lambda _h, _m, _s: sample_payload,
        )
    )
    assert out_filt.ok is True
    assert out_filt.count == 1
    assert out_filt.primary_percent is None
    assert out_filt.any_indeterminate is True

    # Assertion failure on expect_min_percent
    out_low = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(expect_min_percent=80.0),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=lambda _h, _m, _s: sample_payload,
        )
    )
    assert out_low.ok is False
    assert out_low.status == "assertion_failed"
    assert out_low.error_code == "progress_bar_assertion_failed"

    # Soft not_found vs hard require_found
    out_soft = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(require_found=False),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=lambda _h, _m, _s: {"found": False, "items": []},
        )
    )
    assert out_soft.ok is True and out_soft.status == "not_found"

    out_hard = asyncio.run(
        execute_read_progress_bar(
            ReadProgressBarSpec(require_found=True),
            ipc=_FakeIpc(fg_ok),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_progress_bar_fn=lambda _h, _m, _s: {"found": False, "items": []},
        )
    )
    assert out_hard.ok is False and out_hard.error_code == "progress_bar_not_found"


def test_mcp_schema_11_tools_playbook_linter_and_trace_report() -> None:
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
    )
    srv = create_mcp_server(rt)
    tools = asyncio.run(srv.list_tools())
    assert len(tools) == 11
    kinds = {
        opt["properties"]["kind"]["const"]
        for opt in _ACTION_ITEM_JSON_SCHEMA["oneOf"]
        if isinstance(opt, dict) and "properties" in opt and "kind" in opt["properties"]
    }
    assert "read_progress_bar" in kinds

    lint = validate_playbook_payload(
        {
            "name": "Progress Bar Check",
            "actions": [
                {"kind": "read_progress_bar", "target": "Download", "require_found": True, "expect_min_percent": 50},
            ],
        },
        strict=True,
    )
    assert lint["ok"] is True
    assert lint["kind_counts"]["read_progress_bar"] == 1
    assert _extract_step_duration_ms({"progress_bar_result": {"elapsed_ms": 6.4}}) == 6.4


def test_fast_win_ocr_bit_exact_parity() -> None:
    cjk_rx = re.compile(r"(?<=[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef])\s+(?=[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef])")
    multi_rx = re.compile(r"\s+")

    def _ref_norm(text: str) -> str:
        s = (text or "").strip()
        if not s:
            return ""
        s = multi_rx.sub(" ", s)
        s = cjk_rx.sub("", s)
        s = cjk_rx.sub("", s)
        return s.strip()

    cases = [
        "",
        "   ",
        "UTF-8",
        "Save   Changes",
        "文 件 编 辑 查 看 帮 助",
        "保 存 更 改 到 桌 面",
        "第 1 页  共 12 页",
        "打 开 设 置 (Ctrl+,)",
        "  全\u3000角\t空\n格  测 试  ",
        "A 测 试 B",
        "标 点 ， 测 试 ！",
        "  Hello\t\nWorld  ",
    ]
    for c in cases:
        assert normalize_ocr_text(c) == _ref_norm(c), f"mismatch on {c!r}"

    # Out-of-order words + multi-cluster + slotted OcrBox.to_dict() + ocr_boxes_to_uia_elements
    lines = [
        {
            "line": "",
            "words": [
                {"t": "件", "x": 38, "y": 20, "w": 16, "h": 18},
                {"t": "文", "x": 20, "y": 20, "w": 16, "h": 18},
                {"t": "Save", "x": 220, "y": 20, "w": 42, "h": 18},
                {"t": "Now", "x": 270, "y": 20, "w": 36, "h": 18},
            ],
        }
    ]
    boxes = cluster_ocr_lines_to_boxes(lines, 1920, 1080)
    assert len(boxes) == 2
    assert isinstance(boxes[0], OcrBox)
    assert boxes[0].text == "文件"
    assert boxes[1].text == "Save Now"
    assert boxes[0].to_dict()["text"] == "文件"
    uia_els = ocr_boxes_to_uia_elements(boxes)
    assert len(uia_els) == 2 and uia_els[0].name == "文件" and uia_els[1].name == "Save Now"

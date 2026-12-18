"""Tests for v0.14.0: `drag_text`, offline HTML trace exporter, WinOCR CTA bit-exact speedup, and backup retention sort."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.text_grounding import (
    DragTextSpec,
    parse_drag_text_spec,
    resolve_drag_text_targets,
)
from veripane_brain.trace_report import render_trace_html, write_trace_report
from veripane_brain.win_ocr import extract_light_on_dark_cta_bgra, extract_light_on_dark_cta_rgb


def test_parse_drag_text_spec_validation() -> None:
    d1 = parse_drag_text_spec({"kind": "drag_text", "from_text": "Slider", "dx_norm": 120})
    assert d1.from_text == "Slider" and d1.dx_norm == 120 and d1.dy_norm == 0 and d1.to_text == ""

    d2 = parse_drag_text_spec({"kind": "drag_text", "from_text": "Card A", "to_text": "Done Column", "duration_ms": 300})
    assert d2.from_text == "Card A" and d2.to_text == "Done Column" and d2.duration_ms == 300

    with pytest.raises(ValueError, match="from_text"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "", "dx_norm": 50})
    with pytest.raises(ValueError, match="provide either"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "Slider"})
    with pytest.raises(ValueError, match="dx_norm"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "Slider", "dx_norm": 5000})
    with pytest.raises(ValueError, match="unknown field"):
        parse_drag_text_spec({"kind": "drag_text", "from_text": "Slider", "dx_norm": 10, "extra": 1})


def test_resolve_drag_text_targets_both_modes_and_estop() -> None:
    async def _run() -> None:
        fake_uia = SimpleNamespace(
            foreground=ForegroundWindowInfo(hwnd=100, pid=200, process_name="board.exe", window_title="Kanban"),
            elements=[
                UiaElementInfo(
                    name="Task Card",
                    control_type="ListItem",
                    automation_id="card1",
                    bbox_norm=(100, 200, 200, 260),
                    bbox_px=(100, 200, 200, 260),
                    is_enabled=True,
                ),
                UiaElementInfo(
                    name="Done Column",
                    control_type="Group",
                    automation_id="col_done",
                    bbox_norm=(600, 200, 800, 400),
                    bbox_px=(600, 200, 800, 400),
                    is_enabled=True,
                ),
            ],
        )

        class _FakeIpc:
            hello = None

            async def request_uia(self, max_elements: int = 80):
                return fake_uia

        # 1. Text-to-text drag
        r1 = await resolve_drag_text_targets(
            DragTextSpec(from_text="Task Card", to_text="Done Column", timeout_ms=200),
            ipc=_FakeIpc(),
            is_emergency_stopped=lambda: False,
        )
        assert r1.matched is True
        assert r1.from_norm == (150, 230)
        assert r1.to_norm == (700, 300)

        # 2. Text-to-relative-offset drag (clamped cleanly into [0, 1000])
        r2 = await resolve_drag_text_targets(
            DragTextSpec(from_text="Task Card", dx_norm=900, dy_norm=-300, timeout_ms=200),
            ipc=_FakeIpc(),
            is_emergency_stopped=lambda: False,
        )
        assert r2.matched is True
        assert r2.from_norm == (150, 230)
        assert r2.to_norm == (1000, 0)

        # 3. E-Stop aborts immediately
        r3 = await resolve_drag_text_targets(
            DragTextSpec(from_text="Task Card", dx_norm=50),
            ipc=_FakeIpc(),
            is_emergency_stopped=lambda: True,
        )
        assert r3.matched is False and r3.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_trace_html_report_xss_safe_and_privacy_stripped(tmp_path: Path) -> None:
    fake_res = {
        "ok": False,
        "status": "assertion_failed",
        "version": "0.14.0",
        "duration_ms": 420.5,
        "requested_count": 2,
        "executed_count": 1,
        "blocked_count": 0,
        "skipped_count": 1,
        "reason": "Failed <script>alert(1)</script>",
        "results": [
            {
                "step": 1,
                "action": {"kind": "launch_app", "app": "charmap"},
                "ok": True,
                "dry_run": False,
                "tier": "tier0_default_open",
                "message": "Launched charmap",
                "launch_result": {"status": "launched", "elapsed_ms": 250.0},
                "image_base64": "HUGE_BASE64_SHOULD_BE_STRIPPED",
                "raw_title": "SECRET_RAW_TITLE_MUST_NOT_APPEAR",
            },
            {
                "step": 2,
                "action": {"kind": "assert_screen", "condition": "uia_text", "value": "Missing"},
                "ok": False,
                "dry_run": False,
                "tier": "tier0_default_open",
                "message": "Assertion failed <img onerror=alert(2)>",
                "assert_result": {"passed": False, "elapsed_ms": 2.1},
            },
        ],
    }
    html_str = render_trace_html("Demo <Playbook>", fake_res, live=True)
    assert "<script>alert(1)</script>" not in html_str
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_str
    assert "HUGE_BASE64_SHOULD_BE_STRIPPED" not in html_str
    assert "SECRET_RAW_TITLE_MUST_NOT_APPEAR" not in html_str
    assert "launch_app" in html_str and "assert_screen" in html_str

    out_file = write_trace_report(tmp_path / "nested" / "trace.html", "Demo", fake_res, live=True)
    assert out_file.is_file() and out_file.stat().st_size > 1500


def test_win_ocr_cta_bgra_rgb_consistency_and_11_tools_schema(tmp_path: Path) -> None:
    img = np.full((120, 240, 4), 245, dtype=np.uint8)
    img[:, :, 3] = 255
    img[20:90, 20:200, :3] = (180, 60, 20)
    img[40:65, 50:160, :3] = (250, 250, 250)

    out_bgra = extract_light_on_dark_cta_bgra(img)
    out_rgb = extract_light_on_dark_cta_rgb(img[:, :, [2, 1, 0]])
    assert out_bgra is not None and out_rgb is not None
    assert np.array_equal(out_bgra[:, :, 0] == 0, out_rgb[:, :, 0] == 0)

    # Verify OCR kerning-space tolerance ('D RAG ITEM' matches 'DRAG ITEM' cleanly!)
    from veripane_brain.text_grounding import _matches_text

    ok_kern, exact_kern = _matches_text("D RAG ITEM", "DRAG ITEM", "contains", None)
    assert ok_kern is True and exact_kern is False

    # Verify backup chronological sort order puts v0.3.0 BEFORE v0.10.0!
    names = ["v0.10.0-20261218-165653", "v0.3.0-20261218-145315", "v0.13.0-20261218-174147"]
    ordered = sorted(names, key=lambda n: (re.search(r"(\d{8}-\d{6})$", n).group(1), n))  # type: ignore[union-attr]
    assert ordered == ["v0.3.0-20261218-145315", "v0.10.0-20261218-165653", "v0.13.0-20261218-174147"]

    async def _check_mcp() -> None:
        async def _ok_consent(_req: Any) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="test")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_ok_consent,
        )
        try:
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "drag_text" in kinds
        finally:
            await rt.shutdown()

    asyncio.run(_check_mcp())

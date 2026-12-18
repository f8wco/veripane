"""Round 35 (v0.37.0) tests: 32nd Zero-Coordinate Primitive `select_list_item` & Fast Vision Brain."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_invoke import (
    execute_select_list_item,
    parse_select_list_item_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.image_codec import encode_jpeg_bgra
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.vision_brain import (
    _extract_readonly_answer,
    _find_uia_button,
    detect_bright_canvas_box_norm_from_array,
    is_readonly_intent,
    measure_roi_ink_ratio,
)


def _fake_ipc(fg: ForegroundWindowInfo | None) -> Any:
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440))
        emergency_stop = False

        async def request_uia(self, max_elements: int = 80) -> Any:
            return snap

    return _FakeIpc()


def test_parse_select_list_item_spec_valid_and_invalid() -> None:
    s1 = parse_select_list_item_spec({"kind": "select_list_item", "target": "页面文件"})
    assert s1.target == "页面文件"
    assert s1.mode == "select"
    assert s1.scroll_into_view is True
    assert s1.verify_selected is True

    s2 = parse_select_list_item_spec(
        {
            "kind": "select_list_item",
            "control_type": "ListItem",
            "target": "Item\\s+\\d+",
            "match_mode": "regex",
            "mode": "add",
            "index": 2,
            "scroll_into_view": False,
        }
    )
    assert s2.mode == "add"
    assert s2.index == 2
    assert s2.compiled_regex is not None

    for bad in [
        {"kind": "select_list_item"},  # missing target/control_type/automation_id
        {"kind": "select_list_item", "target": "x", "mode": "toggle"},
        {"kind": "select_list_item", "target": "x", "scroll_into_view": "yes"},
        {"kind": "select_list_item", "target": "x", "verify_selected": 1},
        {"kind": "select_list_item", "target": "x", "index": -1},
        {"kind": "select_list_item", "target": "x", "unknown_flag": True},
    ]:
        with pytest.raises(ValueError):
            parse_select_list_item_spec(bad)


def test_execute_select_list_item_modes_verification_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    fg_safe = ForegroundWindowInfo(hwnd=5555, pid=200, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _fake_ipc(fg_safe)

    # 1. Select offscreen item -> auto scroll_into_view + verified selection
    def _mock_select(hwnd: int, mon: Any, spec: Any, *, dry_run: bool, pre_select_check: Any) -> dict[str, Any]:
        meta = {
            "matched_name": "页面文件",
            "control_type": "ListItem",
            "automation_id": "",
            "is_enabled": True,
            "before_selected": False,
            "after_selected": False if dry_run else (spec.mode != "remove"),
            "before_offscreen": True,
            "after_offscreen": True if dry_run else False,
            "scrolled_into_view": not dry_run and spec.scroll_into_view,
            "bbox_norm": [250, 290, 500, 310],
        }
        ok_c, msg_c = pre_select_check(meta)
        if not ok_c:
            return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": msg_c}
        if dry_run:
            return {**meta, "ok": True, "status": "dry_run", "changed": False, "cursor_moved": False}
        st = "selected" if spec.mode == "select" else ("added_to_selection" if spec.mode == "add" else "removed_from_selection")
        return {**meta, "ok": True, "status": st, "changed": True, "cursor_moved": False}

    spec_sel = parse_select_list_item_spec({"kind": "select_list_item", "target": "页面文件", "mode": "select"})
    out = asyncio.run(
        execute_select_list_item(
            spec_sel, ipc=ipc, gatekeeper=gk, session_id="", is_live=True, is_emergency_stopped=lambda: False, native_select_fn=_mock_select
        )
    )
    assert out.ok is True
    assert out.status == "selected"
    assert out.after_selected is True
    assert out.scrolled_into_view is True
    assert out.before_offscreen is True
    assert out.after_offscreen is False
    assert out.cursor_moved is False

    # 2. Dry-Run preview
    out_dry = asyncio.run(
        execute_select_list_item(
            spec_sel, ipc=ipc, gatekeeper=gk, session_id="", is_live=False, is_emergency_stopped=lambda: False, native_select_fn=_mock_select
        )
    )
    assert out_dry.ok is True and out_dry.status == "dry_run" and out_dry.changed is False

    # 3. Verification mismatch caught cleanly
    def _mock_unverified(hwnd: int, mon: Any, spec: Any, *, dry_run: bool, pre_select_check: Any) -> dict[str, Any]:
        meta = {"matched_name": "Row", "control_type": "ListItem", "automation_id": "", "is_enabled": True, "bbox_norm": [0, 0, 10, 10]}
        pre_select_check(meta)
        return {**meta, "ok": True, "status": "selected", "before_selected": False, "after_selected": False, "changed": False}

    out_mis = asyncio.run(
        execute_select_list_item(
            spec_sel, ipc=ipc, gatekeeper=gk, session_id="", is_live=True, is_emergency_stopped=lambda: False, native_select_fn=_mock_unverified
        )
    )
    assert out_mis.ok is False and out_mis.status == "selection_not_verified"

    # 4. EMERGENCY_STOP and Tier-3 foreground hard deny (never calls native selector!)
    called = False

    def _never(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    out_es = asyncio.run(
        execute_select_list_item(
            spec_sel, ipc=ipc, gatekeeper=gk, session_id="", is_live=True, is_emergency_stopped=lambda: True, native_select_fn=_never
        )
    )
    assert out_es.ok is False and out_es.blocked_by_emergency_stop is True and called is False

    fg_t3 = ForegroundWindowInfo(hwnd=999, pid=99, process_name="keepass.exe", window_title="KeePass")
    out_t3 = asyncio.run(
        execute_select_list_item(
            spec_sel, ipc=_fake_ipc(fg_t3), gatekeeper=gk, session_id="", is_live=True, is_emergency_stopped=lambda: False, native_select_fn=_never
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and called is False


def test_mcp_schema_read_only_guard_and_linter_for_select_list_item(tmp_path: Path) -> None:
    lint = validate_playbook_payload(
        {
            "name": "list_select_demo",
            "actions": [
                {"kind": "select_list_item", "target": "页面文件", "control_type": "ListItem", "mode": "select"},
                {"kind": "select_list_item", "target": "物理内存", "mode": "add"},
            ],
        }
    )
    assert lint["ok"] is True and lint["semantic_action_count"] == 2

    async def _check() -> None:
        async def _deny(_req: Any) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="ro")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.strict_mode = False
        cfg.safety.auto_prompt_one_time_auth = True
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=True,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_deny,
        )
        try:
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11  # Backward-compatible 11 MCP tool names
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            titles = {opt.get("title") for opt in perf.input_schema["properties"]["actions"]["items"]["oneOf"]}
            assert "SelectListItemAction" in titles

            # Revoke One-Time Auth -> read_only_mode blocks select_list_item!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "select_list_item", "target": "页面文件"}],
                verify_after=False,
            )
            assert res["ok"] is False and res["status"] == "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())


def test_fast_vision_brain_exact_canvas_ink_and_uia_helpers() -> None:
    img = np.full((720, 1280, 4), 40, dtype=np.uint8)
    img[:, :, 3] = 255
    img[180:630, 120:1160, :3] = 255
    img[280:460, 420:760, :3] = (20, 30, 220)
    b64 = base64.b64encode(encode_jpeg_bgra(img, quality=85)).decode("ascii")

    box = detect_bright_canvas_box_norm_from_array(img)
    assert box == (94, 250, 905, 872)
    ink = measure_roi_ink_ratio(b64, (100, 250, 900, 875))
    assert 0.12 <= ink <= 0.15

    assert is_readonly_intent("勾选「高级查看(V)」") is False
    assert is_readonly_intent("查看当前画布分辨率") is True

    els = [
        UiaElementInfo(name="矩形工具", control_type="Button", automation_id="a1", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="矩形", control_type="Button", automation_id="RectangleShape", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="2560 × 1440 像素", control_type="Text", automation_id="d1", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
    ]
    hits = _find_uia_button(els, ("rectangle", "矩形"))
    assert [h.name for h in hits] == ["矩形", "矩形工具"]
    assert _extract_readonly_answer("查看分辨率", els) == "2560 × 1440 像素"

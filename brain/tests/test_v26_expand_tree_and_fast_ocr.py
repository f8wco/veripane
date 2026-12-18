"""Unit & integration tests for VeriPane v0.26.0:
1. 21st Zero-Coordinate Primitive: `kind: "expand_tree"` (COM UIA ExpandCollapsePattern +
   SelectionItemPattern multi-level path traversal, idempotency, collapse, missing node,
   Tier-3/E-Stop/read-only guard, 11-tool schema, `veripane validate` integration).
2. Optimized single-pass `cluster_ocr_lines_to_boxes`, fast `normalize_ocr_text`, and O(1)
   spatial-band `_merge_ocr_passes` parity.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.tree_control import execute_expand_tree, parse_expand_tree_spec
from veripane_brain.win_ocr import OcrBox, _merge_ocr_passes, cluster_ocr_lines_to_boxes, normalize_ocr_text


class _FakeTreeIpc:
    def __init__(self, fg: ForegroundWindowInfo) -> None:
        self.fg = fg

    async def request_uia(self, max_elements: int = 100) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=[])


def test_parse_expand_tree_spec_validation() -> None:
    s1 = parse_expand_tree_spec({"kind": "expand_tree", "target": "硬件资源"})
    assert s1.path == ("硬件资源",) and s1.state == "expand" and s1.select_target is False

    s2 = parse_expand_tree_spec(
        {"kind": "expand_tree", "path": ["硬件资源", "内存"], "state": "select", "match_mode": "regex"}
    )
    assert s2.path == ("硬件资源", "内存") and s2.state == "select" and len(s2.compiled_regexes) == 2

    with pytest.raises(ValueError, match="either 'target' or 'path'"):
        parse_expand_tree_spec({"kind": "expand_tree"})
    with pytest.raises(ValueError, match="not both"):
        parse_expand_tree_spec({"kind": "expand_tree", "target": "A", "path": ["A"]})
    with pytest.raises(ValueError, match="1..6"):
        parse_expand_tree_spec({"kind": "expand_tree", "path": ["1", "2", "3", "4", "5", "6", "7"]})
    with pytest.raises(ValueError, match="unknown field"):
        parse_expand_tree_spec({"kind": "expand_tree", "target": "A", "bogus": 1})


def test_execute_expand_tree_multilevel_idempotent_collapse_and_missing_node() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=3333, pid=100, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _FakeTreeIpc(fg)

    # 1. Multi-level path expand + select
    out_sel = asyncio.run(
        execute_expand_tree(
            parse_expand_tree_spec({"kind": "expand_tree", "path": ["硬件资源", "内存"], "state": "select"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tree_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "selected",
                "method": "com_uia_tree",
                "traversed_path": ["硬件资源", "内存"],
                "target_name": "内存",
                "before_state": "leaf",
                "after_state": "leaf",
                "selected": True,
                "changed": True,
                "visible_node_count": 10,
            },
        )
    )
    assert out_sel.ok is True and out_sel.status == "selected" and out_sel.traversed_path == ["硬件资源", "内存"]

    # 2. Idempotent collapse
    out_idem = asyncio.run(
        execute_expand_tree(
            parse_expand_tree_spec({"kind": "expand_tree", "target": "硬件资源", "state": "collapse"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tree_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "already_in_state",
                "method": "com_uia_tree",
                "traversed_path": ["硬件资源"],
                "target_name": "硬件资源",
                "before_state": "collapsed",
                "after_state": "collapsed",
                "changed": False,
                "visible_node_count": 4,
            },
        )
    )
    assert out_idem.ok is True and out_idem.status == "already_in_state" and out_idem.changed is False

    # 3. Missing node
    out_miss = asyncio.run(
        execute_expand_tree(
            parse_expand_tree_spec({"kind": "expand_tree", "target": "不存在节点"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tree_fn=lambda *a, **kw: None,
        )
    )
    assert out_miss.ok is False and out_miss.status == "node_not_found"


def test_execute_expand_tree_safety_tier3_and_estop() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg_t3 = ForegroundWindowInfo(hwnd=99, pid=99, process_name="regedit.exe", window_title="注册表编辑器")
    ipc = _FakeTreeIpc(fg_t3)
    called = False

    def _never(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        return None

    r_t3 = asyncio.run(
        execute_expand_tree(
            parse_expand_tree_spec({"kind": "expand_tree", "target": "HKEY_LOCAL_MACHINE"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tree_fn=_never,
        )
    )
    assert r_t3.ok is False and r_t3.status == "denied" and called is False

    r_es = asyncio.run(
        execute_expand_tree(
            parse_expand_tree_spec({"kind": "expand_tree", "target": "硬件资源"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            native_tree_fn=_never,
        )
    )
    assert r_es.ok is False and r_es.status == "blocked_by_emergency_stop" and called is False


def test_mcp_runtime_expand_tree_schema_11_tools_linter_and_readonly_guard(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True

        runtime = VeriPanePluginRuntime(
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
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            assert "ExpandTreeAction" in schema_str and "expand_tree" in schema_str

            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_revoke")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "expand_tree", "target": "硬件资源"}]
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
            assert _extract_step_duration_ms({"tree_result": {"elapsed_ms": 31.2}}) == 31.2

            # Playbook linter validates expand_tree as 100% semantic!
            rep = validate_playbook_payload(
                {"name": "tree_pb", "actions": [{"kind": "expand_tree", "path": ["硬件资源", "内存"], "state": "select"}]},
                strict=True,
            )
            assert rep["ok"] is True and rep["semantic_ratio"] == 1.0
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_fast_win_ocr_clustering_and_spatial_merge_parity() -> None:
    assert normalize_ocr_text("  SingleWord ") == "SingleWord"
    assert normalize_ocr_text("Save   As  File") == "Save As File"
    assert normalize_ocr_text("操 作 系 统 名 称") == "操作系统名称"
    assert normalize_ocr_text("Windows  11  专 业 版") == "Windows 11 专业版"

    # Deliberately unsorted words on line 1 to verify out-of-order fallback sorting!
    lines = [
        {
            "words": [
                {"t": "Cancel", "x": 600, "y": 20, "w": 60, "h": 16},
                {"t": "Save", "x": 40, "y": 20, "w": 40, "h": 16},
                {"t": "As", "x": 86, "y": 20, "w": 22, "h": 16},
            ]
        },
        {
            "words": [
                {"t": "硬", "x": 40, "y": 60, "w": 16, "h": 16},
                {"t": "件", "x": 58, "y": 60, "w": 16, "h": 16},
                {"t": "资", "x": 76, "y": 60, "w": 16, "h": 16},
                {"t": "源", "x": 94, "y": 60, "w": 16, "h": 16},
            ]
        },
    ]
    boxes = cluster_ocr_lines_to_boxes(lines, 1000, 1000, max_boxes=20)
    assert [b.text for b in boxes] == ["Save As", "Cancel", "硬件资源"]
    assert boxes[0].bbox_px == (40, 20, 108, 36)

    # Spatial-band merge: overlapping secondary box dropped; non-overlapping dark-button box kept!
    img = np.full((200, 200, 4), 255, dtype=np.uint8)
    img[120:150, 120:170, :3] = [30, 30, 200]  # Dark blue CTA button
    p1 = [OcrBox("Save As", "Save As", (40, 20, 110, 40), (40, 20, 110, 40))]
    p2 = [
        OcrBox("Save As dup", "Save As dup", (45, 22, 105, 38), (45, 22, 105, 38)),
        OcrBox("Submit", "Submit", (600, 600, 850, 750), (120, 120, 170, 150)),
    ]
    merged = _merge_ocr_passes(p1, p2, img, (0, 0), max_boxes=10, is_bgra=True)
    assert [b.text for b in merged] == ["Save As", "Submit"]

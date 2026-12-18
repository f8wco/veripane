from __future__ import annotations

import asyncio
import dataclasses
import json
from dataclasses import dataclass, field
from typing import Any

import numpy as np
import pytest

from pathlib import Path
from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.menu_bar import (
    execute_invoke_menu_bar,
    normalize_menu_label,
    parse_menu_bar_spec,
)
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import (
    ActionResultEvent,
    ForegroundWindowInfo,
    HelloEvent,
    MonitorInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
)
from veripane_brain.som import build_som_elements, render_som_on_rgb
from veripane_brain.trace_report import _extract_step_duration_ms


@dataclass
class _FakeIpc:
    fg: ForegroundWindowInfo
    elements: list[UiaElementInfo] = field(default_factory=list)
    executed: list[Any] = field(default_factory=list)
    emergency_stop: bool = False
    hello: Any = field(
        default_factory=lambda: type(
            "_Hello",
            (),
            {"monitor": MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96)},
        )()
    )

    async def request_uia(self, max_elements: int = 100) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-uia", foreground=self.fg, elements=list(self.elements))

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        if self.emergency_stop:
            return ActionResultEvent(
                request_id="req-act",
                ok=False,
                dry_run=False,
                blocked_by_emergency_stop=True,
                message="blocked by E-STOP",
            )
        return ActionResultEvent(
            request_id="req-act", ok=True, dry_run=False, blocked_by_emergency_stop=False, message="ok"
        )


def test_normalize_menu_label_and_spec_validation() -> None:
    assert normalize_menu_label("文件(F)") == "文件"
    assert normalize_menu_label("查找(F)...\tCtrl+F") == "查找"
    assert normalize_menu_label("属性(&P)") == "属性"
    assert normalize_menu_label("&File") == "File"
    assert normalize_menu_label("Save &As...") == "Save As"
    assert normalize_menu_label("Search && Replace") == "Search & Replace"
    assert normalize_menu_label("导出…") == "导出"
    assert normalize_menu_label("") == ""

    spec = parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["编辑", "查找"]})
    assert spec.menu_path == ("编辑", "查找")
    assert spec.open_only is False
    assert spec.include_system_menu is False

    spec_alias = parse_menu_bar_spec({"kind": "invoke_menu_bar", "path": ["View", "Zoom"], "open_only": True})
    assert spec_alias.menu_path == ("View", "Zoom")
    assert spec_alias.open_only is True

    for bad in (
        {"kind": "invoke_menu_bar"},
        {"kind": "invoke_menu_bar", "menu_path": []},
        {"kind": "invoke_menu_bar", "menu_path": ["a", "b", "c", "d", "e", "f"]},
        {"kind": "invoke_menu_bar", "menu_path": ["File"], "path": ["Edit"]},
        {"kind": "invoke_menu_bar", "menu_path": ["File"], "unknown_x": 1},
        {"kind": "invoke_menu_bar", "menu_path": ["File"], "open_only": "yes"},
        {"kind": "invoke_menu_bar", "menu_path": ["["], "match_mode": "regex"},
    ):
        with pytest.raises(ValueError):
            parse_menu_bar_spec(bad)


def test_execute_invoke_menu_bar_live_cascade_disabled_and_safety() -> None:
    async def _run() -> None:
        fg = ForegroundWindowInfo(hwnd=4242, pid=999, process_name="msinfo32.exe", window_title="系统信息")
        top_menus = [
            UiaElementInfo(name="文件(F)", control_type="MenuItem", automation_id="", bbox_norm=(20, 50, 45, 70), bbox_px=(0, 0, 0, 0), is_enabled=True),
            UiaElementInfo(name="编辑(E)", control_type="MenuItem", automation_id="", bbox_norm=(45, 50, 70, 70), bbox_px=(0, 0, 0, 0), is_enabled=True),
            UiaElementInfo(name="查看(V)", control_type="MenuItem", automation_id="", bbox_norm=(70, 50, 95, 70), bbox_px=(0, 0, 0, 0), is_enabled=True),
        ]
        popup_items = [
            UiaElementInfo(name="复制(C)\tCtrl+C", control_type="MenuItem", automation_id="", bbox_norm=(45, 72, 140, 92), bbox_px=(0, 0, 0, 0), is_enabled=False),
            UiaElementInfo(name="查找(F)...\tCtrl+F", control_type="MenuItem", automation_id="", bbox_norm=(45, 94, 140, 114), bbox_px=(0, 0, 0, 0), is_enabled=True),
        ]

        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

        # 1. Happy path with mnemonic normalization ("编辑" -> "编辑(E)", "查找" -> "查找(F)...\tCtrl+F")
        ipc = _FakeIpc(fg=fg)
        out = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["编辑", "查找"], "match_mode": "exact"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            menu_bar_fn=lambda _h, _m, _inc: top_menus,
            popup_menu_fn=lambda _m, _h: popup_items,
        )
        assert out.ok is True
        assert out.status == "invoked"
        assert out.selected_path == ["编辑(E)", "查找(F)...\tCtrl+F"]
        assert out.available_top_menus == ["文件", "编辑", "查看"]
        assert len(ipc.executed) == 2 and ipc.executed[0].kind == "click" and ipc.executed[1].kind == "click"

        # 2. open_only=True hovers final leaf instead of clicking
        ipc_open = _FakeIpc(fg=fg)
        out_open = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["编辑", "查找"], "open_only": True}),
            ipc=ipc_open,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            menu_bar_fn=lambda _h, _m, _inc: top_menus,
            popup_menu_fn=lambda _m, _h: popup_items,
        )
        assert out_open.ok is True
        assert out_open.status == "opened"
        assert ipc_open.executed[0].kind == "click" and ipc_open.executed[1].kind == "move"

        # 3. Disabled submenu item -> menu_item_disabled + Esc dismissal
        ipc_dis = _FakeIpc(fg=fg)
        out_dis = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["编辑", "复制"]}),
            ipc=ipc_dis,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            menu_bar_fn=lambda _h, _m, _inc: top_menus,
            popup_menu_fn=lambda _m, _h: popup_items,
        )
        assert out_dis.ok is False
        assert out_dis.status == "menu_item_disabled"
        assert out_dis.dismissed is True
        assert any(getattr(a, "kind", "") == "hotkey" and getattr(a, "keys", []) == ["esc"] for a in ipc_dis.executed)

        # 4. Pre-audit Gatekeeper blocks dangerous menu item with ZERO clicks dispatched!
        ipc_blk = _FakeIpc(fg=fg)
        out_blk = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["文件", "永久删除"]}),
            ipc=ipc_blk,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            menu_bar_fn=lambda _h, _m, _inc: top_menus,
            popup_menu_fn=lambda _m, _h: popup_items,
        )
        assert out_blk.ok is False
        assert out_blk.status == "confirmation_required"
        assert len(ipc_blk.executed) == 0

        # 5. Tier-3 protected process (keepass.exe) denied with ZERO clicks
        ipc_t3 = _FakeIpc(fg=ForegroundWindowInfo(hwnd=77, pid=88, process_name="keepass.exe", window_title="KeePass"))
        out_t3 = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["File", "Open"]}),
            ipc=ipc_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            menu_bar_fn=lambda _h, _m, _inc: top_menus,
            popup_menu_fn=lambda _m, _h: popup_items,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert len(ipc_t3.executed) == 0

        # 6. EMERGENCY_STOP aborts immediately
        out_es = await execute_invoke_menu_bar(
            parse_menu_bar_spec({"kind": "invoke_menu_bar", "menu_path": ["查看"]}),
            ipc=ipc_blk,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
        assert out_es.ok is False
        assert out_es.status == "blocked_by_emergency_stop"
        assert out_es.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_mcp_schema_11_tools_readonly_guard_and_linter(tmp_path: Path) -> None:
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
            assert "InvokeMenuBarAction" in schema_str
            assert "invoke_menu_bar" in schema_str

            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_revoke")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "invoke_menu_bar", "menu_path": ["编辑", "查找"]}]
            )
            assert res_ro["ok"] is False
            assert res_ro["status"] == "read_only_mode"
            assert res_ro["dispatched_count"] == 0
            assert _extract_step_duration_ms({"menu_bar_result": {"elapsed_ms": 42.5}}) == 42.5
        finally:
            await runtime.shutdown()

    asyncio.run(_run())

    # Linter supports invoke_menu_bar & warns on dangerous menu item
    pb_safe = {
        "name": "menu_bar_test",
        "actions": [
            {"kind": "invoke_menu_bar", "menu_path": ["编辑", "查找"], "match_mode": "exact"},
        ],
    }
    rep_safe = validate_playbook_payload(pb_safe, strict=True)
    assert rep_safe["ok"] is True
    assert rep_safe["semantic_action_count"] == 1
    assert rep_safe["semantic_ratio"] == 1.0

    pb_warn = {
        "name": "menu_bar_danger",
        "actions": [
            {"kind": "invoke_menu_bar", "menu_path": ["文件", "永久删除"]},
        ],
    }
    rep_warn = validate_playbook_payload(pb_warn, strict=True)
    assert rep_warn["ok"] is False
    assert any(w["code"] == "tier2_dangerous_menu_item" for w in rep_warn["warnings"])


def test_fast_som_adaptive_dedup_ocr_bands_and_rgb_badges() -> None:
    # Includes >20 elements with identical empty label to exercise spatial-grid promotion (>16)
    uia_els: list[UiaElementInfo] = []
    for i in range(25):
        x1 = (i % 5) * 180 + 10
        y1 = (i // 5) * 180 + 10
        uia_els.append(
            UiaElementInfo(
                name="",
                control_type="Button",
                automation_id=f"btn_{i}",
                bbox_norm=(x1, y1, x1 + 60, y1 + 30),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            )
        )
    # Near-duplicate (<= 4 norm units apart) of btn_0 must be suppressed even after grid promotion
    uia_els.append(
        UiaElementInfo(
            name="",
            control_type="Button",
            automation_id="btn_dup",
            bbox_norm=(12, 12, 72, 42),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
    )
    # Named UIA button covering (500, 500)
    uia_els.append(
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="save_btn",
            bbox_norm=(480, 480, 540, 520),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
    )
    ocr_els = [
        # Covered by "Save" -> must be skipped by 32-band vertical index
        UiaElementInfo(name="Save", control_type="OcrText", automation_id="win_ocr", bbox_norm=(490, 490, 530, 510), bbox_px=(0, 0, 0, 0), is_enabled=True),
        # Uncovered -> must be fused
        UiaElementInfo(name="CanvasLabel", control_type="OcrText", automation_id="win_ocr", bbox_norm=(800, 800, 880, 830), bbox_px=(0, 0, 0, 0), is_enabled=True),
    ]

    marks = build_som_elements(uia_els, ocr_elements=ocr_els, foreground_hwnd=999, max_marks=60)
    assert len(marks) == 27  # 25 unnamed + 1 Save + 1 CanvasLabel (dup & covered OCR suppressed)
    save_marks = [m for m in marks if m.name == "Save"]
    assert len(save_marks) == 1 and save_marks[0].source == "com_uia"
    assert marks[-1].name == "CanvasLabel" and marks[-1].source == "win_ocr"
    # Direct to_dict matches dataclasses.asdict 100%
    assert save_marks[0].to_dict() == dataclasses.asdict(save_marks[0])

    # Pre-baked RGB badges render cleanly without error and modify pixels
    rgb = np.full((360, 640, 3), 245, dtype=np.uint8)
    annotated = render_som_on_rgb(rgb, marks)
    assert annotated.shape == rgb.shape
    assert annotated.dtype == np.uint8
    assert not np.array_equal(annotated, rgb)

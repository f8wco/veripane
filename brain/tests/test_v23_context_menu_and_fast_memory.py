"""Unit & integration tests for VeriPane v0.23.0:
1. 18th Zero-Coordinate Primitive: `kind: "context_menu"` (single & multi-level submenu, disabled item,
   Esc dismissal, Tier-3 & dangerous-item Gatekeeper blocking, E-Stop, 11-tool schema).
2. Fast O(1) `ActionMemoryStore` (`_goal_index`, flat serialization, atomic `os.replace` persist)
   and precomputed inlined `select_best_uia_match` parity.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.context_menu import execute_context_menu, parse_context_menu_spec
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.memory import ActionMemoryStore
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    MoveAction,
    UiaElementInfo,
)
from veripane_brain.text_grounding import ClickTextSpec, _matches_text, select_best_uia_match
from veripane_brain.trace_report import _extract_step_duration_ms


def _el(
    name: str,
    ctype: str,
    bbox: tuple[int, int, int, int],
    *,
    enabled: bool = True,
    aid: str = "",
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=ctype,
        automation_id=aid,
        bbox_norm=bbox,
        bbox_px=(0, 0, 100, 30),
        is_enabled=enabled,
    )


class _FakeMenuIpc:
    def __init__(self, fg: ForegroundWindowInfo, elements: list[UiaElementInfo]) -> None:
        self.fg = fg
        self.elements = elements
        self.hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=1920, height=1080))
        self.frames = SimpleNamespace(peek=lambda: None)
        self.executed: list[Any] = []

    async def request_uia(self, max_elements: int = 80) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=self.elements)

    async def execute_action(self, action: Any) -> Any:
        self.executed.append(action)
        return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, message="ok")


def test_parse_context_menu_spec_validation() -> None:
    s1 = parse_context_menu_spec({"kind": "context_menu", "target": "查找什么", "item": "粘贴"})
    assert s1.target == "查找什么"
    assert s1.menu_path == ("粘贴",)
    assert s1.dismiss_on_miss is True

    s2 = parse_context_menu_spec(
        {
            "kind": "context_menu",
            "menu_path": ["查看", "详细信息"],
            "submenu_delay_ms": 150,
            "match_mode": "regex",
        }
    )
    assert s2.target == ""
    assert s2.menu_path == ("查看", "详细信息")
    assert len(s2.menu_regexes) == 2 and s2.menu_regexes[0] is not None

    with pytest.raises(ValueError, match="either 'item' or 'menu_path'"):
        parse_context_menu_spec({"kind": "context_menu", "target": "Edit"})
    with pytest.raises(ValueError, match="not both"):
        parse_context_menu_spec({"kind": "context_menu", "item": "Copy", "menu_path": ["Copy"]})
    with pytest.raises(ValueError, match="1..5"):
        parse_context_menu_spec({"kind": "context_menu", "menu_path": ["A", "B", "C", "D", "E", "F"]})
    with pytest.raises(ValueError, match="unknown field"):
        parse_context_menu_spec({"kind": "context_menu", "item": "Copy", "bogus": 1})


def test_execute_context_menu_single_and_multilevel_submenu() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=101, pid=202, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _FakeMenuIpc(fg, [_el("查找什么(W):", "Edit", (340, 880, 590, 900))])

    # Simulate cascaded Z-order popups: level 1 shows parent menu; after MoveAction hover, level 2 submenu appears
    def _popup_fn(_mon: Any, _hwnd: int) -> list[UiaElementInfo]:
        if any(isinstance(a, MoveAction) for a in ipc.executed):
            return [
                _el("LRM 从左到右标记", "MenuItem", (570, 840, 680, 855)),
                _el("RLM 从右到左标记", "MenuItem", (570, 856, 680, 871)),
            ]
        return [
            _el("粘贴(P)", "MenuItem", (470, 750, 560, 765)),
            _el("插入 Unicode 控制字符(I)", "MenuItem", (470, 839, 560, 854)),
        ]

    spec = parse_context_menu_spec(
        {
            "kind": "context_menu",
            "target": "查找什么",
            "menu_path": ["插入 Unicode 控制字符", "LRM"],
            "submenu_delay_ms": 50,
        }
    )
    out = asyncio.run(
        execute_context_menu(
            spec,
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            popup_menu_fn=_popup_fn,
        )
    )
    assert out.ok is True
    assert out.status == "selected"
    assert out.selected_path == ["插入 Unicode 控制字符(I)", "LRM 从左到右标记"]
    assert out.menu_source_used == "popup_uia"
    # Executed: right-click target -> hover submenu parent -> left-click leaf item
    assert len(ipc.executed) == 3
    assert isinstance(ipc.executed[0], ClickAction) and ipc.executed[0].button == "right"
    assert isinstance(ipc.executed[1], MoveAction)
    assert isinstance(ipc.executed[2], ClickAction) and ipc.executed[2].button == "left"


def test_execute_context_menu_disabled_item_not_found_and_esc_dismiss() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=101, pid=202, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _FakeMenuIpc(fg, [_el("查找什么(W):", "Edit", (340, 880, 590, 900))])

    pop_items = [
        _el("撤消(U)", "MenuItem", (470, 700, 560, 715), enabled=False),
        _el("粘贴(P)", "MenuItem", (470, 750, 560, 765), enabled=True),
    ]

    # 1. Disabled menu item -> returns menu_item_disabled + auto-dismisses with Esc
    out_dis = asyncio.run(
        execute_context_menu(
            parse_context_menu_spec({"kind": "context_menu", "target": "查找什么", "item": "撤消"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            popup_menu_fn=lambda _m, _h: pop_items,
        )
    )
    assert out_dis.ok is False
    assert out_dis.status == "menu_item_disabled"
    assert out_dis.dismissed is True
    assert any(isinstance(a, HotkeyAction) and a.keys == ["esc"] for a in ipc.executed)

    # 2. Missing menu item -> returns menu_item_not_found + auto-dismisses with Esc
    ipc.executed.clear()
    out_miss = asyncio.run(
        execute_context_menu(
            parse_context_menu_spec(
                {"kind": "context_menu", "target": "查找什么", "item": "不存在项", "timeout_ms": 150}
            ),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            popup_menu_fn=lambda _m, _h: pop_items,
        )
    )
    assert out_miss.ok is False
    assert out_miss.status == "menu_item_not_found"
    assert out_miss.dismissed is True
    assert any(isinstance(a, HotkeyAction) and a.keys == ["esc"] for a in ipc.executed)


def test_execute_context_menu_safety_tier3_danger_delete_and_estop() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    # 1. Tier-3 password manager -> denied BEFORE right-clicking
    fg_t3 = ForegroundWindowInfo(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault")
    ipc_t3 = _FakeMenuIpc(fg_t3, [_el("Item", "ListItem", (100, 100, 300, 130))])
    r_t3 = asyncio.run(
        execute_context_menu(
            parse_context_menu_spec({"kind": "context_menu", "target": "Item", "item": "Copy"}),
            ipc=ipc_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_t3.ok is False
    assert r_t3.status == "denied"
    assert ipc_t3.executed == []

    # 2. Dangerous menu item ("永久删除") -> blocked with confirmation_required BEFORE opening menu!
    fg_ok = ForegroundWindowInfo(hwnd=101, pid=202, process_name="explorer.exe", window_title="Documents")
    ipc_ok = _FakeMenuIpc(fg_ok, [_el("report.docx", "ListItem", (100, 100, 300, 130))])
    r_del = asyncio.run(
        execute_context_menu(
            parse_context_menu_spec({"kind": "context_menu", "target": "report.docx", "item": "永久删除"}),
            ipc=ipc_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_del.ok is False
    assert r_del.status == "confirmation_required"
    assert ipc_ok.executed == []

    # 3. EMERGENCY_STOP -> blocked immediately
    r_es = asyncio.run(
        execute_context_menu(
            parse_context_menu_spec({"kind": "context_menu", "item": "复制"}),
            ipc=ipc_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
    )
    assert r_es.ok is False
    assert r_es.status == "blocked_by_emergency_stop"


def test_mcp_runtime_context_menu_schema_11_tools_and_readonly_guard(tmp_path: Path) -> None:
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
            assert "ContextMenuAction" in schema_str and "context_menu" in schema_str

            # After granting then revoking One-Time Auth (`revoked` -> read_only_mode),
            # write `context_menu` MUST be blocked at the One-Time Auth gate BEFORE dispatch!
            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_revoke")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "context_menu", "item": "复制"}]
            )
            assert res_ro["ok"] is False
            assert res_ro["dispatched_count"] == 0
            assert res_ro["executed_count"] == 0
            assert res_ro["blocked_count"] == 1
            assert res_ro["status"] == "read_only_mode"

            # Verify trace_report duration extraction works for context_menu_result
            assert _extract_step_duration_ms({"context_menu_result": {"elapsed_ms": 42.5}}) == 42.5
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_fast_memory_o1_index_atomic_save_and_text_grounding_parity(tmp_path: Path) -> None:
    mem_p = tmp_path / "mem.json"
    st = ActionMemoryStore(mem_p)
    for i in range(60):
        st.record_success(
            skill_key=f"k_{i}",
            app_name="notepad.exe",
            intent_kind="notepad_write",
            goal=f"  Write   Item {i}  To Notepad ",
            action_template=[{"kind": "wait", "ms": i}],
            latency_ms=100.0 + i,
        )
    # No leftover .tmp file after atomic os.replace
    assert mem_p.exists()
    assert not mem_p.with_suffix(".json.tmp").exists()

    # Reload from disk and verify O(1) lookup with messy whitespace & mixed case
    st2 = ActionMemoryStore(mem_p)
    hit = st2.lookup_by_goal("WRITE\titem   42  to\nNOTEPAD")
    assert hit is not None and hit.skill_key == "k_42"
    assert st2.lookup_by_goal("nonexistent goal") is None

    # Verify select_best_uia_match fast inlined path matches reference `_matches_text` across modes & OCR kerning
    els = [
        _el("Settings Option A", "Button", (10, 10, 100, 30), aid="Btn_A"),
        _el("D RAG ITEM", "Button", (10, 40, 100, 60), aid="Btn_Drag"),
        _el("Save As Document", "MenuItem", (10, 70, 140, 90), aid="Menu_SaveAs"),
        _el("Save As", "Text", (10, 100, 100, 120)),
    ]
    for spec in (
        ClickTextSpec(text="Save As", match_mode="contains"),
        ClickTextSpec(text="DRAG ITEM", match_mode="contains"),
        ClickTextSpec(text="Save As Document", match_mode="exact"),
        ClickTextSpec(text="Btn_A", match_mode="exact"),
    ):
        el, cnt = select_best_uia_match(els, spec)
        ref_hits = [
            e
            for e in els
            if _matches_text(e.name, spec.text, spec.match_mode, spec.compiled_regex)[0]
            or _matches_text(e.automation_id, spec.text, spec.match_mode, spec.compiled_regex)[0]
        ]
        assert cnt == len(ref_hits)
        assert el is not None

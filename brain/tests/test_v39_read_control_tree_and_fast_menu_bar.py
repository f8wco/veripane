"""Round 37 (v0.39.0) tests: 34th Zero-Coordinate Primitive `read_control_tree` & Fast Menu Bar."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    execute_read_control_tree,
    parse_read_control_tree_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.menu_bar import _match_menu_element, normalize_menu_label
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo


def _fake_ipc(fg: ForegroundWindowInfo | None) -> Any:
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        hello = SimpleNamespace(monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440))
        emergency_stop = False

        async def request_uia(self, max_elements: int = 80) -> Any:
            return snap

    return _FakeIpc()


def test_parse_read_control_tree_spec_valid_and_invalid() -> None:
    s1 = parse_read_control_tree_spec({"kind": "read_control_tree"})
    assert s1.max_depth == 4
    assert s1.max_nodes == 80
    assert s1.include_offscreen is False
    assert s1.interactive_only is False

    s2 = parse_read_control_tree_spec(
        {
            "kind": "read_control_tree",
            "max_depth": 6,
            "max_nodes": 120,
            "include_offscreen": True,
            "interactive_only": True,
            "root_control_type": "MenuBar",
            "root_target": "Application",
            "root_automation_id": "MenuBar",
        }
    )
    assert s2.max_depth == 6
    assert s2.max_nodes == 120
    assert s2.interactive_only is True
    assert s2.root_control_type == "MenuBar"

    for bad in [
        {"kind": "read_control_tree", "max_depth": 0},
        {"kind": "read_control_tree", "max_depth": 9},
        {"kind": "read_control_tree", "max_nodes": 0},
        {"kind": "read_control_tree", "max_nodes": 500},
        {"kind": "read_control_tree", "include_offscreen": "yes"},
        {"kind": "read_control_tree", "interactive_only": 1},
        {"kind": "read_control_tree", "root_control_type": 42},
        {"kind": "read_control_tree", "unknown": True},
    ]:
        with pytest.raises(ValueError):
            parse_read_control_tree_spec(bad)


def test_execute_read_control_tree_redaction_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig())
    fg_ok = ForegroundWindowInfo(hwnd=888, pid=55, process_name="msinfo32.exe", window_title="系统信息")
    ipc = _fake_ipc(fg_ok)

    syn_key = "sk-" + "Q1w2E3r4T5y6U7i8O9p0A1s2D3f4G5h6"

    def _mock_tree(_hwnd: int, _mon: Any, _spec: Any) -> dict[str, Any]:
        return {
            "found": True,
            "source_used": "com_uia_cached_tree",
            "node_count": 4,
            "max_depth_reached": 2,
            "truncated": False,
            "tree": {
                "control_type": "Window",
                "name": "系统信息",
                "automation_id": "",
                "bbox_norm": [0, 0, 1000, 1000],
                "is_enabled": True,
                "is_offscreen": False,
                "children": [
                    {
                        "control_type": "Pane",
                        "name": "Login",
                        "automation_id": "p1",
                        "bbox_norm": [10, 10, 500, 500],
                        "is_enabled": True,
                        "is_offscreen": False,
                        "children": [
                            {
                                "control_type": "PasswordBox",
                                "name": "Password",
                                "automation_id": "pwd",
                                "bbox_norm": [20, 20, 200, 50],
                                "is_enabled": True,
                                "is_offscreen": False,
                                "value": "plain_pw",
                                "password_control_detected": True,
                                "children": [],
                            },
                            {
                                "control_type": "Edit",
                                "name": "Token",
                                "automation_id": "tok",
                                "bbox_norm": [20, 60, 200, 90],
                                "is_enabled": True,
                                "is_offscreen": False,
                                "value": syn_key,
                                "children": [],
                            },
                        ],
                    }
                ],
            },
        }

    spec = parse_read_control_tree_spec({"kind": "read_control_tree", "max_depth": 3})
    out = asyncio.run(
        execute_read_control_tree(
            spec, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: False, native_tree_fn=_mock_tree
        )
    )
    assert out.ok is True
    assert out.status == "ok"
    assert out.node_count == 4
    assert out.max_depth_reached == 2
    assert out.redacted is True
    kids = out.tree["children"][0]["children"]
    assert kids[0]["value"] == "[REDACTED]"
    assert kids[1]["value"] == "[REDACTED]"
    assert syn_key not in str(out.to_public_dict())
    assert "plain_pw" not in str(out.to_public_dict())

    # Tier-3 foreground (KeePass) & EMERGENCY_STOP never call native walker!
    called = False

    def _never(*_a: Any, **_k: Any) -> dict[str, Any]:
        nonlocal called
        called = True
        return {}

    fg_t3 = ForegroundWindowInfo(hwnd=999, pid=99, process_name="keepass.exe", window_title="KeePass")
    out_t3 = asyncio.run(
        execute_read_control_tree(
            spec, ipc=_fake_ipc(fg_t3), gatekeeper=gk, is_emergency_stopped=lambda: False, native_tree_fn=_never
        )
    )
    assert out_t3.ok is False and out_t3.status == "denied" and out_t3.redacted is True and called is False

    out_es = asyncio.run(
        execute_read_control_tree(
            spec, ipc=ipc, gatekeeper=gk, is_emergency_stopped=lambda: True, native_tree_fn=_never
        )
    )
    assert out_es.ok is False and out_es.blocked_by_emergency_stop is True and called is False


def test_mcp_schema_read_only_allowed_and_linter_for_read_control_tree(tmp_path: Path) -> None:
    lint = validate_playbook_payload(
        {
            "name": "tree_inspect",
            "actions": [
                {"kind": "read_control_tree", "max_depth": 4, "max_nodes": 60, "interactive_only": True},
            ],
        }
    )
    assert lint["ok"] is True and lint["semantic_action_count"] == 1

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
            assert len(tools) == 11  # Backward-compatible 11 MCP tools
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            titles = {opt.get("title") for opt in perf.input_schema["properties"]["actions"]["items"]["oneOf"]}
            assert "ReadControlTreeAction" in titles

            # Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_control_tree!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro_allowed")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_control_tree", "max_depth": 2, "max_nodes": 20}],
                verify_after=False,
            )
            assert res.get("status") != "read_only_mode"
            assert res.get("error_code") != "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())


def test_fast_menu_bar_normalizer_and_matcher_exact_parity() -> None:
    assert normalize_menu_label("文件(F)") == "文件"
    assert normalize_menu_label("查找(F)...\tCtrl+F") == "查找"
    assert normalize_menu_label("属性(&P)") == "属性"
    assert normalize_menu_label("&File") == "File"
    assert normalize_menu_label("Save &As...") == "Save As"
    assert normalize_menu_label("Search && Replace") == "Search & Replace"
    assert normalize_menu_label("导出…") == "导出"

    els = [
        UiaElementInfo(name="文件(F)", control_type="MenuItem", automation_id="m1", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="查找(F)...\tCtrl+F", control_type="MenuItem", automation_id="m2", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
        UiaElementInfo(name="Save &As...", control_type="MenuItem", automation_id="m3", bbox_norm=(0, 0, 10, 10), bbox_px=(0, 0, 10, 10), is_enabled=True),
    ]
    assert _match_menu_element(els, "查找", "contains", None) == els[1]
    assert _match_menu_element(els, "Save As", "exact", None) == els[2]

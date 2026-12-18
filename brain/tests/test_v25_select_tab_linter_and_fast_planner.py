"""Unit & integration tests for VeriPane v0.25.0 (Milestone: 20 Zero-Coordinate Primitives):
1. 20th Zero-Coordinate Primitive: `kind: "select_tab"` (COM UIA SelectionItemPattern, idempotency,
   click fallback, Tier-3/E-Stop/read-only guard, 11-tool schema).
2. Offline Static Playbook Preflight Linter (`veripane validate`): validates all 20 primitives,
   unresolved `{{var}}`, hardcoded secrets, Tier-3 hard errors, Tier-2 warnings & `--strict`.
3. Optimized `nl_planner.parse_natural_goal` & 24bpp lossless `encode_png_rgb` parity.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.nl_planner import parse_natural_goal
from veripane_brain.playbook_linter import validate_playbook_file, validate_playbook_payload
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaElementInfo
from veripane_brain.setup_cli import main as cli_main
from veripane_brain.tab_control import execute_select_tab, parse_select_tab_spec
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_core_py.image_codec import decode_image_rgb, encode_png_rgb


def _tab_el(name: str, bbox: tuple[int, int, int, int], aid: str = "") -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type="TabItem",
        automation_id=aid,
        bbox_norm=bbox,
        bbox_px=(0, 0, 120, 32),
        is_enabled=True,
    )


class _FakeTabIpc:
    def __init__(self, fg: ForegroundWindowInfo, elements: list[UiaElementInfo]) -> None:
        self.fg = fg
        self.elements = elements
        self.executed: list[Any] = []

    async def request_uia(self, max_elements: int = 140) -> Any:
        return SimpleNamespace(foreground=self.fg, elements=self.elements)

    async def execute_action(self, action: Any) -> Any:
        self.executed.append(action)
        return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, message="ok")


def test_parse_select_tab_spec_validation() -> None:
    s1 = parse_select_tab_spec({"kind": "select_tab", "target": "Settings"})
    assert s1.target == "Settings" and s1.index == 0

    s2 = parse_select_tab_spec({"kind": "select_tab", "index": 2})
    assert s2.target == "" and s2.index == 2

    s3 = parse_select_tab_spec({"kind": "select_tab", "target": "Tab\\s*\\d+", "match_mode": "regex"})
    assert s3.compiled_regex is not None

    with pytest.raises(ValueError, match="provide 'target' or explicit 'index'"):
        parse_select_tab_spec({"kind": "select_tab"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_select_tab_spec({"kind": "select_tab", "index": 0, "bogus": True})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_select_tab_spec({"kind": "select_tab", "target": "[unclosed", "match_mode": "regex"})


def test_execute_select_tab_native_selection_item_idempotent_and_click_fallback() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg = ForegroundWindowInfo(hwnd=8888, pid=100, process_name="Notepad.exe", window_title="记事本")
    tabs = [
        _tab_el("notes.txt", (20, 10, 140, 35)),
        _tab_el("todo.txt", (150, 10, 270, 35)),
    ]
    ipc = _FakeTabIpc(fg, tabs)

    # 1. Native COM UIA SelectionItemPattern switch
    out_sel = asyncio.run(
        execute_select_tab(
            parse_select_tab_spec({"kind": "select_tab", "target": "todo.txt"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tab_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "selected",
                "method": "com_uia_selection_item",
                "tab_name": "todo.txt",
                "tab_index": 1,
                "tab_count": 2,
                "before_selected": False,
                "after_selected": True,
                "changed": True,
                "tabs": ["notes.txt", "todo.txt"],
            },
        )
    )
    assert out_sel.ok is True and out_sel.status == "selected" and out_sel.after_selected is True
    assert ipc.executed == []  # Zero clicks needed!

    # 2. Idempotent already_selected
    out_idem = asyncio.run(
        execute_select_tab(
            parse_select_tab_spec({"kind": "select_tab", "target": "todo.txt"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tab_fn=lambda hwnd, sp, dry_run=False: {
                "ok": True,
                "status": "already_selected",
                "method": "com_uia_selection_item",
                "tab_name": "todo.txt",
                "tab_index": 1,
                "tab_count": 2,
                "before_selected": True,
                "after_selected": True,
                "changed": False,
                "tabs": ["notes.txt", "todo.txt"],
            },
        )
    )
    assert out_idem.ok is True and out_idem.status == "already_selected" and out_idem.changed is False

    # 3. Click fallback when SelectionItemPattern is absent
    out_fb = asyncio.run(
        execute_select_tab(
            parse_select_tab_spec({"kind": "select_tab", "target": "todo.txt"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tab_fn=lambda *a, **kw: None,
        )
    )
    assert out_fb.ok is True and out_fb.method == "tab_click_fallback"
    assert len(ipc.executed) == 1 and isinstance(ipc.executed[0], ClickAction)
    assert ipc.executed[0].x == 210 and ipc.executed[0].y == 22


def test_execute_select_tab_safety_tier3_and_estop() -> None:
    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    auth = AuthorizationManager()
    auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg_t3 = ForegroundWindowInfo(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault")
    ipc = _FakeTabIpc(fg_t3, [_tab_el("Vault", (10, 10, 100, 30))])
    called = False

    def _never(*_a: Any, **_kw: Any) -> Any:
        nonlocal called
        called = True
        return None

    r_t3 = asyncio.run(
        execute_select_tab(
            parse_select_tab_spec({"kind": "select_tab", "target": "Vault"}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            native_tab_fn=_never,
        )
    )
    assert r_t3.ok is False and r_t3.status == "denied" and called is False

    r_es = asyncio.run(
        execute_select_tab(
            parse_select_tab_spec({"kind": "select_tab", "index": 0}),
            ipc=ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            native_tab_fn=_never,
        )
    )
    assert r_es.ok is False and r_es.status == "blocked_by_emergency_stop" and called is False


def test_mcp_runtime_select_tab_schema_11_tools_and_readonly_guard(tmp_path: Path) -> None:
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
            assert "SelectTabAction" in schema_str and "select_tab" in schema_str

            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_revoke")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "select_tab", "index": 0}]
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
            assert _extract_step_duration_ms({"tab_result": {"elapsed_ms": 22.7}}) == 22.7
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_playbook_linter_validates_20_primitives_secrets_vars_tier2_tier3_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Clean 100%-semantic playbook using newest primitives + {{var}} placeholders
    good_pb = {
        "name": "clean_semantic_flow",
        "vars": {"app": "notepad", "tab_idx": "0"},
        "actions": [
            {"kind": "launch_app", "app": "{{app}}"},
            {"kind": "select_tab", "index": 0},
            {"kind": "set_slider", "target": "缩放", "percent": 50},
            {"kind": "read_table", "source": "auto", "max_rows": 20},
            {"kind": "context_menu", "target": "编辑器", "item": "复制"},
            {"kind": "window_arrange", "process_name": "Notepad.exe", "layout": "snap_left"},
            {"kind": "clipboard_ops", "op": "read"},
            {"kind": "close_window", "process_name": "Notepad.exe", "allow_missing": True},
        ],
    }
    good_file = tmp_path / "good.json"
    good_file.write_text(json.dumps(good_pb, ensure_ascii=False), encoding="utf-8")

    rep_good = validate_playbook_file(good_file, strict=True)
    assert rep_good["ok"] is True
    assert rep_good["action_count"] == 8
    assert rep_good["semantic_ratio"] == 1.0
    assert rep_good["error_count"] == 0 and rep_good["warning_count"] == 0

    # CLI exit code 0 + valid JSON output
    rc_ok = cli_main(["validate", str(good_file), "--strict", "--json"])
    assert rc_ok == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True and cli_out["semantic_ratio"] == 1.0

    # 2. Risky playbook with unresolved var, synthetic hardcoded secret, Tier-3 app/path, and Tier-2 warnings
    fake_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    bad_pb = {
        "name": "bad_flow",
        "actions": [
            {"kind": "launch_app", "app": "regedit"},
            {"kind": "file_dialog", "path": r"C:\Users\Li\.ssh\id_ed25519", "mode": "save"},
            {"kind": "type_text", "text": fake_tok},
            {"kind": "click_text", "text": "{{missing_label}}"},
            {"kind": "context_menu", "item": "永久删除"},
            {"kind": "hotkey", "keys": ["shift", "delete"]},
        ],
    }
    rep_bad = validate_playbook_payload(bad_pb, strict=True)
    assert rep_bad["ok"] is False
    err_codes = {e["code"] for e in rep_bad["errors"]}
    warn_codes = {w["code"] for w in rep_bad["warnings"]}
    assert "unresolved_vars" in err_codes
    assert "hardcoded_secret" in err_codes
    assert "tier3_blocked_target" in err_codes
    assert "tier3_sensitive_path" in err_codes
    assert "tier2_dangerous_menu_item" in warn_codes
    assert "tier2_dangerous_hotkey" in warn_codes

    # 3. Warning-only playbook passes default mode, fails `--strict`!
    warn_only = {
        "name": "warn_only",
        "actions": [{"kind": "file_dialog", "path": r"C:\Temp\out.png", "mode": "save", "overwrite": True}],
    }
    assert validate_playbook_payload(warn_only, strict=False)["ok"] is True
    assert validate_playbook_payload(warn_only, strict=True)["ok"] is False


def test_fast_nl_planner_and_24bpp_png_exact_parity() -> None:
    goals = [
        (
            "在记事本写「三项验收」，在Edge搜「天气」，用计算器算 23+37 并读回结果",
            [("notepad_write", {"text": "三项验收"}), ("edge_search", {"query": "天气"}), ("calculator_eval", {"expr": "23+37"})],
        ),
        (
            "帮我记一下明早九点开会，顺便查一下明天北京天气，再算下 一百二十五 乘以 四 等于多少",
            [("notepad_write", {"text": "明早九点开会"}), ("edge_search", {"query": "明天北京天气"}), ("calculator_eval", {"expr": "125*4"})],
        ),
        (
            "先在技术本里记一句「测试通过」，再在流览器搜「DXGI截屏」，最后记算器算 三百减四十五",
            [("notepad_write", {"text": "测试通过"}), ("edge_search", {"query": "DXGI截屏"}), ("calculator_eval", {"expr": "300-45"})],
        ),
    ]
    for sentence, expected in goals:
        got = [(s.kind, s.params) for s in parse_natural_goal(sentence)]
        assert got == expected

    # Lossless 24bpp PNG encode/decode parity on both 4-byte aligned and odd unaligned dimensions!
    for h, w in ((128, 256), (111, 217)):
        img = np.zeros((h, w, 3), dtype=np.uint8)
        img[:, :, 0] = np.arange(w, dtype=np.uint8)[None, :] % 251
        img[:, :, 1] = np.arange(h, dtype=np.uint8)[:, None] % 241
        img[:, :, 2] = 173
        png_bytes = encode_png_rgb(img)
        assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
        dec = decode_image_rgb(png_bytes)
        assert np.array_equal(dec, img)

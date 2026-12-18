from __future__ import annotations

import asyncio
import time
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import (
    AckEvent,
    ActionResultEvent,
    ForegroundWindowInfo,
    HelloEvent,
    MonitorInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.window_manager import (
    WindowEntry,
    parse_launch_app_spec,
    resolve_launch_target,
)
from veripane_core_py.capture import compute_sampled_diff_ratio


class _FakeIpc:
    def __init__(self, *, live: bool = True) -> None:
        mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True)
        vd = VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=not live,
            dpi_aware=True,
            capture_backend="mock",
            monitor=mon,
            virtual_desktop=vd,
            emergency_stop=False,
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(
            request_id="u",
            foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="charmap.exe", window_title="字符映射表"),
            elements=[],
        )

    async def execute_action(self, action: Any) -> ActionResultEvent:
        return ActionResultEvent(
            request_id="a", ok=True, dry_run=bool(self.hello.dry_run), blocked_by_emergency_stop=False, message="ok"
        )


def test_parse_launch_app_spec_and_aliases() -> None:
    s = parse_launch_app_spec({"kind": "launch_app", "app": "charmap"})
    assert s.app == "charmap"
    assert s.reuse_existing is True
    assert s.focus is True
    assert s.wait_ms == 5000

    exe, match_p, gk_p = resolve_launch_target("计算器")
    assert exe == "calc.exe"
    assert match_p == "calculator"
    assert gk_p == "CalculatorApp.exe"

    with pytest.raises(ValueError, match="app"):
        parse_launch_app_spec({"kind": "launch_app", "app": "   "})
    with pytest.raises(ValueError, match="args"):
        parse_launch_app_spec({"kind": "launch_app", "app": "notepad", "args": [123]})
    with pytest.raises(ValueError, match="wait_ms"):
        parse_launch_app_spec({"kind": "launch_app", "app": "notepad", "wait_ms": 50})
    with pytest.raises(ValueError, match="unknown field"):
        parse_launch_app_spec({"kind": "launch_app", "app": "notepad", "shell": True})


def test_launch_app_lifecycle_and_4tier_security_gates(tmp_path) -> None:
    async def _run() -> None:
        spawned: list[tuple[str, tuple[str, ...]]] = []
        open_wins: list[WindowEntry] = []
        focused_hwnds: list[int] = []

        def _fake_spawn(exe: str, args: tuple[str, ...]) -> int:
            spawned.append((exe, args))
            # Simulate app window surfacing after spawn
            open_wins.append(
                WindowEntry(
                    hwnd=4040 + len(spawned),
                    pid=9000 + len(spawned),
                    process_name="charmap.exe" if "charmap" in exe.lower() else exe,
                    window_title="字符映射表",
                    bbox_norm=(50, 50, 400, 400),
                    is_minimized=False,
                    is_foreground=False,
                    raw_title="字符映射表",
                )
            )
            return 9000 + len(spawned)

        def _fake_list() -> list[WindowEntry]:
            return list(open_wins)

        def _fake_focus(hwnd: int) -> bool:
            focused_hwnds.append(hwnd)
            return True

        async def _approve(_req: Any) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="ok", dialog_shown=True)

        rt = VeriPanePluginRuntime(
            config=BrainConfig(),
            embedded_core=False,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            window_lister=_fake_list,
            window_focuser=_fake_focus,
            app_spawner=_fake_spawn,
            consent_handler=_approve,
        )
        ipc = _FakeIpc(live=True)
        rt._ipc = ipc

        # 1) Tier-3 Hard Deny: regedit.exe & 1password.exe MUST be denied (0 spawns!)
        for blocked_app in ("regedit.exe", "taskmgr.exe", "1password.exe"):
            res_t3 = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "launch_app", "app": blocked_app}], verify_after=False
            )
            assert res_t3["ok"] is False
            assert res_t3["status"] == "denied"
            assert res_t3["tier"] == "tier3_never_touch"
        assert len(spawned) == 0

        # 2) Tier-2 Confirmation: powershell.exe / cmd MUST require explicit confirmation (0 spawns!)
        for shell_app in ("powershell.exe", "cmd", "mshta.exe"):
            res_t2 = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "launch_app", "app": shell_app}], verify_after=False
            )
            assert res_t2["ok"] is False
            assert res_t2["status"] == "confirmation_required"
            assert res_t2["rule_id"] == "high_risk_launch_shell"
        assert len(spawned) == 0

        # 3) Tier-2 Dangerous args on benign binary MUST also require confirmation (0 spawns!)
        res_arg = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "notepad", "args": ["powershell -enc AAA"]}],
            verify_after=False,
        )
        assert res_arg["ok"] is False
        assert res_arg["status"] == "confirmation_required"
        assert len(spawned) == 0

        # 4) Tier-1 Guarded app (msedge.exe) WITHOUT session_id MUST be denied!
        res_t1 = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "edge"}], verify_after=False
        )
        assert res_t1["ok"] is False
        assert res_t1["status"] == "denied"
        assert res_t1["tier"] == "tier1_session_grant"
        assert len(spawned) == 0

        # 5) Benign app launch (charmap) spawns cleanly, waits for window, and focuses it!
        res_ok = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "charmap"}], verify_after=False
        )
        assert res_ok["ok"] is True
        assert res_ok["results"][0]["launch_result"]["status"] == "launched"
        assert len(spawned) == 1
        assert len(focused_hwnds) == 1

        # 6) Second call with reuse_existing=True reuses open window WITHOUT spawning a duplicate!
        res_reuse = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "charmap", "reuse_existing": True}], verify_after=False
        )
        assert res_reuse["ok"] is True
        assert res_reuse["results"][0]["launch_result"]["status"] == "reused_existing"
        assert len(spawned) == 1

        # 7) Safe Dry-Run passes security gates without spawning any process!
        ipc.hello.dry_run = True
        res_dry = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "notepad"}], verify_after=False
        )
        assert res_dry["ok"] is True
        assert res_dry["results"][0]["launch_result"]["status"] == "dry_run"
        assert len(spawned) == 1

        # 8) EMERGENCY_STOP blocks launch_app immediately!
        ipc.hello.dry_run = False
        ipc.emergency_stop = True
        res_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "launch_app", "app": "notepad"}], verify_after=False
        )
        assert res_es["ok"] is False
        assert res_es["status"] == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_uint8_sampled_diff_ratio_accuracy() -> None:
    a = np.zeros((160, 160, 4), dtype=np.uint8)
    b = a.copy()
    assert compute_sampled_diff_ratio(a, b) == 0.0
    # Change within channel_tol=6 -> still 0.0
    b[:, :, 0] = 6
    assert compute_sampled_diff_ratio(a, b, channel_tol=6) == 0.0
    # Wraparound boundary 0 vs 255 -> 1.0 (must NOT overflow uint8!)
    b[:, :, 2] = 255
    assert compute_sampled_diff_ratio(a, b, channel_tol=6) == 1.0
    # Half image changed -> ~0.5
    c = a.copy()
    c[:80, :, 1] = 20
    ratio = compute_sampled_diff_ratio(a, c, stride=8, channel_tol=6)
    assert 0.45 <= ratio <= 0.55


def test_mcp_schema_v11_keeps_11_tools_and_exposes_launch_app(tmp_path) -> None:
    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    mcp = create_mcp_server(rt)
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) == 11
    act_tool = next(t for t in tools if t.name == "desktop_perform_actions")
    schema_str = str(getattr(act_tool, "input_schema", None) or getattr(act_tool, "inputSchema", None))
    assert "launch_app" in schema_str

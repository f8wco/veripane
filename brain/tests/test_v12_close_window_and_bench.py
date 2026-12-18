"""Tests for v0.12.0 features: gatekeeper-protected `close_window`, capture 2D-gather parity, and bench v2."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.bench import _stats
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.window_manager import (
    CloseWindowSpec,
    WindowEntry,
    execute_close_window,
    parse_close_window_spec,
)
from veripane_core_py.capture import _DxgiDesktopDuplicator


def _make_win(
    hwnd: int = 1001,
    pid: int = 4242,
    process_name: str = "charmap.exe",
    title: str = "字符映射表",
    *,
    is_foreground: bool = True,
    blocked_tier3: bool = False,
    requires_session_tier1: bool = False,
) -> WindowEntry:
    return WindowEntry(
        hwnd=hwnd,
        pid=pid,
        process_name=process_name,
        window_title="[REDACTED Tier-3 Window]" if blocked_tier3 else title,
        bbox_norm=(100, 100, 500, 500),
        is_minimized=False,
        is_foreground=is_foreground,
        monitor_index=0,
        blocked_tier3=blocked_tier3,
        requires_session_tier1=requires_session_tier1,
        raw_title=title,
    )


def test_parse_close_window_spec_valid_and_invalid() -> None:
    s1 = parse_close_window_spec({"kind": "close_window", "process_name": "charmap.exe"})
    assert s1 == CloseWindowSpec(
        hwnd=None, process_name="charmap.exe", title_contains="", wait_ms=2000, allow_missing=False
    )

    s2 = parse_close_window_spec(
        {
            "kind": "close_window",
            "hwnd": 12345,
            "title_contains": "Notepad",
            "wait_ms": 500,
            "allow_missing": True,
        }
    )
    assert s2.hwnd == 12345
    assert s2.wait_ms == 500
    assert s2.allow_missing is True

    with pytest.raises(ValueError, match="at least one"):
        parse_close_window_spec({"kind": "close_window"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_close_window_spec({"kind": "close_window", "process_name": "notepad.exe", "force": True})
    with pytest.raises(ValueError, match="hwnd"):
        parse_close_window_spec({"kind": "close_window", "hwnd": True})
    with pytest.raises(ValueError, match="hwnd"):
        parse_close_window_spec({"kind": "close_window", "hwnd": 0})
    with pytest.raises(ValueError, match="wait_ms"):
        parse_close_window_spec({"kind": "close_window", "process_name": "notepad.exe", "wait_ms": 50})
    with pytest.raises(ValueError, match="allow_missing"):
        parse_close_window_spec({"kind": "close_window", "process_name": "notepad.exe", "allow_missing": "yes"})


def test_execute_close_window_lifecycle_and_safety() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        # 1. Live graceful close succeeds once is_alive flips False
        alive = {"1001": True}
        posted: list[int] = []

        def _close(h: int) -> bool:
            posted.append(h)
            alive[str(h)] = False
            return True

        out = await execute_close_window(
            CloseWindowSpec(process_name="charmap.exe", wait_ms=500),
            windows=[_make_win(hwnd=1001, process_name="charmap.exe")],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            close_fn=_close,
            is_alive_fn=lambda h: alive.get(str(h), False),
        )
        assert out.ok is True
        assert out.status == "closed"
        assert posted == [1001]

        # 2. Timeout when window refuses WM_CLOSE (e.g. unsaved-changes dialog)
        out_to = await execute_close_window(
            CloseWindowSpec(process_name="notepad.exe", wait_ms=150),
            windows=[_make_win(hwnd=1002, process_name="notepad.exe", title="*Untitled - Notepad")],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            close_fn=lambda _h: True,
            is_alive_fn=lambda _h: True,
        )
        assert out_to.ok is False
        assert out_to.status == "close_timeout"
        assert out_to.error_code == "close_window_timeout"

        # 3. Missing window: window_not_found vs allow_missing=True -> already_closed
        out_nf = await execute_close_window(
            CloseWindowSpec(process_name="charmap.exe", allow_missing=False),
            windows=[],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_nf.ok is False and out_nf.status == "window_not_found"

        out_am = await execute_close_window(
            CloseWindowSpec(process_name="charmap.exe", allow_missing=True),
            windows=[],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_am.ok is True and out_am.status == "already_closed"

        # 4. Tier-3 HARD DENY (both open AND missing with allow_missing=True!)
        called_t3: list[int] = []
        out_t3_open = await execute_close_window(
            CloseWindowSpec(process_name="1password.exe"),
            windows=[_make_win(hwnd=2001, process_name="1password.exe", title="1Password", blocked_tier3=True)],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            close_fn=lambda h: (called_t3.append(h) or True),
        )
        assert out_t3_open.ok is False
        assert out_t3_open.status == "denied"
        assert out_t3_open.tier == AuthTier.TIER_3_NEVER_TOUCH.value
        assert called_t3 == []

        out_t3_missing = await execute_close_window(
            CloseWindowSpec(process_name="1password.exe", allow_missing=True),
            windows=[],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_t3_missing.ok is False
        assert out_t3_missing.status == "denied"
        assert out_t3_missing.tier == AuthTier.TIER_3_NEVER_TOUCH.value

        # 5. Tier-1 guarded app (msedge.exe) denied without session_id, allowed with active session!
        edge_win = _make_win(hwnd=3001, process_name="msedge.exe", title="Bing", requires_session_tier1=True)
        out_edge_no_sess = await execute_close_window(
            CloseWindowSpec(process_name="msedge.exe"),
            windows=[edge_win],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            close_fn=lambda _h: True,
            is_alive_fn=lambda _h: False,
        )
        assert out_edge_no_sess.ok is False
        assert out_edge_no_sess.status == "denied"
        assert out_edge_no_sess.tier == AuthTier.TIER_1_SESSION_GRANT.value

        grant = auth.open_session(client_name="pytest", allowed_apps=["msedge.exe"], ttl_sec=60)
        out_edge_ok = await execute_close_window(
            CloseWindowSpec(process_name="msedge.exe"),
            windows=[edge_win],
            gatekeeper=gk,
            session_id=grant.session_id,
            is_live=True,
            is_emergency_stopped=lambda: False,
            close_fn=lambda _h: True,
            is_alive_fn=lambda _h: False,
        )
        assert out_edge_ok.ok is True and out_edge_ok.status == "closed"

        # 6. Safe Dry-Run never posts WM_CLOSE
        dry_calls: list[int] = []
        out_dry = await execute_close_window(
            CloseWindowSpec(process_name="charmap.exe"),
            windows=[_make_win(hwnd=1001, process_name="charmap.exe")],
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
            close_fn=lambda h: (dry_calls.append(h) or True),
        )
        assert out_dry.ok is True and out_dry.status == "dry_run" and dry_calls == []

        # 7. E-Stop blocks close_window immediately
        es_calls: list[int] = []
        out_es = await execute_close_window(
            CloseWindowSpec(process_name="charmap.exe"),
            windows=[_make_win(hwnd=1001, process_name="charmap.exe")],
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            close_fn=lambda h: (es_calls.append(h) or True),
        )
        assert out_es.ok is False
        assert out_es.status == "blocked_by_emergency_stop"
        assert out_es.blocked_by_emergency_stop is True
        assert es_calls == []

    asyncio.run(_run())


def test_mcp_runtime_launch_and_close_batch_and_11_tools(tmp_path: Path) -> None:
    async def _run() -> None:
        state: dict[str, Any] = {"open": False, "closed_hwnds": []}

        def _fake_list() -> list[WindowEntry]:
            if state["open"]:
                return [_make_win(hwnd=7788, pid=9900, process_name="charmap.exe", title="字符映射表")]
            return []

        def _fake_spawn(exe: str, args: tuple[str, ...]) -> int:
            state["open"] = True
            return 9900

        def _fake_close(hwnd: int) -> bool:
            state["closed_hwnds"].append(hwnd)
            state["open"] = False
            return True

        def _fake_alive(hwnd: int) -> bool:
            return bool(state["open"])

        async def _fake_consent(_req: Any) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="test")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=True,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_fake_consent,
            window_lister=_fake_list,
            window_focuser=lambda _h: True,
            window_closer=_fake_close,
            window_alive_fn=_fake_alive,
            app_spawner=_fake_spawn,
        )
        try:
            res = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "launch_app", "app": "charmap", "wait_ms": 1000},
                    {"kind": "close_window", "process_name": "charmap.exe", "wait_ms": 1000},
                    {"kind": "close_window", "process_name": "charmap.exe", "allow_missing": True},
                ],
                verify_after=False,
            )
            assert res["ok"] is True
            assert res["executed_count"] == 3
            assert res["results"][0]["launch_result"]["status"] == "launched"
            assert res["results"][1]["close_result"]["status"] == "closed"
            assert res["results"][2]["close_result"]["status"] == "already_closed"
            assert state["closed_hwnds"] == [7788]

            # Verify MCP tool surface stays strictly at 11 tools and exposes CloseWindowAction!
            server = create_mcp_server(rt)
            tools = await server.list_tools()
            names = [t.name for t in tools]
            assert len(names) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            one_of = perf.input_schema["properties"]["actions"]["items"]["oneOf"]
            kinds = {item["properties"]["kind"]["const"] for item in one_of if "kind" in item.get("properties", {})}
            assert "close_window" in kinds
            assert "launch_app" in kinds
        finally:
            await rt.shutdown()

    asyncio.run(_run())


def test_capture_2d_uint32_gather_bit_exact_and_bench_stats() -> None:
    rng = np.random.default_rng(123)
    src_u32 = rng.integers(0, 2**32 - 1, size=(1440, 3440), dtype=np.uint32)
    dupl = _DxgiDesktopDuplicator.__new__(_DxgiDesktopDuplicator)
    dupl._scale_idx_cache = {}

    t1 = dupl._get_scale_indices(3440, 1440, 1280)
    ys_col, xs, ew, eh = t1
    assert ys_col.ndim == 2 and ys_col.shape == (eh, 1)
    assert xs.ndim == 1 and xs.shape == (ew,)
    # Second lookup hits cache with exact object identity
    assert dupl._get_scale_indices(3440, 1440, 1280) is t1

    got = src_u32[ys_col, xs]
    ref = np.ascontiguousarray(src_u32[ys_col.ravel()][:, xs])
    assert got.flags.c_contiguous
    assert np.array_equal(got, ref)
    bgra = got.view(np.uint8).reshape((eh, ew, 4))
    assert bgra.shape == (536, 1280, 4)

    st = _stats([10.0, 20.0, 30.0, 40.0, 100.0])
    assert st["n"] == 5 and st["p50_ms"] == 30.0 and st["min_ms"] == 10.0 and st["max_ms"] == 100.0
    assert _stats([])["n"] == 0

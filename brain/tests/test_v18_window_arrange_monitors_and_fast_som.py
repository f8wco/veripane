"""Unit tests for v0.18.0: `window_arrange`, multi-monitor `work_area`, and uint32 BGRA fast SoM."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import UiaElementInfo
from veripane_brain.som import (
    SomElement,
    _render_som_inplace,
    build_som_elements,
)
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.window_manager import (
    WindowEntry,
    execute_window_arrange,
    parse_window_arrange_spec,
)
from veripane_core_py.dpi import query_monitors_detailed


def _make_win(
    *,
    hwnd: int = 1001,
    pid: int = 4242,
    process_name: str = "notepad.exe",
    title: str = "Untitled - Notepad",
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value,
) -> WindowEntry:
    return WindowEntry(
        hwnd=hwnd,
        pid=pid,
        process_name=process_name,
        window_title=title,
        bbox_norm=(50, 80, 450, 620),
        is_minimized=False,
        is_foreground=True,
        monitor_index=0,
        blocked_tier3=(tier == AuthTier.TIER_3_NEVER_TOUCH.value),
        requires_session_tier1=(tier == AuthTier.TIER_1_SESSION_GRANT.value),
        raw_title=title,
    )


def test_fast_uint32_bgra_som_bit_exact_parity() -> None:
    """Fast C-contiguous uint32 BGRA path must match both RGB and non-contiguous BGRA paths bit-for-bit."""
    rng = np.random.default_rng(42)
    for width, height in ((1280, 720), (640, 360), (500, 333)):
        base_rgb = rng.integers(0, 256, size=(height, width, 3), dtype=np.uint8)
        base_bgra = np.empty((height, width, 4), dtype=np.uint8)
        base_bgra[:, :, 0] = base_rgb[:, :, 2]
        base_bgra[:, :, 1] = base_rgb[:, :, 1]
        base_bgra[:, :, 2] = base_rgb[:, :, 0]
        base_bgra[:, :, 3] = 255

        # Mix single-digit, two-digit, edge-clipped, and >120 uncached IDs!
        elems = [
            SomElement(1, "A", "Button", "", (0, 0, 80, 50), (40, 25), True, True, 0, "com_uia"),
            SomElement(7, "B", "Edit", "", (950, 940, 1000, 1000), (975, 970), True, True, 0, "com_uia"),
            SomElement(42, "C", "CheckBox", "", (120, 150, 300, 240), (210, 195), True, True, 0, "com_uia"),
            SomElement(120, "D", "MenuItem", "", (500, 10, 620, 70), (560, 40), True, True, 0, "com_uia"),
            SomElement(125, "E", "ComboBox", "", (400, 400, 550, 480), (475, 440), True, True, 0, "win_ocr"),
        ]

        ref_rgb = base_rgb.copy()
        _render_som_inplace(ref_rgb, elems, is_bgra=False)

        fast_bgra = np.ascontiguousarray(base_bgra.copy())
        _render_som_inplace(fast_bgra, elems, is_bgra=True)
        fast_bgra_as_rgb = fast_bgra[:, :, 2::-1]
        assert np.array_equal(fast_bgra_as_rgb, ref_rgb), f"BGRA vs RGB mismatch at {width}x{height}"
        assert np.all(fast_bgra[:, :, 3] == 255)

        # Also verify non-contiguous BGRA slice fallback matches fast uint32 path bit-for-bit!
        padded = np.zeros((height, width + 1, 4), dtype=np.uint8)
        padded[:, :width, :] = base_bgra
        non_contig_bgra = padded[:, :width, :]
        assert not non_contig_bgra.flags.c_contiguous
        _render_som_inplace(non_contig_bgra, elems, is_bgra=True)
        assert np.array_equal(non_contig_bgra, fast_bgra), f"Non-contig BGRA mismatch at {width}x{height}"


# ---------------------------------------------------------------------------
# 1. parse_window_arrange_spec & execute_window_arrange tests
# ---------------------------------------------------------------------------


def test_parse_window_arrange_spec_validation() -> None:
    for layout in (
        "minimize",
        "maximize",
        "restore",
        "snap_left",
        "snap_right",
        "snap_top",
        "snap_bottom",
    ):
        spec = parse_window_arrange_spec(
            {"kind": "window_arrange", "layout": layout, "process_name": "notepad.exe"}
        )
        assert spec.layout == layout
        assert spec.process_name == "notepad.exe"

    mr = parse_window_arrange_spec(
        {
            "kind": "window_arrange",
            "layout": "move_resize",
            "hwnd": 4096,
            "monitor_index": 0,
            "rect_norm": [100, 120, 700, 820],
        }
    )
    assert mr.layout == "move_resize"
    assert mr.rect_norm == (100, 120, 700, 820)
    assert mr.monitor_index == 0

    with pytest.raises(ValueError, match="layout"):
        parse_window_arrange_spec({"kind": "window_arrange", "layout": "tile_magic", "process_name": "notepad.exe"})

    with pytest.raises(ValueError, match="provide at least one"):
        parse_window_arrange_spec({"kind": "window_arrange", "layout": "snap_left"})

    with pytest.raises(ValueError, match="rect_norm"):
        parse_window_arrange_spec({"kind": "window_arrange", "layout": "move_resize", "process_name": "notepad.exe"})

    with pytest.raises(ValueError, match="only valid when layout='move_resize'"):
        parse_window_arrange_spec(
            {
                "kind": "window_arrange",
                "layout": "snap_left",
                "process_name": "notepad.exe",
                "rect_norm": [0, 0, 500, 500],
            }
        )

    with pytest.raises(ValueError, match="exceed 20 norm units"):
        parse_window_arrange_spec(
            {
                "kind": "window_arrange",
                "layout": "move_resize",
                "process_name": "notepad.exe",
                "rect_norm": [100, 100, 110, 500],
            }
        )

    with pytest.raises(ValueError, match="unknown field"):
        parse_window_arrange_spec(
            {"kind": "window_arrange", "layout": "snap_left", "process_name": "notepad.exe", "bogus": 1}
        )


def test_execute_window_arrange_safety_and_live_dispatch() -> None:
    cfg = BrainConfig()
    auth = AuthorizationManager()
    auth.grant_one_time(scope="all", duration_mode="session", client_name="unit-test")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    wins = [
        _make_win(hwnd=101, process_name="notepad.exe", title="Doc - Notepad"),
        _make_win(hwnd=202, process_name="regedit.exe", title="Registry Editor", tier=AuthTier.TIER_3_NEVER_TOUCH.value),
        _make_win(hwnd=303, process_name="powershell.exe", title="Windows PowerShell", tier=AuthTier.TIER_2_CONFIRM_EACH.value),
    ]

    # 1. Dry-run succeeds without touching OS
    called: list[tuple[Any, ...]] = []

    def _fake_arrange(hwnd: int, layout: str, mon_idx: int | None, rect: Any):
        called.append((hwnd, layout, mon_idx, rect))
        return (True, (0, 0, 1280, 1392), mon_idx or 0)

    spec_np = parse_window_arrange_spec({"kind": "window_arrange", "layout": "snap_left", "process_name": "notepad.exe"})
    dry_res = asyncio.run(
        execute_window_arrange(
            spec_np,
            windows=wins,
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
            arrange_fn=_fake_arrange,
        )
    )
    assert dry_res.ok is True
    assert dry_res.status == "dry_run"
    assert called == []

    # 2. Live dispatch invokes arrange_fn and returns after_rect_px
    live_res = asyncio.run(
        execute_window_arrange(
            spec_np,
            windows=wins,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            arrange_fn=_fake_arrange,
        )
    )
    assert live_res.ok is True
    assert live_res.status == "arranged"
    assert live_res.after_rect_px == [0, 0, 1280, 1392]
    assert len(called) == 1

    # 3. Tier-3 hard deny (regedit.exe) never invokes arrange_fn
    spec_t3 = parse_window_arrange_spec({"kind": "window_arrange", "layout": "maximize", "process_name": "regedit.exe"})
    t3_res = asyncio.run(
        execute_window_arrange(
            spec_t3,
            windows=wins,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            arrange_fn=_fake_arrange,
        )
    )
    assert t3_res.ok is False
    assert t3_res.status == "denied"
    assert t3_res.tier == AuthTier.TIER_3_NEVER_TOUCH.value
    assert len(called) == 1

    # 4. E-Stop blocks before touching anything
    estop_res = asyncio.run(
        execute_window_arrange(
            spec_np,
            windows=wins,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            arrange_fn=_fake_arrange,
        )
    )
    assert estop_res.ok is False
    assert estop_res.status == "blocked_by_emergency_stop"
    assert estop_res.blocked_by_emergency_stop is True
    assert len(called) == 1

    # 5. Window not found
    spec_missing = parse_window_arrange_spec(
        {"kind": "window_arrange", "layout": "snap_right", "process_name": "nonexistent_app.exe"}
    )
    miss_res = asyncio.run(
        execute_window_arrange(
            spec_missing,
            windows=wins,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            arrange_fn=_fake_arrange,
        )
    )
    assert miss_res.ok is False
    assert miss_res.status == "window_not_found"


# ---------------------------------------------------------------------------
# 2. Full MCP runtime + schema + multi-monitor `screen_observe` integration
# ---------------------------------------------------------------------------


def test_mcp_runtime_window_arrange_monitors_and_11_tools(tmp_path: Path) -> None:
    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True

        async def _auto_approve(_req: Any) -> ConsentResult:
            return ConsentResult(
                approved=True,
                status="approved",
                reason="test",
                selected_scope="all",
                selected_duration="session",
            )

        arranged_calls: list[tuple[Any, ...]] = []

        def _fake_arranger(hwnd: int, layout: str, mon_idx: int | None, rect: Any):
            arranged_calls.append((hwnd, layout, mon_idx, rect))
            return (True, (0, 0, 1280, 1392), mon_idx or 0)

        runtime = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_auto_approve,
            window_lister=lambda: [_make_win(hwnd=777, process_name="notepad.exe", title="Notes - Notepad")],
            window_arranger=_fake_arranger,
        )
        try:
            # Verify 11 MCP tool names remain unchanged and schema includes WindowArrangeAction
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            names = {t.name for t in tools}
            assert len(names) == 11
            perf_tool = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf_tool, "input_schema", None) or getattr(perf_tool, "inputSchema", ""))
            assert "WindowArrangeAction" in schema_str
            assert "window_arrange" in schema_str

            # Verify screen_observe(include_windows=True) returns monitors with work_area
            obs = await runtime.tool_screen_observe(include_windows=True, max_uia=0, require_fresh=False)
            assert obs["ok"] is True
            assert obs["monitor_count"] >= 1
            assert isinstance(obs["monitors"], list)
            first_mon = obs["monitors"][0]
            assert len(first_mon["work_area"]) == 4
            assert first_mon["work_area"][2] > 0 and first_mon["work_area"][3] > 0

            # Verify desktop_perform_actions runs window_arrange cleanly (dry-run)
            res = await runtime.tool_desktop_perform_actions(
                actions=[
                    {
                        "kind": "window_arrange",
                        "layout": "snap_left",
                        "process_name": "notepad.exe",
                        "monitor_index": 0,
                    }
                ]
            )
            assert res["ok"] is True
            assert res["executed_count"] == 1
            step0 = res["results"][0]
            assert step0["arrange_result"]["status"] == "dry_run"
            assert step0["arrange_result"]["layout"] == "snap_left"
            assert _extract_step_duration_ms(step0) >= 0.0

            # Revoke One-Time Auth -> reverts to read_only -> window_arrange blocked!
            runtime.auth.revoke_one_time(reason="test_revoke")
            ro_res = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "window_arrange", "layout": "snap_right", "process_name": "notepad.exe"}]
            )
            assert ro_res["ok"] is False
            assert ro_res["status"] == "read_only_mode"
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_query_monitors_detailed_shape() -> None:
    mons = query_monitors_detailed()
    assert len(mons) >= 1
    assert mons[0]["index"] == 0
    assert mons[0]["width"] > 0 and mons[0]["height"] > 0
    wk = mons[0]["work_area"]
    assert len(wk) == 4
    assert wk[2] > 0 and wk[3] > 0
    assert wk[2] <= mons[0]["width"] and wk[3] <= mons[0]["height"]


# ---------------------------------------------------------------------------
# 3. Spatial hash dedup test (fast uint32 parity test is defined above)
# ---------------------------------------------------------------------------


def test_som_spatial_hash_dedup_suppresses_nearby_duplicates() -> None:
    uia_els = [
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="btnSave",
            bbox_norm=(100, 100, 180, 140),
            bbox_px=(100, 100, 180, 140),
            is_enabled=True,
        ),
        # Duplicate with same name within 4 norm units of center (140, 120) -> must be suppressed
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="btnSave2",
            bbox_norm=(102, 101, 182, 141),
            bbox_px=(102, 101, 182, 141),
            is_enabled=True,
        ),
        # Distinct button far away -> must be kept
        UiaElementInfo(
            name="Cancel",
            control_type="Button",
            automation_id="btnCancel",
            bbox_norm=(260, 100, 340, 140),
            bbox_px=(260, 100, 340, 140),
            is_enabled=True,
        ),
    ]
    marks = build_som_elements(uia_els, max_marks=20)
    names = [m.name for m in marks]
    assert names == ["Save", "Cancel"]

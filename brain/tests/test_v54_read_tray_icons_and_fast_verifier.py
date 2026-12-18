"""Unit tests for VeriPane v0.54.0 (Round 52):
- 49th Zero-Coordinate Semantic Primitive: `read_tray_icons` (read-only safe Windows taskbar/tray inspector)
- Accelerated `brain/veripane_brain/verifier.py` L2-cache-resident single-pass SIMD (`analyze_frame_change` + `PostActionVerifier`)
"""

from __future__ import annotations

import asyncio
import base64
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadTrayIconsSpec,
    execute_read_tray_icons,
    parse_read_tray_icons_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_brain.verifier import (
    ActionExpectation,
    PostActionVerifier,
    _decode_fast_native,
    analyze_frame_change,
)
from veripane_core_py.image_codec import encode_jpeg_rgb


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001, pid=2002, process_name="notepad.exe", window_title="Notes - Notepad"
        )
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=1920, height=1080),
            dry_run=True,
        )
        self.emergency_stop = False

    async def request_uia(self, max_elements: int = 0) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(
            request_id="req-v54",
            foreground=self._fg,
            elements=[],
        )


def test_parse_read_tray_icons_spec_validation() -> None:
    s0 = parse_read_tray_icons_spec({"kind": "read_tray_icons"})
    assert s0 == ReadTrayIconsSpec(
        category="",
        target="",
        match_mode="contains",
        include_taskbar_apps=False,
        include_overflow=True,
        max_items=60,
        require_found=False,
        expect_contains="",
        compiled_regex=None,
    )

    # category="taskbar_app" automatically enables include_taskbar_apps
    s1 = parse_read_tray_icons_spec(
        {
            "kind": "read_tray_icons",
            "category": "taskbar_app",
            "target": "Edge.*",
            "match_mode": "regex",
            "require_found": True,
            "expect_contains": "Edge",
            "max_items": 20,
        }
    )
    assert s1.category == "taskbar_app"
    assert s1.include_taskbar_apps is True
    assert s1.compiled_regex is not None
    assert s1.require_found is True
    assert s1.expect_contains == "Edge"

    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_tray_icons_spec({"kind": "read_tray_icons", "click_icon": True})

    with pytest.raises(ValueError, match="category"):
        parse_read_tray_icons_spec({"kind": "read_tray_icons", "category": "dock"})

    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_tray_icons_spec({"kind": "read_tray_icons", "target": "[unclosed", "match_mode": "regex"})

    with pytest.raises(ValueError, match="max_items"):
        parse_read_tray_icons_spec({"kind": "read_tray_icons", "max_items": 0})


def test_execute_read_tray_icons_filtering_redaction_and_assertions() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    fake_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    sample_raw: dict[str, Any] = {
        "tray_hwnd": 65824,
        "overflow_open": False,
        "count": 4,
        "items": [
            {
                "name": "Volume Speakers: 100%",
                "automation_id": "SystemTrayIcon",
                "control_type": "Button",
                "category": "system_tray",
                "in_overflow": False,
                "is_enabled": True,
                "bbox_norm": [950, 967, 965, 1000],
                "center_norm": [957, 983],
            },
            {
                "name": "Clock 05:30 2026/12/19",
                "automation_id": "SystemTrayIcon",
                "control_type": "Button",
                "category": "system_tray",
                "in_overflow": False,
                "is_enabled": True,
                "bbox_norm": [966, 967, 994, 1000],
                "center_norm": [980, 983],
            },
            {
                "name": "OneDrive - Personal",
                "automation_id": "NotifyItemIcon",
                "control_type": "Button",
                "category": "notify_app",
                "in_overflow": False,
                "is_enabled": True,
                "bbox_norm": [900, 967, 912, 1000],
                "center_norm": [906, 983],
            },
            {
                "name": f"DebugTool token={fake_secret}",
                "automation_id": "NotifyItemIcon",
                "control_type": "Button",
                "category": "notify_app",
                "in_overflow": False,
                "is_enabled": True,
                "bbox_norm": [888, 967, 900, 1000],
                "center_norm": [894, 983],
            },
        ],
    }

    async def _run() -> None:
        # 1. All items + secret scrubbing
        out_all = await execute_read_tray_icons(
            ReadTrayIconsSpec(expect_contains="speakers"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tray_icons_fn=lambda _m, _s: sample_raw,
        )
        assert out_all.ok is True
        assert out_all.count == 4
        assert out_all.redacted is True
        assert out_all.items[3]["name"] == "[REDACTED]"
        assert fake_secret not in str(out_all.to_public_dict())

        # 2. Category + target filter
        out_sys = await execute_read_tray_icons(
            ReadTrayIconsSpec(category="system_tray", target="Clock", require_found=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tray_icons_fn=lambda _m, _s: sample_raw,
        )
        assert out_sys.ok is True
        assert out_sys.count == 1
        assert out_sys.items[0]["center_norm"] == [980, 983]

        # 3. require_found failure
        miss = await execute_read_tray_icons(
            ReadTrayIconsSpec(target="NonExistentApp", require_found=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tray_icons_fn=lambda _m, _s: sample_raw,
        )
        assert miss.ok is False and miss.error_code == "tray_icon_not_found"

        # 4. expect_contains assertion failure
        bad_exp = await execute_read_tray_icons(
            ReadTrayIconsSpec(category="system_tray", expect_contains="Bluetooth"),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tray_icons_fn=lambda _m, _s: sample_raw,
        )
        assert bad_exp.ok is False and bad_exp.error_code == "tray_icon_assertion_failed"

        # 5. Tier-3 foreground & EMERGENCY_STOP
        estop = await execute_read_tray_icons(
            ReadTrayIconsSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never(_m: Any, _s: ReadTrayIconsSpec) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="KeePass.exe", window_title="KeePass")
        denied = await execute_read_tray_icons(
            ReadTrayIconsSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_tray_icons_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_linter_trace_and_readonly_mode_for_read_tray_icons(tmp_path: Path) -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadTrayIconsAction" in titles
    assert "tray_icons_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v54-tray-check",
            "actions": [
                {
                    "kind": "read_tray_icons",
                    "category": "system_tray",
                    "require_found": True,
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    cfg = BrainConfig()
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = False
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    runtime._ipc = _FakeIpc()  # type: ignore[assignment]

    async def _run() -> None:
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_tray_icons", "category": "system_tray"}],
            verify_after=False,
        )
        assert res.get("status") != "read_only_mode"
        if sys.platform == "win32":
            ti = (res["results"][0]).get("tray_icons_result") or {}
            assert ti.get("status") in ("ok", "unavailable")
            if ti.get("status") == "ok":
                assert res.get("ok") is True
                assert isinstance(ti.get("items"), list)

    asyncio.run(_run())


def test_fast_l2_verifier_exact_parity_with_3ch_reference() -> None:
    """Proves L2-cache-resident uint32 BGRA verifier matches 3-channel RGB reference exactly."""
    h, w = 360, 640
    b_img = np.full((h, w, 3), 245, dtype=np.uint8)
    b_img[:60, :] = (220, 225, 232)
    b_img[80:330, 60:580] = (255, 255, 255)

    a_small = b_img.copy()
    a_small[140:170, 200:250] = (30, 110, 210)  # localized change

    a_flood = b_img.copy()
    a_flood[80:330, 60:580] = (25, 130, 215)  # dense flood-fill leak!

    b_b64 = base64.b64encode(encode_jpeg_rgb(b_img, quality=80)).decode("ascii")
    as_b64 = base64.b64encode(encode_jpeg_rgb(a_small, quality=80)).decode("ascii")
    af_b64 = base64.b64encode(encode_jpeg_rgb(a_flood, quality=80)).decode("ascii")

    b_nat = _decode_fast_native(b_b64)
    as_nat = _decode_fast_native(as_b64)
    af_nat = _decode_fast_native(af_b64)

    # Compare BGRA L2-fast path vs 3-channel RGB fallback on identical decoded pixel values
    for a_b64, a_nat in ((as_b64, as_nat), (af_b64, af_nat), (b_b64, b_nat)):
        m_u32 = analyze_frame_change(b_b64, a_b64, _before_arr=b_nat, _after_arr=a_nat)
        m_rgb = analyze_frame_change(
            b_b64,
            a_b64,
            _before_arr=np.ascontiguousarray(b_nat[:, :, :3]),
            _after_arr=np.ascontiguousarray(a_nat[:, :, :3]),
        )
        assert m_u32 == m_rgb

    # Confirm PostActionVerifier still catches flood-fill leak cleanly!
    fg = ForegroundWindowInfo(hwnd=1, pid=2, process_name="mspaint.exe", window_title="Paint")
    ver = PostActionVerifier(ActionExpectation())
    rep_ok = ver.verify(
        action=ClickAction(x=350, y=420),
        before_fg=fg,
        after_fg=fg,
        before_frame_b64=b_b64,
        after_frame_b64=as_b64,
    )
    assert rep_ok.ok is True
    rep_leak = ver.verify(
        action=ClickAction(x=350, y=420),
        before_fg=fg,
        after_fg=fg,
        before_frame_b64=b_b64,
        after_frame_b64=af_b64,
    )
    assert rep_leak.ok is False
    assert rep_leak.deviation_kind == "canvas_flood_leak"

"""Tests for VeriPane v0.60.0 (Round 58 — 55 Zero-Coordinate Primitives!):
- 55th Zero-Coordinate Primitive: `read_input_devices` (read-only safe, zero VID/PID/serial/device-path exposure)
- Accelerated `table_reader.py` (`_finalize_table` 1.86x, `cluster_elements_into_table` 1.20x-1.22x, exact secret & jitter parity)
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.control_state import (  # noqa: E402
    ReadInputDevicesSpec,
    execute_read_input_devices,
    parse_read_input_devices_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo, UiaSnapshotEvent  # noqa: E402
from veripane_brain.table_reader import _finalize_table, cluster_elements_into_table  # noqa: E402
from veripane_brain.trace_report import _STEP_DURATION_KEYS  # noqa: E402


class _FakeIpc:
    def __init__(self, fg: ForegroundWindowInfo | None = None) -> None:
        self.emergency_stop = False
        self.hello = SimpleNamespace(
            monitor=SimpleNamespace(left=0, top=0, width=2560, height=1440),
            dry_run=True,
        )
        self._fg = fg or ForegroundWindowInfo(
            hwnd=1001,
            pid=4242,
            process_name="notepad.exe",
            window_title="Untitled - Notepad",
        )

    async def request_uia(self, max_elements: int = 60) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-v60", foreground=self._fg, elements=[])


def test_parse_read_input_devices_spec_validation() -> None:
    s0 = parse_read_input_devices_spec({"kind": "read_input_devices"})
    assert s0 == ReadInputDevicesSpec()

    s1 = parse_read_input_devices_spec(
        {
            "kind": "read_input_devices",
            "expect_mouse_present": True,
            "expect_mouse_swapped": False,
            "expect_touch_supported": False,
            "expect_min_keyboards": 1,
            "expect_min_mice": 1,
        }
    )
    assert s1.expect_mouse_present is True and s1.expect_min_keyboards == 1

    with pytest.raises(ValueError, match="expect_min_keyboards"):
        parse_read_input_devices_spec({"kind": "read_input_devices", "expect_min_keyboards": -1})
    with pytest.raises(ValueError, match="expect_mouse_swapped"):
        parse_read_input_devices_spec({"kind": "read_input_devices", "expect_mouse_swapped": "no"})
    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_input_devices_spec({"kind": "read_input_devices", "serial": True})


def test_execute_read_input_devices_assertions_privacy_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_raw = {
        "mouse_present": True,
        "mouse_swapped_buttons": False,
        "mouse_buttons": 5,
        "mouse_wheel_present": True,
        "mouse_horizontal_wheel": True,
        "touch_supported": False,
        "multi_touch_supported": False,
        "pen_supported": False,
        "max_touch_points": 0,
        "is_tablet_slate_mode": False,
        "raw_mouse_count": 2,
        "raw_keyboard_count": 3,
        "raw_hid_count": 6,
        # Even if injected, device paths / serials / VID/PID MUST never appear in output!
        "device_path": "\\\\?\\HID#VID_046D&PID_C539#serial123",
        "serial_number": "SN-999",
    }

    async def _run() -> None:
        ok0 = await execute_read_input_devices(
            ReadInputDevicesSpec(
                expect_mouse_present=True,
                expect_mouse_swapped=False,
                expect_touch_supported=False,
                expect_min_keyboards=1,
                expect_min_mice=1,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=lambda: sample_raw,
        )
        assert ok0.ok is True and ok0.status == "ok"
        assert ok0.total_raw_devices == 11
        pub = ok0.to_public_dict()
        assert "device_path" not in pub and "serial_number" not in pub

        # Assertion mismatches
        m1 = await execute_read_input_devices(
            ReadInputDevicesSpec(expect_mouse_swapped=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=lambda: sample_raw,
        )
        assert m1.ok is False and m1.error_code == "input_devices_mouse_swapped_mismatch"

        m2 = await execute_read_input_devices(
            ReadInputDevicesSpec(expect_min_keyboards=5),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=lambda: sample_raw,
        )
        assert m2.ok is False and m2.error_code == "input_devices_keyboards_below_min"

        m3 = await execute_read_input_devices(
            ReadInputDevicesSpec(expect_min_mice=4),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=lambda: sample_raw,
        )
        assert m3.ok is False and m3.error_code == "input_devices_mice_below_min"

        u0 = await execute_read_input_devices(
            ReadInputDevicesSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=lambda: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_input_devices(
            ReadInputDevicesSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never() -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_input_devices(
            ReadInputDevicesSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_input_devices_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_55_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """Milestone assertion: VeriPane registers 55+ zero-coordinate semantic primitives!"""
    assert len(_SEMANTIC_PARSERS) >= 55
    assert "read_input_devices" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadInputDevicesAction" in titles
    assert "input_devices_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v60-input-devices-check",
            "actions": [
                {
                    "kind": "read_input_devices",
                    "expect_mouse_present": True,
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
        runtime.auth.revoke_one_time(reason="v60_ro_test")
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_input_devices"}],
            verify_after=False,
        )
        assert res["status"] != "read_only_mode"
        step0 = res["results"][0]
        idev = step0["input_devices_result"]
        assert idev["status"] in ("ok", "unavailable")
        if idev["status"] == "ok":
            assert isinstance(idev["mouse_present"], bool)
            assert isinstance(idev["mouse_swapped_buttons"], bool)

    asyncio.run(_run())


def test_fast_table_reader_jittered_row_and_secret_redaction_parity() -> None:
    """Verifies streaming clusterer fast-path, out-of-order jitter fallback & whole-table secret scan."""
    syn_tok = "ghp" + "_" + ("Z9y8X7w6" * 3)
    els = [
        # Row 0 (header): aligned
        UiaElementInfo(name="Name", control_type="HeaderItem", automation_id="h1", bbox_px=(10, 10, 90, 28), bbox_norm=(10, 10, 90, 28), is_enabled=True),
        UiaElementInfo(name="Value", control_type="HeaderItem", automation_id="h2", bbox_px=(200, 10, 300, 28), bbox_norm=(200, 10, 300, 28), is_enabled=True),
        # Row 1: jittered y where right cell has slightly smaller cy than left cell (triggers lazy sort fallback!)
        UiaElementInfo(name="RightCell", control_type="DataItem", automation_id="r1c2", bbox_px=(200, 48, 300, 64), bbox_norm=(200, 48, 300, 64), is_enabled=True),
        UiaElementInfo(name="LeftCell", control_type="DataItem", automation_id="r1c1", bbox_px=(10, 52, 90, 68), bbox_norm=(10, 52, 90, 68), is_enabled=True),
        # Row 2: contains a secret -> MUST be redacted!
        UiaElementInfo(name="Token", control_type="DataItem", automation_id="r2c1", bbox_px=(10, 90, 90, 108), bbox_norm=(10, 90, 90, 108), is_enabled=True),
        UiaElementInfo(name=syn_tok, control_type="DataItem", automation_id="r2c2", bbox_px=(200, 90, 350, 108), bbox_norm=(200, 90, 350, 108), is_enabled=True),
    ]
    hdrs, rows, recs, redacted = cluster_elements_into_table(els)
    assert hdrs == ["Name", "Value"]
    assert rows == [["LeftCell", "RightCell"], ["Token", "[REDACTED]"]]
    assert recs == [{"Name": "LeftCell", "Value": "RightCell"}, {"Name": "Token", "Value": "[REDACTED]"}]
    assert redacted == 1

    fh, fr, frec, fred = _finalize_table(["K", "V"], [["ok", "clean"], ["sec", f"  {syn_tok}  "]])
    assert fh == ["K", "V"]
    assert fr == [["ok", "clean"], ["sec", "[REDACTED]"]]
    assert fred == 1

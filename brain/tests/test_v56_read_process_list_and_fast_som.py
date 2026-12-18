"""Tests for VeriPane v0.56.0 (Round 54):
- 51st Zero-Coordinate Primitive: `read_process_list` (read-only safe, zero command-line exposure)
- Accelerated `brain/veripane_brain/som.py:build_som_elements` & `@dataclass(slots=True)` `SomElement`
"""

from __future__ import annotations

import asyncio
import dataclasses
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig, SafetyConfig  # noqa: E402
from veripane_brain.control_state import (  # noqa: E402
    ReadProcessListSpec,
    execute_read_process_list,
    parse_read_process_list_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import (  # noqa: E402
    ForegroundWindowInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
)
from veripane_brain.som import SomElement, build_som_elements  # noqa: E402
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
        return UiaSnapshotEvent(request_id="req-v56", foreground=self._fg, elements=[])


def test_parse_read_process_list_spec_validation() -> None:
    s0 = parse_read_process_list_spec({"kind": "read_process_list"})
    assert s0.name == ""
    assert s0.match_mode == "contains"
    assert s0.include_memory is False
    assert s0.top_by_memory is False
    assert s0.max_items == 50

    s1 = parse_read_process_list_spec(
        {
            "kind": "read_process_list",
            "name": "notepad",
            "match_mode": "regex",
            "top_by_memory": True,
            "max_items": 15,
            "require_running": True,
            "expect_min_count": 1,
            "expect_max_count": 5,
        }
    )
    assert s1.top_by_memory is True
    assert s1.include_memory is True  # top_by_memory implies include_memory
    assert s1.compiled_regex is not None and s1.compiled_regex.search("Notepad.exe") is not None

    with pytest.raises(ValueError, match="mutually exclusive"):
        parse_read_process_list_spec(
            {"kind": "read_process_list", "require_running": True, "expect_not_running": True}
        )
    with pytest.raises(ValueError, match="expect_min_count must be <="):
        parse_read_process_list_spec(
            {"kind": "read_process_list", "expect_min_count": 5, "expect_max_count": 2}
        )
    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_process_list_spec({"kind": "read_process_list", "name": "[bad", "match_mode": "regex"})
    with pytest.raises(ValueError, match="max_items"):
        parse_read_process_list_spec({"kind": "read_process_list", "max_items": 0})
    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_process_list_spec({"kind": "read_process_list", "cmdline": True})


def test_execute_read_process_list_assertions_privacy_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_raw = {
        "matched_count": 2,
        "total_system_processes": 180,
        "total_working_set_mb": 142.5,
        "items": [
            {
                "process_name": "explorer.exe",
                "pid": 1200,
                "parent_pid": 800,
                "threads": 64,
                "working_set_mb": 110.2,
                # Even if an upstream adapter tried to sneak private fields, output MUST strip them!
                "cmdline": "explorer.exe --secret=123",
                "exe_path": "C:\\Windows\\explorer.exe",
            },
            {
                "process_name": "notepad.exe",
                "pid": 4242,
                "parent_pid": 1200,
                "threads": 8,
                "working_set_mb": 32.3,
            },
        ],
    }

    async def _run() -> None:
        ok0 = await execute_read_process_list(
            ReadProcessListSpec(
                name="explorer",
                include_memory=True,
                require_running=True,
                expect_min_count=1,
                expect_max_count=5,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: sample_raw,
        )
        assert ok0.ok is True
        assert ok0.status == "ok"
        assert ok0.is_running is True
        assert ok0.matched_count == 2
        assert ok0.total_system_processes == 180
        assert ok0.total_working_set_mb == 142.5
        pub = ok0.to_public_dict()
        for it in pub["items"]:
            assert set(it.keys()) == {"process_name", "pid", "parent_pid", "threads", "working_set_mb"}
            assert "cmdline" not in it and "exe_path" not in it

        # Assertion failures
        f_not_run = await execute_read_process_list(
            ReadProcessListSpec(name="missing.exe", require_running=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: {
                "matched_count": 0,
                "total_system_processes": 180,
                "total_working_set_mb": None,
                "items": [],
            },
        )
        assert f_not_run.ok is False and f_not_run.error_code == "process_not_running"

        f_still = await execute_read_process_list(
            ReadProcessListSpec(name="explorer.exe", expect_not_running=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: sample_raw,
        )
        assert f_still.ok is False and f_still.error_code == "process_still_running"

        f_min = await execute_read_process_list(
            ReadProcessListSpec(expect_min_count=5),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: sample_raw,
        )
        assert f_min.ok is False and f_min.error_code == "process_count_below_min"

        f_max = await execute_read_process_list(
            ReadProcessListSpec(expect_max_count=1),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: sample_raw,
        )
        assert f_max.ok is False and f_max.error_code == "process_count_above_max"

        u0 = await execute_read_process_list(
            ReadProcessListSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=lambda _s: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_process_list(
            ReadProcessListSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never(_s: ReadProcessListSpec) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_process_list(
            ReadProcessListSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_process_list_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_51_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """VeriPane registers 51+ zero-coordinate semantic primitives including `read_process_list`."""
    assert len(_SEMANTIC_PARSERS) >= 51
    assert "read_process_list" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadProcessListAction" in titles
    assert "process_list_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v56-process-check",
            "actions": [
                {
                    "kind": "read_process_list",
                    "name": "explorer.exe",
                    "include_memory": True,
                    "require_running": True,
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
        runtime.auth.revoke_one_time(reason="v56_ro_test")
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_process_list", "name": "python", "max_items": 5}],
            verify_after=False,
        )
        assert res["status"] != "read_only_mode"
        step0 = res["results"][0]
        pl = step0["process_list_result"]
        assert pl["status"] in ("ok", "unavailable")
        if pl["status"] == "ok":
            assert pl["total_system_processes"] >= 1
            for it in pl["items"]:
                assert "cmdline" not in it and "exe_path" not in it

    asyncio.run(_run())


def test_fast_som_builder_dataclass_parity_and_dedup() -> None:
    """Verifies `@dataclass(slots=True)` SomElement + 3-bucket `build_som_elements` exact semantics."""
    assert dataclasses.is_dataclass(SomElement)

    uia_els = [
        # Non-interactive named element (priority 1)
        UiaElementInfo(
            name="Status Label",
            control_type="Text",
            automation_id="lbl1",
            bbox_px=(10, 10, 110, 30),
            bbox_norm=(10, 10, 110, 30),
            is_enabled=True,
        ),
        # Interactive button (priority 0 -> MUST come before priority 1!)
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="btnSave",
            bbox_px=(200, 100, 260, 130),
            bbox_norm=(200, 100, 260, 130),
            is_enabled=True,
        ),
        # Near-duplicate interactive button within <= 8 normalized px -> MUST be deduplicated!
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="btnSaveDup",
            bbox_px=(202, 102, 262, 132),
            bbox_norm=(202, 102, 262, 132),
            is_enabled=True,
        ),
        # Distinct same-name button far away -> MUST be kept!
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="btnSave2",
            bbox_px=(600, 400, 660, 430),
            bbox_norm=(600, 400, 660, 430),
            is_enabled=True,
        ),
        # Tiny 1x1 box -> MUST be skipped!
        UiaElementInfo(
            name="Tiny",
            control_type="Button",
            automation_id="tiny",
            bbox_px=(50, 50, 51, 51),
            bbox_norm=(50, 50, 51, 51),
            is_enabled=True,
        ),
    ]
    ocr_els = [
        # Duplicate of UIA "Save" -> suppressed by OCR fusion!
        UiaElementInfo(
            name="Save",
            control_type="Text",
            automation_id="ocr_1",
            bbox_px=(201, 101, 259, 129),
            bbox_norm=(201, 101, 259, 129),
            is_enabled=True,
        ),
        # Distinct OCR text -> appended with source="windows_ocr"!
        UiaElementInfo(
            name="Canvas Tool",
            control_type="Text",
            automation_id="ocr_2",
            bbox_px=(400, 200, 480, 225),
            bbox_norm=(400, 200, 480, 225),
            is_enabled=True,
        ),
    ]

    marks = build_som_elements(uia_els, ocr_elements=ocr_els, foreground_hwnd=777, max_marks=10)
    assert [m.name for m in marks] == ["Save", "Save", "Status Label", "Canvas Tool"]
    assert [m.element_id for m in marks] == [1, 2, 3, 4]
    assert marks[0].interactive is True and marks[0].source == "com_uia"
    assert marks[3].source == "win_ocr" and marks[3].foreground_hwnd == 777
    assert marks[0].to_dict() == dataclasses.asdict(marks[0])

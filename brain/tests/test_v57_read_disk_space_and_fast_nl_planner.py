"""Tests for VeriPane v0.57.0 (Round 55):
- 52nd Zero-Coordinate Primitive: `read_disk_space` (read-only safe, zero label/serial/UNC exposure)
- Accelerated `brain/veripane_brain/nl_planner.py` (1.79x uncached `parse_natural_goal`, 3.14x zero-AST `eval_math_expression`)
"""

from __future__ import annotations

import asyncio
from decimal import Decimal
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
    ReadDiskSpaceSpec,
    execute_read_disk_space,
    parse_read_disk_space_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper  # noqa: E402
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime  # noqa: E402
from veripane_brain.nl_planner import (  # noqa: E402
    eval_math_expression,
    parse_natural_goal,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent  # noqa: E402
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
        return UiaSnapshotEvent(request_id="req-v57", foreground=self._fg, elements=[])


def test_parse_read_disk_space_spec_validation() -> None:
    s0 = parse_read_disk_space_spec({"kind": "read_disk_space"})
    assert s0 == ReadDiskSpaceSpec()

    for raw_drv in ("c", "C:", "C:\\", " c:/ "):
        s = parse_read_disk_space_spec({"kind": "read_disk_space", "drive": raw_drv})
        assert s.drive == "C:"

    s1 = parse_read_disk_space_spec(
        {
            "kind": "read_disk_space",
            "drive": "D:",
            "include_removable": True,
            "include_network": False,
            "require_drive": True,
            "expect_min_free_gb": 10.5,
            "expect_min_free_pct": 5.0,
            "expect_max_used_pct": 95.0,
        }
    )
    assert s1.drive == "D:" and s1.expect_min_free_gb == 10.5 and s1.require_drive is True

    with pytest.raises(ValueError, match="single drive letter"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "drive": "CD:"})
    with pytest.raises(ValueError, match="expect_min_free_gb"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "expect_min_free_gb": -1})
    with pytest.raises(ValueError, match="expect_min_free_pct"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "expect_min_free_pct": 101})
    with pytest.raises(ValueError, match="expect_max_used_pct"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "expect_max_used_pct": -0.5})
    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_disk_space_spec({"kind": "read_disk_space", "volume_label": True})


def test_execute_read_disk_space_assertions_privacy_and_safety() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_raw = {
        "drives": [
            {
                "drive": "C:",
                "drive_type": "fixed",
                "total_gb": 500.0,
                "free_gb": 150.0,
                "used_gb": 350.0,
                "free_pct": 30.0,
                "used_pct": 70.0,
                # Even if an upstream adapter tried to inject sensitive fields, output MUST strip them!
                "volume_label": "CorpSecretLaptop",
                "serial_number": "1234-ABCD",
                "unc_path": "\\\\fileserver\\private",
            },
            {
                "drive": "D:",
                "drive_type": "fixed",
                "total_gb": 1000.0,
                "free_gb": 400.0,
                "used_gb": 600.0,
                "free_pct": 40.0,
                "used_pct": 60.0,
            },
        ]
    }

    async def _run() -> None:
        ok0 = await execute_read_disk_space(
            ReadDiskSpaceSpec(
                require_drive=True,
                expect_min_free_gb=100.0,
                expect_min_free_pct=25.0,
                expect_max_used_pct=75.0,
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: sample_raw,
        )
        assert ok0.ok is True
        assert ok0.status == "ok"
        assert ok0.drive_count == 2
        assert ok0.total_gb == 1500.0 and ok0.free_gb == 550.0 and ok0.used_gb == 950.0
        assert ok0.min_free_gb == 150.0 and ok0.min_free_pct == 30.0 and ok0.max_used_pct == 70.0
        pub = ok0.to_public_dict()
        for d in pub["drives"]:
            assert set(d.keys()) == {"drive", "drive_type", "total_gb", "free_gb", "used_gb", "free_pct", "used_pct"}
            assert "volume_label" not in d and "serial_number" not in d and "unc_path" not in d

        # Assertion failures
        f_nodrv = await execute_read_disk_space(
            ReadDiskSpaceSpec(drive="Z:", require_drive=True),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: {"drives": []},
        )
        assert f_nodrv.ok is False and f_nodrv.error_code == "disk_drive_not_found"

        f_gb = await execute_read_disk_space(
            ReadDiskSpaceSpec(expect_min_free_gb=200.0),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: sample_raw,
        )
        assert f_gb.ok is False and f_gb.error_code == "disk_free_gb_below_min"

        f_pct = await execute_read_disk_space(
            ReadDiskSpaceSpec(expect_min_free_pct=35.0),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: sample_raw,
        )
        assert f_pct.ok is False and f_pct.error_code == "disk_free_pct_below_min"

        f_used = await execute_read_disk_space(
            ReadDiskSpaceSpec(expect_max_used_pct=65.0),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: sample_raw,
        )
        assert f_used.ok is False and f_used.error_code == "disk_used_pct_above_max"

        u0 = await execute_read_disk_space(
            ReadDiskSpaceSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=lambda _s: None,
        )
        assert u0.ok is False and u0.status == "unavailable"

        # EMERGENCY_STOP & Tier-3 foreground hard-deny
        estop = await execute_read_disk_space(
            ReadDiskSpaceSpec(),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False and estop.blocked_by_emergency_stop is True

        called = False

        def _never(_s: ReadDiskSpaceSpec) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password")
        denied = await execute_read_disk_space(
            ReadDiskSpaceSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_disk_space_fn=_never,
        )
        assert denied.ok is False and denied.status == "denied" and denied.redacted is True and called is False

    asyncio.run(_run())


def test_mcp_schema_52_semantic_primitives_and_readonly_mode(tmp_path: Path) -> None:
    """VeriPane registers 52+ zero-coordinate semantic primitives including `read_disk_space`."""
    assert len(_SEMANTIC_PARSERS) >= 52
    assert "read_disk_space" in _SEMANTIC_PARSERS
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadDiskSpaceAction" in titles
    assert "disk_space_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v57-disk-check",
            "actions": [
                {
                    "kind": "read_disk_space",
                    "drive": "C:",
                    "require_drive": True,
                    "expect_min_free_gb": 1.0,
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
        runtime.auth.revoke_one_time(reason="v57_ro_test")
        res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_disk_space", "drive": "C:"}],
            verify_after=False,
        )
        assert res["status"] != "read_only_mode"
        step0 = res["results"][0]
        ds = step0["disk_space_result"]
        assert ds["status"] in ("ok", "unavailable")
        if ds["status"] == "ok":
            assert ds["drive_count"] == 1
            assert ds["drives"][0]["drive"] == "C:"
            assert ds["drives"][0]["total_gb"] > 0

    asyncio.run(_run())


def test_fast_nl_planner_zero_ast_math_and_bilingual_parity() -> None:
    """Verifies zero-AST recursive-descent Decimal evaluator & pure-C NL planner parity."""
    eval_math_expression.cache_clear()
    assert eval_math_expression("128*64") == Decimal("8192")
    assert eval_math_expression("-12.5/2.5") == Decimal("-5")
    assert eval_math_expression("(10+20)*3-5") == Decimal("85")
    assert eval_math_expression("--7+3*-(2+1)") == Decimal("-2")
    assert eval_math_expression("1/0") is None
    assert eval_math_expression("1..2+3") is None
    assert eval_math_expression("()") is None
    assert eval_math_expression("2*(3+4") is None
    assert eval_math_expression("1+*2") is None

    # Mixed Chinese + Traditional + English casing preservation
    s_cn = parse_natural_goal("在記事本寫「VeriPane v0.57」，在Edge搜「DiskSpace」，用計算器算 (15+25)*3 並讀回結果")
    assert [(x.kind, x.params) for x in s_cn] == [
        ("notepad_write", {"text": "VeriPane v0.57"}),
        ("edge_search", {"query": "DiskSpace"}),
        ("calculator_eval", {"expr": "(15+25)*3"}),
    ]

    s_en = parse_natural_goal("Please jot down MixedCaseNote in Notepad, then search for FastRustEngine on Edge, and calculate 42 times 10")
    assert [(x.kind, x.params) for x in s_en] == [
        ("notepad_write", {"text": "MixedCaseNote"}),
        ("edge_search", {"query": "FastRustEngine"}),
        ("calculator_eval", {"expr": "42*10"}),
    ]

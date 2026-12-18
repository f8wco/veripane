"""Tests for v0.15.0: idempotent COM UIA `set_toggle`, parameterized playbook `--var`, and 3-way parallel WinOCR."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.setup_cli import load_playbook_payload, parse_cli_vars, render_playbook_templates
from veripane_brain.text_grounding import (
    SetToggleSpec,
    execute_set_toggle,
    parse_set_toggle_spec,
)
from veripane_brain.win_ocr import _find_quiet_horizontal_seam


def test_parse_set_toggle_spec_validation() -> None:
    s1 = parse_set_toggle_spec({"kind": "set_toggle", "target": "高级查看", "state": "on"})
    assert s1.target == "高级查看" and s1.state == "on" and s1.verify_state is True

    s2 = parse_set_toggle_spec({"kind": "set_toggle", "target": "Dark Mode", "state": False})
    assert s2.state == "off"

    with pytest.raises(ValueError, match="target"):
        parse_set_toggle_spec({"kind": "set_toggle", "target": "  ", "state": "on"})
    with pytest.raises(ValueError, match="state"):
        parse_set_toggle_spec({"kind": "set_toggle", "target": "Check", "state": "maybe"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_set_toggle_spec({"kind": "set_toggle", "target": "Check", "state": "on", "clicks": 2})


def test_execute_set_toggle_idempotent_and_safety() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        state_box: dict[str, Any] = {"state": "off", "clicks": 0, "proc": "charmap.exe", "title": "字符映射表"}

        class _FakeIpc:
            async def request_uia(self, max_elements: int = 80):
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=101, pid=202, process_name=state_box["proc"], window_title=state_box["title"]
                    ),
                    elements=[
                        UiaElementInfo(
                            name="高级查看(V)",
                            control_type="CheckBox",
                            automation_id="105",
                            bbox_norm=(40, 300, 120, 330),
                            bbox_px=(40, 300, 120, 330),
                            is_enabled=True,
                            toggle_state=state_box["state"],
                        )
                    ],
                )

            async def execute_action(self, act: Any):
                state_box["clicks"] += 1
                state_box["state"] = "on" if state_box["state"] == "off" else "off"
                return SimpleNamespace(ok=True, blocked_by_emergency_stop=False, dry_run=False, message="clicked")

        # 1. Already off -> set_toggle("off") performs ZERO clicks!
        r_noop = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="off"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_noop.ok is True
        assert r_noop.status == "already_in_state"
        assert r_noop.clicks_performed == 0
        assert state_box["clicks"] == 0

        # 2. Dry-run -> never clicks!
        r_dry = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="on"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=False,
            is_emergency_stopped=lambda: False,
        )
        assert r_dry.ok is True and r_dry.status == "dry_run" and state_box["clicks"] == 0

        # 3. Live off -> on clicks once and verifies COM UIA flipped to 'on'!
        r_on = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="on"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_on.ok is True
        assert r_on.status == "toggled"
        assert r_on.before_state == "off" and r_on.after_state == "on"
        assert r_on.clicks_performed == 1 and state_box["clicks"] == 1

        # 4. Calling set_toggle("on") again is idempotent (0 additional clicks!)
        r_on2 = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="on"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_on2.ok is True and r_on2.status == "already_in_state" and state_box["clicks"] == 1

        # 5. Tier-3 protected window is HARD DENIED before touching state!
        state_box["proc"] = "1password.exe"
        state_box["title"] = "1Password Settings"
        r_t3 = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="off"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert r_t3.ok is False and r_t3.status == "denied" and r_t3.tier == AuthTier.TIER_3_NEVER_TOUCH.value

        # 6. E-Stop blocks immediately
        state_box["proc"] = "charmap.exe"
        r_es = await execute_set_toggle(
            SetToggleSpec(target="高级查看", state="off"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True

    asyncio.run(_run())


def test_playbook_var_templates_and_strict_validation(tmp_path: Path) -> None:
    # CLI --var parsing
    parsed = parse_cli_vars(["app=charmap", "query=hello=world"])
    assert parsed == {"app": "charmap", "query": "hello=world"}
    with pytest.raises(ValueError, match="KEY=VALUE"):
        parse_cli_vars(["missing_equals"])
    with pytest.raises(ValueError, match="Invalid --var key"):
        parse_cli_vars(["1bad=val"])

    # Playbook JSON with defaults + CLI override + typed exact placeholder
    pb_file = tmp_path / "param_pb.json"
    pb_file.write_text(
        json.dumps(
            {
                "name": "Run {{app}} for {{query}}",
                "vars": {"app": "notepad", "wait": 1500, "query": "default_q"},
                "actions": [
                    {"kind": "launch_app", "app": "{{app}}", "wait_ms": "{{wait}}"},
                    {"kind": "type_into", "target": "Search", "text": "prefix-{{query}}"},
                ],
            }
        ),
        encoding="utf-8",
    )
    loaded = load_playbook_payload(str(pb_file), cli_vars={"query": "override_val"})
    assert loaded["name"] == "Run notepad for override_val"
    assert loaded["actions"][0]["app"] == "notepad"
    assert loaded["actions"][0]["wait_ms"] == 1500  # Preserves typed JSON int default!
    assert loaded["actions"][1]["text"] == "prefix-override_val"

    # Unresolved variable raises strict error before step 1
    with pytest.raises(ValueError, match="Unresolved playbook variable.*missing_key"):
        render_playbook_templates({"actions": [{"kind": "type_text", "text": "{{missing_key}}"}]}, {})


def test_quiet_seam_finder_and_11_mcp_tools_with_set_toggle(tmp_path: Path) -> None:
    # Quiet horizontal gap in middle of 1100x700 BGRA is found cleanly
    img = np.full((700, 1100, 4), 255, dtype=np.uint8)
    img[100:340, 50:1000, :3] = 20
    img[360:600, 50:1000, :3] = 20
    seam = _find_quiet_horizontal_seam(img)
    assert seam is not None and 340 <= seam <= 360

    # High-contrast gradient with no quiet gap returns None (safe fallback)
    noisy = np.tile(np.linspace(0, 255, 1100, dtype=np.uint8)[None, :, None], (700, 1, 4))
    assert _find_quiet_horizontal_seam(noisy) is None

    # Small window (<420px tall) returns None
    assert _find_quiet_horizontal_seam(np.full((300, 600, 4), 255, dtype=np.uint8)) is None

    async def _check_mcp() -> None:
        async def _ok_consent(_req: Any) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="test")

        cfg = BrainConfig()
        cfg.ipc.port = 0
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            consent_handler=_ok_consent,
        )
        try:
            srv = create_mcp_server(rt)
            tools = await srv.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "set_toggle" in kinds
            assert "drag_text" in kinds
        finally:
            await rt.shutdown()

    asyncio.run(_check_mcp())

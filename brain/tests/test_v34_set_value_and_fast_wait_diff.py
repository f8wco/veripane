"""Tests for v0.34.0: 29th primitive `set_value` (zero-cursor COM UIA ValuePattern) & 6.9x faster wait_conditions diff."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.control_invoke import (
    SetValueSpec,
    execute_set_value,
    parse_set_value_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.wait_conditions import (
    WaitUntilSpec,
    _diff_ratio_3ch,
    _match_uia_elements,
)


def test_parse_set_value_spec_validation() -> None:
    s1 = parse_set_value_spec({"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": "VeriPane"})
    assert s1.value == "VeriPane" and s1.target == "查找什么" and s1.verify_value is True and s1.skip_if_unchanged is True

    # Empty string is valid (clears input atomically!)
    s2 = parse_set_value_spec({"kind": "set_value", "automation_id": "edt1", "value": "", "skip_if_unchanged": False})
    assert s2.value == "" and s2.skip_if_unchanged is False

    with pytest.raises(ValueError, match="value"):
        parse_set_value_spec({"kind": "set_value", "target": "Box"})
    with pytest.raises(ValueError, match="8000"):
        parse_set_value_spec({"kind": "set_value", "target": "Box", "value": "x" * 8001})
    with pytest.raises(ValueError, match="specify at least one"):
        parse_set_value_spec({"kind": "set_value", "value": "abc"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_set_value_spec({"kind": "set_value", "target": "Box", "value": "a", "bogus": 1})
    with pytest.raises(ValueError, match="invalid regex"):
        parse_set_value_spec({"kind": "set_value", "target": "[bad", "value": "a", "match_mode": "regex"})


def test_execute_set_value_zero_cursor_idempotent_and_security() -> None:
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    async def _run() -> None:
        st: dict[str, Any] = {"proc": "msinfo32.exe", "title": "系统信息", "val": "", "writes": 0}

        class _FakeIpc:
            hello = SimpleNamespace(monitor=None)

            async def request_uia(self, max_elements: int = 80):
                return SimpleNamespace(
                    foreground=ForegroundWindowInfo(
                        hwnd=999, pid=5555, process_name=st["proc"], window_title=st["title"]
                    ),
                    elements=[],
                )

        def _native_ok(_hwnd, _mon, spec, *, dry_run, pre_set_check):
            meta = {
                "matched_name": "查找什么(W):",
                "control_type": "Edit",
                "automation_id": "201",
                "is_enabled": True,
                "is_read_only": False,
                "before_value": st["val"],
                "after_value": st["val"],
                "bbox_norm": [100, 880, 420, 910],
            }
            ok_c, why = pre_set_check(meta)
            if not ok_c:
                return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}
            if spec.skip_if_unchanged and st["val"] == spec.value:
                return {**meta, "ok": True, "status": "already_at_value", "changed": False, "cursor_moved": False, "clipboard_touched": False}
            if dry_run:
                return {**meta, "ok": True, "status": "dry_run", "changed": False, "cursor_moved": False, "clipboard_touched": False}
            st["writes"] += 1
            st["val"] = spec.value
            return {**meta, "ok": True, "status": "set", "after_value": st["val"], "changed": True, "cursor_moved": False, "clipboard_touched": False}

        # 1. Dry-Run performs 0 writes
        r_dry = await execute_set_value(
            SetValueSpec(value="Hello 世界", target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=False,
            is_emergency_stopped=lambda: False, native_set_fn=_native_ok,
        )
        assert r_dry.ok is True and r_dry.status == "dry_run" and st["writes"] == 0

        # 2. Live SetValue succeeds with zero cursor & zero clipboard
        r_set = await execute_set_value(
            SetValueSpec(value="Hello 世界", target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_native_ok,
        )
        assert r_set.ok is True and r_set.status == "set" and r_set.after_value == "Hello 世界"
        assert r_set.cursor_moved is False and r_set.clipboard_touched is False and st["writes"] == 1

        # 3. Idempotent second call returns already_at_value with 0 extra writes!
        r_idem = await execute_set_value(
            SetValueSpec(value="Hello 世界", target="查找什么", control_type="Edit"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_native_ok,
        )
        assert r_idem.ok is True and r_idem.status == "already_at_value" and r_idem.changed is False and st["writes"] == 1

        # 4. Silent truncation caught by verify_value=True
        def _native_trunc(_hwnd, _mon, spec, *, dry_run, pre_set_check):
            return {
                "ok": True, "status": "set", "matched_name": "ShortBox", "control_type": "Edit",
                "automation_id": "s1", "before_value": "", "after_value": "Hel", "changed": True,
                "bbox_norm": [10, 10, 90, 30], "cursor_moved": False, "clipboard_touched": False,
            }

        r_mis = await execute_set_value(
            SetValueSpec(value="HelloFull", target="ShortBox", verify_value=True),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_native_trunc,
        )
        assert r_mis.ok is False and r_mis.status == "value_mismatch"

        # 5. Explicit & post-match PasswordBox hard-denied (Tier-3)!
        called = {"n": 0}
        def _never(*_a, **_kw):
            called["n"] += 1
            return None

        r_pwd1 = await execute_set_value(
            SetValueSpec(value="abc", control_type="PasswordBox"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_never,
        )
        assert r_pwd1.ok is False and r_pwd1.tier == AuthTier.TIER_3_NEVER_TOUCH.value and called["n"] == 0

        def _native_pwd_smuggle(_hwnd, _mon, spec, *, dry_run, pre_set_check):
            meta = {"matched_name": "PIN", "control_type": "PasswordBox", "automation_id": "txtPin", "is_enabled": True, "bbox_norm": [0,0,10,10]}
            ok_c, why = pre_set_check(meta)
            assert ok_c is False
            return {**meta, "ok": False, "status": "blocked_by_pre_check", "reason": why}

        r_pwd2 = await execute_set_value(
            SetValueSpec(value="1234", automation_id="txtPin"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_native_pwd_smuggle,
        )
        assert r_pwd2.ok is False and r_pwd2.status == "denied" and r_pwd2.tier == AuthTier.TIER_3_NEVER_TOUCH.value

        # 6. Dynamic secret masked in public dict
        synth_tok = "gh" + "p_" + ("Z" * 36)
        r_set.after_value = synth_tok
        assert r_set.to_public_dict()["after_value"] == "[REDACTED]"

        # 7. Tier-3 foreground & EMERGENCY_STOP block with 0 native calls
        st["proc"] = "1password.exe"
        r_t3 = await execute_set_value(
            SetValueSpec(value="abc", target="Search"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: False, native_set_fn=_never,
        )
        assert r_t3.ok is False and r_t3.tier == AuthTier.TIER_3_NEVER_TOUCH.value and called["n"] == 0

        st["proc"] = "msinfo32.exe"
        r_es = await execute_set_value(
            SetValueSpec(value="abc", target="查找什么"),
            ipc=_FakeIpc(), gatekeeper=gk, session_id="", is_live=True,
            is_emergency_stopped=lambda: True, native_set_fn=_never,
        )
        assert r_es.ok is False and r_es.blocked_by_emergency_stop is True and called["n"] == 0

    asyncio.run(_run())


def test_fast_wait_conditions_uint32_diff_and_uia_matcher_parity() -> None:
    rng = np.random.default_rng(7)
    a4 = rng.integers(0, 256, size=(240, 320, 4), dtype=np.uint8)
    a4[:, :, 3] = 255
    b4_same = a4.copy()
    b4_noise = a4.copy()
    b4_noise[:, :, 0] = np.clip(b4_noise[:, :, 0].astype(np.int16) + 5, 0, 255).astype(np.uint8)
    b4_sparse = a4.copy()
    b4_sparse[40:80, 60:140, :3] ^= 90
    b4_dense = a4.copy()
    b4_dense[:160, :, :3] ^= 90

    # Bit-exact agreement between 4-ch BGRA uint32 path and 3-ch RGB path!
    for other in (b4_same, b4_noise, b4_sparse, b4_dense):
        r4 = _diff_ratio_3ch(a4, other)
        r3 = _diff_ratio_3ch(a4[:, :, :3].copy(), other[:, :, :3].copy())
        assert abs(r4 - r3) < 1e-12
    assert _diff_ratio_3ch(a4, b4_same) == 0.0
    assert _diff_ratio_3ch(a4, b4_noise) == 0.0

    els = [
        UiaElementInfo(name="D RAG ITEM", control_type="Text", automation_id="id1", bbox_norm=(0,0,10,10), bbox_px=(0,0,0,0), is_enabled=True),
        UiaElementInfo(name="Save File", control_type="Button", automation_id="btnSave", bbox_norm=(0,0,10,10), bbox_px=(0,0,0,0), is_enabled=True),
    ]
    assert _match_uia_elements(els, WaitUntilSpec(condition="uia_text", value="DRAG ITEM", match_mode="contains")) == "D RAG ITEM"
    assert _match_uia_elements(els, WaitUntilSpec(condition="uia_text", value="save file", match_mode="exact")) == "Save File"
    assert _match_uia_elements(els, WaitUntilSpec(condition="uia_text", value="btnSave", match_mode="regex", compiled_regex=re.compile(r"^btn[A-Z]"))) == "btnSave"


def test_11_mcp_tools_include_set_value_read_only_guard_and_linter(tmp_path: Path) -> None:
    ok_lint = validate_playbook_payload(
        {"name": "SetValue Demo", "actions": [{"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": "系统"}]}
    )
    assert ok_lint["ok"] is True and ok_lint["semantic_action_count"] == 1

    bad_lint = validate_playbook_payload(
        {"name": "Pwd Write", "actions": [{"kind": "set_value", "control_type": "PasswordBox", "value": "x"}]}
    )
    assert bad_lint["ok"] is False
    assert any(e["code"] == "tier3_password_control" for e in bad_lint["errors"])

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
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            kinds = {
                it["properties"]["kind"]["const"]
                for it in perf.input_schema["properties"]["actions"]["items"]["oneOf"]
                if "kind" in it.get("properties", {})
            }
            assert "set_value" in kinds

            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro")
            res_ro = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "set_value", "control_type": "Edit", "value": "hi"}], verify_after=False
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
        finally:
            await rt.shutdown()

    asyncio.run(_check())

"""Tests for v0.32.0: 27th primitive `read_monitors`, `veripane inspect` CLI, and fused fast playbook linter."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.setup_cli import main as cli_main
from veripane_brain.window_manager import (
    ReadMonitorsSpec,
    execute_read_monitors,
    parse_read_monitors_spec,
)


def test_parse_and_execute_read_monitors_multi_dpi_and_estop() -> None:
    s1 = parse_read_monitors_spec({"kind": "read_monitors"})
    assert s1.include_cursor is True and s1.primary_only is False

    s2 = parse_read_monitors_spec({"kind": "read_monitors", "include_cursor": False, "primary_only": True})
    assert s2.include_cursor is False and s2.primary_only is True

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_monitors_spec({"kind": "read_monitors", "foo": 1})
    with pytest.raises(ValueError, match="include_cursor"):
        parse_read_monitors_spec({"kind": "read_monitors", "include_cursor": "yes"})
    with pytest.raises(ValueError, match="primary_only"):
        parse_read_monitors_spec({"kind": "read_monitors", "primary_only": 1})

    fake_mons = [
        {
            "index": 0,
            "left": 0,
            "top": 0,
            "width": 2560,
            "height": 1440,
            "work_area": [0, 0, 2560, 1392],
            "dpi_x": 96,
            "dpi_y": 96,
            "is_primary": True,
        },
        {
            "index": 1,
            "left": -3840,
            "top": 0,
            "width": 3840,
            "height": 2160,
            "work_area": [-3840, 0, 3840, 2100],
            "dpi_x": 144,
            "dpi_y": 144,
            "is_primary": False,
        },
    ]

    async def _run() -> None:
        out = await execute_read_monitors(
            ReadMonitorsSpec(include_cursor=True, primary_only=False),
            is_emergency_stopped=lambda: False,
            query_fn=lambda: fake_mons,
            cursor_fn=lambda: (-1200, 500),
        )
        assert out.ok is True and out.status == "ok"
        assert out.monitor_count == 2 and out.primary_index == 0
        assert out.monitors[0]["scale_percent"] == 100
        assert out.monitors[1]["scale_percent"] == 150
        assert out.virtual_screen == {"left": -3840, "top": 0, "width": 6400, "height": 2160}
        assert out.cursor_px == [-1200, 500] and out.cursor_monitor_index == 1

        out_p = await execute_read_monitors(
            ReadMonitorsSpec(include_cursor=False, primary_only=True),
            is_emergency_stopped=lambda: False,
            query_fn=lambda: fake_mons,
        )
        assert out_p.ok is True and out_p.monitor_count == 1
        assert out_p.monitors[0]["is_primary"] is True and out_p.cursor_px is None

        out_es = await execute_read_monitors(
            ReadMonitorsSpec(),
            is_emergency_stopped=lambda: True,
            query_fn=lambda: fake_mons,
        )
        assert out_es.ok is False and out_es.blocked_by_emergency_stop is True
        assert out_es.status == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_fast_playbook_linter_fused_secrets_vars_and_read_monitors() -> None:
    pb_ok = {
        "name": "Monitor Check {{env}}",
        "vars": {"env": "prod"},
        "actions": [
            {"kind": "read_monitors", "include_cursor": True},
            {"kind": "type_into", "target": "Search", "text": "hello {{env}}"},
        ],
    }
    res_ok = validate_playbook_payload(pb_ok)
    assert res_ok["ok"] is True and res_ok["semantic_action_count"] == 2
    assert pb_ok["actions"][1]["text"] == "hello {{env}}"  # input never mutated

    # Construct synthetic secret dynamically (zero literal secrets in source!)
    synth_tok = "gh" + "p_" + ("X" * 36)
    pb_sec_act = {
        "name": "Leaky Action",
        "actions": [{"kind": "type_into", "target": "Box", "text": f"token={synth_tok}"}],
    }
    res_sa = validate_playbook_payload(pb_sec_act)
    assert res_sa["ok"] is False
    assert any(e["code"] == "hardcoded_secret" and e["field"] == "actions[0].text" for e in res_sa["errors"])

    pb_sec_var = {
        "name": "Leaky Var",
        "vars": {"api_tok": synth_tok},
        "actions": [{"kind": "read_monitors"}],
    }
    res_sv = validate_playbook_payload(pb_sec_var)
    assert res_sv["ok"] is False
    assert any(e["code"] == "hardcoded_secret" and e["field"] == "vars.api_tok" for e in res_sv["errors"])


def test_veripane_inspect_cli_tier3_redaction_and_filtering(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import veripane_core_py.dpi as dpi_mod
    import veripane_core_py.uia as uia_mod

    fake_mon = SimpleNamespace(left=0, top=0, width=2560, height=1440)
    monkeypatch.setattr(dpi_mod, "query_monitors", lambda: [fake_mon])

    # 1. Normal app: --type Button filters cleanly, PasswordBox value masked if unfiltered
    fake_fg = SimpleNamespace(hwnd=111, pid=222, process_name="CalculatorApp.exe", window_title="计算器")
    fake_els = [
        SimpleNamespace(
            name="七", control_type="Button", automation_id="num7Button",
            bbox_norm=(100, 200, 150, 250), is_enabled=True, value="",
        ),
        SimpleNamespace(
            name="Master Pass", control_type="PasswordBox", automation_id="pwd1",
            bbox_norm=(100, 300, 300, 340), is_enabled=True, value="super-secret",
        ),
    ]
    monkeypatch.setattr(uia_mod, "capture_uia_snapshot", lambda _m, max_elements=80: (fake_fg, fake_els))

    rc1 = cli_main(["inspect", "--type", "Button", "--json"])
    assert rc1 == 0
    out1 = json.loads(capsys.readouterr().out)
    assert out1["ok"] is True and out1["redacted_tier3"] is False
    assert out1["element_count"] == 1 and out1["elements"][0]["automation_id"] == "num7Button"

    rc2 = cli_main(["inspect", "--json"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["element_count"] == 2
    assert out2["elements"][1]["value"] == "[REDACTED]"

    # 2. Tier-3 protected app (1Password): title redacted AND elements MUST be empty!
    fake_t3 = SimpleNamespace(hwnd=999, pid=888, process_name="1password.exe", window_title="1Password Vault")
    monkeypatch.setattr(uia_mod, "capture_uia_snapshot", lambda _m, max_elements=80: (fake_t3, fake_els))

    rc3 = cli_main(["inspect", "--json"])
    assert rc3 == 0
    out3 = json.loads(capsys.readouterr().out)
    assert out3["ok"] is True and out3["redacted_tier3"] is True
    assert out3["foreground"]["window_title"] == "[REDACTED Tier-3 Window]"
    assert out3["element_count"] == 0 and out3["elements"] == []


def test_11_mcp_tools_include_read_monitors_in_read_only_mode(tmp_path: Path) -> None:
    async def _check() -> None:
        async def _deny(_req: Any) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="readonly_test")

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
            assert "read_monitors" in kinds

            # Even after revoking One-Time Auth into read_only_mode, `read_monitors` MUST SUCCEED!
            await rt.local_grant_one_time_auth(
                client_name="test", scope="all", duration_mode="session", require_confirm=False
            )
            rt.auth.revoke_one_time(reason="test_ro")
            res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "read_monitors", "include_cursor": True}],
                verify_after=False,
            )
            assert res["ok"] is True
            mres = res["results"][0]["monitors_result"]
            assert mres["monitor_count"] >= 1
            assert mres["monitors"][0]["scale_percent"] >= 100
        finally:
            await rt.shutdown()

    asyncio.run(_check())

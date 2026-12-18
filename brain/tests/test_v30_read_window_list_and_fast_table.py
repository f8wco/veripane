from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.config import BrainConfig
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import UiaElementInfo
from veripane_brain.setup_cli import main as cli_main
from veripane_brain.table_reader import _finalize_table, cluster_elements_into_table
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.window_manager import (
    WindowEntry,
    execute_read_window_list,
    parse_read_window_list_spec,
)


def test_parse_read_window_list_spec_and_tier3_oracle_protection() -> None:
    s = parse_read_window_list_spec(
        {"kind": "read_window_list", "process_name": "notepad", "include_minimized": False, "max_windows": 20}
    )
    assert s.process_name == "notepad" and s.include_minimized is False and s.max_windows == 20

    for bad in (
        {"kind": "read_window_list", "unknown": 1},
        {"kind": "read_window_list", "max_windows": 0},
        {"kind": "read_window_list", "monitor_index": -1},
        {"kind": "read_window_list", "include_minimized": "yes"},
    ):
        with pytest.raises(ValueError):
            parse_read_window_list_spec(bad)

    mock_wins = [
        WindowEntry(
            hwnd=101, pid=10, process_name="notepad.exe", window_title="Notes.txt - Notepad",
            bbox_norm=(50, 50, 500, 500), is_minimized=False, is_foreground=True,
            monitor_index=0, blocked_tier3=False, requires_session_tier1=False, raw_title="Notes.txt - Notepad",
        ),
        WindowEntry(
            hwnd=202, pid=20, process_name="keepass.exe", window_title="[REDACTED Tier-3 Window]",
            bbox_norm=(100, 100, 400, 400), is_minimized=False, is_foreground=False,
            monitor_index=0, blocked_tier3=True, requires_session_tier1=False, raw_title="SecretBankVault",
        ),
        WindowEntry(
            hwnd=303, pid=30, process_name="msedge.exe", window_title="Docs - Edge",
            bbox_norm=(0, 0, 0, 0), is_minimized=True, is_foreground=False,
            monitor_index=1, blocked_tier3=False, requires_session_tier1=True, raw_title="Docs - Edge",
        ),
    ]

    async def _run() -> None:
        # 1. Full list counts redacted Tier-3 window cleanly & never leaks raw_title
        out_all = await execute_read_window_list(
            parse_read_window_list_spec({"kind": "read_window_list"}),
            monitor=None,
            is_emergency_stopped=lambda: False,
            list_fn=lambda: mock_wins,
        )
        assert out_all.ok is True and out_all.window_count == 3 and out_all.redacted_count == 1
        assert out_all.foreground_hwnd == 101
        assert all("SecretBankVault" not in json.dumps(w) for w in out_all.windows)

        # 2. Zero-oracle protection: title_contains NEVER matches against Tier-3 raw_title!
        out_oracle = await execute_read_window_list(
            parse_read_window_list_spec(
                {"kind": "read_window_list", "title_contains": "SecretBankVault", "require_match": True}
            ),
            monitor=None,
            is_emergency_stopped=lambda: False,
            list_fn=lambda: mock_wins,
        )
        assert out_oracle.ok is False and out_oracle.status == "no_match" and out_oracle.window_count == 0

        # 3. Friendly process alias + include_minimized=False
        out_np = await execute_read_window_list(
            parse_read_window_list_spec({"kind": "read_window_list", "process_name": "记事本"}),
            monitor=None,
            is_emergency_stopped=lambda: False,
            list_fn=lambda: mock_wins,
        )
        assert out_np.ok is True and out_np.window_count == 1 and out_np.windows[0]["hwnd"] == 101

        out_no_min = await execute_read_window_list(
            parse_read_window_list_spec({"kind": "read_window_list", "include_minimized": False}),
            monitor=None,
            is_emergency_stopped=lambda: False,
            list_fn=lambda: mock_wins,
        )
        assert out_no_min.window_count == 2

        # 4. EMERGENCY_STOP blocks immediately
        out_es = await execute_read_window_list(
            parse_read_window_list_spec({"kind": "read_window_list"}),
            monitor=None,
            is_emergency_stopped=lambda: True,
            list_fn=lambda: mock_wins,
        )
        assert out_es.ok is False and out_es.status == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_mcp_schema_11_tools_readonly_allowed_cli_and_linter(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    async def _run() -> None:
        cfg = BrainConfig()
        cfg.ipc.port = 0
        cfg.safety.auto_prompt_one_time_auth = True

        runtime = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=True,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            enable_hud=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
        )
        try:
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            assert "ReadWindowListAction" in schema_str and "read_window_list" in schema_str

            # Revoke One-Time Auth into read_only_mode -> read_window_list MUST STILL SUCCEED!
            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_readonly")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "read_window_list", "max_windows": 20}]
            )
            assert res_ro["status"] != "read_only_mode"
            assert res_ro["ok"] is True
            assert _extract_step_duration_ms({"window_list_result": {"elapsed_ms": 5.4}}) == 5.4
        finally:
            await runtime.shutdown()

    asyncio.run(_run())

    rep = validate_playbook_payload(
        {"name": "win_pb", "actions": [{"kind": "read_window_list", "process_name": "notepad"}]},
        strict=True,
    )
    assert rep["ok"] is True and rep["semantic_ratio"] == 1.0

    # CLI `veripane windows --json` runs cleanly with exit code 0
    rc = cli_main(["windows", "--max", "10", "--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is True and isinstance(parsed["windows"], list)


def test_fast_secret_scanner_and_table_reader_parity() -> None:
    # Construct synthetic secret strings dynamically so no literal credential exists in source
    s_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
    s_aws = "AKIA" + "0123456789ABCDEF"
    s_sk = "sk-" + "aBcDeFgHiJkLmNoPqRsTuVwXyZ12"
    s_pk = "-----BEGIN " + "RSA PRIVATE KEY-----"

    assert contains_sensitive_secret("OK") == ""
    assert contains_sensitive_secret("0x00000000FED10000-0x00000000FED17FFF") == ""
    assert contains_sensitive_secret(s_gh) == "github_token"
    assert contains_sensitive_secret(s_aws) == "aws_access_key"
    assert contains_sensitive_secret(s_sk) == "openai_like_key"
    assert contains_sensitive_secret(s_pk) == "private_key_block"

    els = [
        UiaElementInfo(name="ColA", control_type="HeaderItem", automation_id="", bbox_norm=(10, 20, 120, 40), bbox_px=(0, 0, 0, 0), is_enabled=True),
        UiaElementInfo(name="ColB", control_type="HeaderItem", automation_id="", bbox_norm=(150, 20, 300, 40), bbox_px=(0, 0, 0, 0), is_enabled=True),
        UiaElementInfo(name="Row1", control_type="ListItem", automation_id="", bbox_norm=(10, 60, 120, 76), bbox_px=(0, 0, 0, 0), is_enabled=True),
        UiaElementInfo(name=s_gh, control_type="ListItem", automation_id="", bbox_norm=(150, 60, 300, 76), bbox_px=(0, 0, 0, 0), is_enabled=True),
    ]
    h, rows, recs, red = cluster_elements_into_table(els, max_rows=20)
    assert h == ["ColA", "ColB"] and rows == [["Row1", "[REDACTED]"]] and recs == [{"ColA": "Row1", "ColB": "[REDACTED]"}] and red == 1

    h2, rows2, recs2, red2 = _finalize_table(["K", "V"], [["a", s_aws], ["b", "safe"]], max_rows=20)
    assert h2 == ["K", "V"] and rows2 == [["a", "[REDACTED]"], ["b", "safe"]] and red2 == 1

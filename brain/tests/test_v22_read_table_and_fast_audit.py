"""Unit tests for v0.22.0: 17th primitive `read_table` and O(1) reverse-chunk JSONL audit reader."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.audit import AuditLogger, iter_lines_reverse
from veripane_brain.audit_replay import load_audit_entries
from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.table_reader import (
    cluster_elements_into_table,
    execute_read_table,
    parse_read_table_spec,
)
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.win_ocr import OcrBox


def _cell(name: str, ctype: str, bbox: tuple[int, int, int, int]) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=ctype,
        automation_id="",
        bbox_norm=bbox,
        bbox_px=bbox,
        is_enabled=True,
    )


def test_parse_read_table_spec_validation() -> None:
    s = parse_read_table_spec(
        {"kind": "read_table", "source": "auto", "max_rows": 30, "filter": "OS|RAM", "match_mode": "regex"}
    )
    assert s.source == "auto" and s.max_rows == 30 and s.compiled_regex is not None

    with pytest.raises(ValueError, match="source"):
        parse_read_table_spec({"kind": "read_table", "source": "magic"})

    with pytest.raises(ValueError, match="invalid regex"):
        parse_read_table_spec({"kind": "read_table", "filter": "[unclosed", "match_mode": "regex"})

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_table_spec({"kind": "read_table", "bogus": 1})


def test_cluster_elements_into_table_headers_filter_and_secret_redaction() -> None:
    synth_tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6"
    els = [
        _cell("项目", "HeaderItem", (100, 60, 350, 76)),
        _cell("值", "HeaderItem", (360, 60, 700, 76)),
        _cell("操作系统", "Text", (100, 90, 350, 106)),
        _cell("Windows 11 Pro", "Text", (360, 92, 700, 108)),
        _cell("物理内存", "Text", (100, 120, 350, 136)),
        _cell("32.0 GB", "Text", (360, 121, 700, 137)),
        _cell("凭证行", "Text", (100, 150, 350, 166)),
        _cell(synth_tok, "Text", (360, 151, 700, 167)),
    ]
    headers, rows, records, redacted = cluster_elements_into_table(els)
    assert headers == ["项目", "值"]
    assert len(rows) == 3
    assert redacted == 1
    assert rows[2] == ["凭证行", "[REDACTED]"]
    assert records[0] == {"项目": "操作系统", "值": "Windows 11 Pro"}
    assert records[1] == {"项目": "物理内存", "值": "32.0 GB"}
    assert synth_tok not in json.dumps(records)

    # Filter test
    spec_f = parse_read_table_spec({"kind": "read_table", "filter": "操作系统|内存", "match_mode": "regex"})
    _, f_rows, f_recs, _ = cluster_elements_into_table(
        els, filter_pattern=spec_f.filter, match_mode=spec_f.match_mode, compiled_regex=spec_f.compiled_regex
    )
    assert len(f_rows) == 2
    assert f_recs[0]["项目"] == "操作系统" and f_recs[1]["项目"] == "物理内存"


def test_execute_read_table_tier3_estop_and_ocr_enrichment() -> None:
    cfg = BrainConfig()
    gk = PreActionGatekeeper(cfg.safety, auth_manager=AuthorizationManager())

    fg_ok = ForegroundWindowInfo(hwnd=11, pid=22, process_name="msinfo32.exe", window_title="系统信息")
    fg_t3 = ForegroundWindowInfo(hwnd=33, pid=44, process_name="1password.exe", window_title="1Password Vault")

    class _FakeFrames:
        def peek(self) -> Any:
            return SimpleNamespace(image_base64="ZmFrZQ==")

        async def wait_next(self, timeout: float = 1.0) -> Any:
            return self.peek()

    class _FakeIpc:
        def __init__(self, fg: ForegroundWindowInfo, els: list[UiaElementInfo]) -> None:
            self.fg = fg
            self.els = els
            self.frames = _FakeFrames()
            self.hello = None

        async def request_uia(self, max_elements: int = 180) -> Any:
            return SimpleNamespace(foreground=self.fg, elements=self.els)

        async def request_frame(self) -> None:
            pass

    # 1. Tier-3 sensitive window -> hard-redacted & denied!
    r_t3 = asyncio.run(
        execute_read_table(
            parse_read_table_spec({"kind": "read_table"}),
            ipc=_FakeIpc(fg_t3, [_cell("Secret", "Text", (10, 10, 100, 30))]),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_t3.ok is False and r_t3.status == "denied" and r_t3.redacted is True and r_t3.rows == []

    # 2. E-Stop blocks cleanly
    r_es = asyncio.run(
        execute_read_table(
            parse_read_table_spec({"kind": "read_table"}),
            ipc=_FakeIpc(fg_ok, []),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
    )
    assert r_es.ok is False and r_es.status == "blocked_by_emergency_stop"

    # 3. Single-column Win32 ListItem UIA triggers `auto` OCR enrichment to produce 2-column table!
    uia_1col = [
        _cell("操作系统名称", "ListItem", (340, 90, 600, 106)),
        _cell("系统名称", "ListItem", (340, 110, 600, 126)),
    ]

    def _fake_ocr(_b64: str, _hwnd: int, _mon: Any) -> Any:
        boxes = [
            OcrBox(text="项目", raw_text="项目", bbox_norm=(340, 65, 420, 80), bbox_px=(340, 65, 420, 80)),
            OcrBox(text="值", raw_text="值", bbox_norm=(610, 65, 680, 80), bbox_px=(610, 65, 680, 80)),
            OcrBox(text="操作系统名称", raw_text="操作系统名称", bbox_norm=(340, 91, 480, 105), bbox_px=(340, 91, 480, 105)),
            OcrBox(text="Microsoft Windows 11 Pro", raw_text="Microsoft Windows 11 Pro", bbox_norm=(610, 91, 880, 105), bbox_px=(610, 91, 880, 105)),
            OcrBox(text="系统名称", raw_text="系统名称", bbox_norm=(340, 111, 450, 125), bbox_px=(340, 111, 450, 125)),
            OcrBox(text="AIPC", raw_text="AIPC", bbox_norm=(610, 111, 700, 125), bbox_px=(610, 111, 700, 125)),
        ]
        return SimpleNamespace(ok=True, boxes=boxes)

    r_hyb = asyncio.run(
        execute_read_table(
            parse_read_table_spec({"kind": "read_table", "source": "auto"}),
            ipc=_FakeIpc(fg_ok, uia_1col),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            ocr_fn=_fake_ocr,
        )
    )
    assert r_hyb.ok is True
    assert r_hyb.source_used == "com_uia+win_ocr"
    assert r_hyb.headers == ["项目", "值"]
    assert r_hyb.column_count == 2
    assert r_hyb.records == [
        {"项目": "操作系统名称", "值": "Microsoft Windows 11 Pro"},
        {"项目": "系统名称", "值": "AIPC"},
    ]


def test_mcp_runtime_read_table_readonly_and_11_tools(tmp_path: Path) -> None:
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
        )
        try:
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            schema_str = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            assert "ReadTableAction" in schema_str and "read_table" in schema_str

            # Revoke One-Time Auth -> read_only_mode -> `read_table` MUST still work (read-only!)
            runtime.auth.revoke_one_time(reason="test_revoke")
            res = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "read_table", "source": "uia", "max_rows": 10}]
            )
            assert res["ok"] is True
            assert res["results"][0]["table_result"]["status"] == "ok"
            assert _extract_step_duration_ms(res["results"][0]) >= 0.0
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_reverse_jsonl_tail_reader_utf8_boundaries_and_filtering(tmp_path: Path) -> None:
    log_p = tmp_path / "large_utf8.jsonl"
    # Write >48 KB with multi-byte Chinese text, CRLF, empty lines, and a corrupt line
    with log_p.open("wb") as f:
        for i in range(400):
            tool = "desktop_perform_actions" if (i % 4 == 0) else "screen_observe"
            sid = "sess-target" if (i % 3 == 0) else "sess-other"
            obj = {
                "timestamp_ms": 1700000000000 + i,
                "tool": tool,
                "session_id": sid,
                "ok": True,
                "details": {"idx": i, "cn": f"中文边界测试_{i}_" + "汉" * 25},
            }
            f.write((json.dumps(obj, ensure_ascii=False) + "\r\n").encode("utf-8"))
            if i == 250:
                f.write(b"\r\n{corrupt_json_line\n")

    # Small chunk_size (127 bytes) deliberately splits multi-byte UTF-8 sequences across chunks!
    rev_lines = list(iter_lines_reverse(log_p, chunk_size=127))
    assert len(rev_lines) == 401

    al = AuditLogger(log_p)
    rec25 = al.recent(limit=25)
    assert [e["details"]["idx"] for e in rec25] == list(range(375, 400))
    assert all("汉" * 25 in e["details"]["cn"] for e in rec25)

    filtered = load_audit_entries(log_p, limit=15, session_id="sess-target", tool_filter="desktop_perform_actions")
    expected_idxs = [i for i in range(400) if (i % 4 == 0 and i % 3 == 0)][-15:]
    assert [e["details"]["idx"] for e in filtered] == expected_idxs


def test_execute_read_table_native_com_uia_table_headers_records_and_redaction() -> None:
    fake_secret = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    fg = ForegroundWindowInfo(hwnd=424242, pid=200, process_name="msinfo32.exe", window_title="系统信息")

    class _MiniIpc:
        hello = None

        async def request_uia(self, max_elements: int = 180) -> Any:
            return SimpleNamespace(foreground=fg, elements=[])

    gk = PreActionGatekeeper(BrainConfig().safety, auth_manager=AuthorizationManager())

    def _native_ext(hwnd: int, max_rows: int) -> tuple[list[str], list[list[str]]]:
        assert hwnd == 424242
        assert max_rows >= 120
        return (
            ["项目", "值"],
            [
                ["操作系统名称", "Microsoft Windows 11 专业版"],
                ["系统名称", "AIPC"],
                ["API Token", fake_secret],
                ["系统类型", "基于 x64 的电脑"],
            ],
        )

    out = asyncio.run(
        execute_read_table(
            parse_read_table_spec(
                {
                    "kind": "read_table",
                    "source": "auto",
                    "filter": "系统名称|API Token|操作系统",
                    "match_mode": "regex",
                    "max_rows": 10,
                    "require_match": True,
                }
            ),
            ipc=_MiniIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            ocr_fn=None,
            table_extractor_fn=_native_ext,
        )
    )
    assert out.ok is True
    assert out.source_used == "com_uia_table"
    assert out.headers == ["项目", "值"]
    assert out.row_count == 3
    assert out.column_count == 2
    assert out.redacted_cells == 1
    assert out.records[0] == {"项目": "操作系统名称", "值": "Microsoft Windows 11 专业版"}
    assert out.records[1] == {"项目": "系统名称", "值": "AIPC"}
    assert out.records[2] == {"项目": "API Token", "值": "[REDACTED]"}
    assert fake_secret not in str(out.to_public_dict())

"""Unit tests for VeriPane v0.66.0 (Round 64 — 61 Zero-Coordinate Semantic Primitives!):
1. 61st Zero-Coordinate Semantic Primitive: `kind: "read_printer_status"`
   (Microsoft-signed `winspool.drv` `EnumPrintersW` + `GetDefaultPrinterW`, zero UNC host/share,
    zero IPv4/port/location/job-title PII, read-only safe, Tier-3 & E-Stop shielded).
2. Accelerated O(N log N) sweep-line `_zorder_rect_union_area` / `_rect_union_area` (O(1) 2-rect fast path
   + sorted active y-intervals) and pre-bound DLL + TLS `read_win32_window_zorder`.
"""

from __future__ import annotations

import asyncio
import json
import random
import sys
from types import SimpleNamespace
from typing import Any

import pytest

from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadPrinterStatusSpec,
    _zorder_rect_union_area,
    execute_read_printer_status,
    parse_read_printer_status_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import (
    _ACTION_ITEM_JSON_SCHEMA,
    _MCP_SEMANTIC_PARSERS,
    _READ_ONLY_SPEC_TYPES,
    _SELF_GROUNDING_SPEC_TYPES,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _STEP_DURATION_KEYS, render_trace_html
from veripane_core_py import uia


def _make_ipc(proc: str = "notepad.exe", title: str = "Untitled - Notepad", hwnd: int = 1001) -> Any:
    fg = ForegroundWindowInfo(hwnd=hwnd, pid=4242, process_name=proc, window_title=title)
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0) -> Any:
            return snap

    return _FakeIpc()


def _naive_rect_union_area(rects: list[tuple[int, int, int, int]]) -> int:
    if not rects:
        return 0
    xs = sorted({x for r in rects for x in (r[0], r[2])})
    total = 0
    for i in range(len(xs) - 1):
        xa, xb = xs[i], xs[i + 1]
        if xb <= xa:
            continue
        ys = sorted((r[1], r[3]) for r in rects if r[0] <= xa and r[2] >= xb and r[3] > r[1])
        if not ys:
            continue
        cs, ce = ys[0]
        cy = 0
        for s, e in ys[1:]:
            if s <= ce:
                if e > ce:
                    ce = e
            else:
                cy += ce - cs
                cs, ce = s, e
        total += (xb - xa) * (cy + ce - cs)
    return total


def test_parse_read_printer_status_spec_validation() -> None:
    sp = parse_read_printer_status_spec(
        {
            "kind": "read_printer_status",
            "name_filter": "PDF",
            "max_printers": 10,
            "expect_default_printer": True,
            "expect_default_ready": True,
            "expect_min_ready_count": 1,
            "expect_max_queued_jobs": 5,
            "expect_no_errors": True,
            "expect_printer_present": "Microsoft Print to PDF",
        }
    )
    assert isinstance(sp, ReadPrinterStatusSpec)
    assert sp.name_filter == "PDF"
    assert sp.max_printers == 10
    assert sp.expect_no_errors is True

    with pytest.raises(ValueError, match="unknown field"):
        parse_read_printer_status_spec({"kind": "read_printer_status", "include_job_titles": True})
    with pytest.raises(ValueError, match="integer in \\[1, 50\\]"):
        parse_read_printer_status_spec({"kind": "read_printer_status", "max_printers": 0})
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_printer_status_spec(
            {"kind": "read_printer_status", "expect_default_ready": "yes"}  # type: ignore[dict-item]
        )


def test_execute_read_printer_status_happy_sanitization_assertions_and_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample_raw = {
        "default_printer_configured": True,
        "default_printer_name": r"\\CORP-PRINT01\Finance_HP_10.20.30.40",
        "default_printer_ready": True,
        "printer_count": 2,
        "printers": [
            {
                "name": r"\\CORP-PRINT01\Finance_HP_10.20.30.40",
                "is_default": True,
                "is_local": False,
                "is_network": True,
                "is_shared": True,
                "is_fax": False,
                "is_virtual_pdf_or_xps": False,
                "is_offline": False,
                "is_paused": False,
                "has_error": False,
                "is_ready": True,
                "status_flags": ["ready"],
                "jobs_count": 2,
            },
            {
                "name": "Microsoft Print to PDF",
                "is_default": False,
                "is_local": True,
                "is_network": False,
                "is_shared": False,
                "is_fax": False,
                "is_virtual_pdf_or_xps": True,
                "is_offline": False,
                "is_paused": False,
                "has_error": False,
                "is_ready": True,
                "status_flags": ["ready"],
                "jobs_count": 0,
            },
        ],
    }
    sample_error = {
        "default_printer_configured": True,
        "default_printer_name": "Office Laser 192.168.1.55",
        "default_printer_ready": False,
        "printer_count": 1,
        "printers": [
            {
                "name": "Office Laser 192.168.1.55",
                "is_default": True,
                "is_offline": False,
                "is_paused": False,
                "has_error": True,
                "is_ready": False,
                "status_flags": ["paper_jam", "error"],
                "jobs_count": 7,
            }
        ],
    }

    async def _run() -> None:
        # 1. Happy path + UNC/IPv4 redaction verified!
        out = await execute_read_printer_status(
            parse_read_printer_status_spec(
                {
                    "kind": "read_printer_status",
                    "expect_default_printer": True,
                    "expect_default_ready": True,
                    "expect_min_ready_count": 2,
                    "expect_max_queued_jobs": 5,
                    "expect_no_errors": True,
                    "expect_printer_present": "Print to PDF",
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_printer_status_fn=lambda _cap: sample_raw,
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.ready_count == 2
        assert out.total_queued_jobs == 2
        pub_txt = json.dumps(out.to_public_dict())
        assert "CORP-PRINT01" not in pub_txt
        assert "10.20.30.40" not in pub_txt
        assert "[REDACTED_UNC]" in pub_txt

        # 2. Error printer detection + IPv4 redaction
        out_err = await execute_read_printer_status(
            parse_read_printer_status_spec(
                {"kind": "read_printer_status", "expect_no_errors": True}
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_printer_status_fn=lambda _cap: sample_error,
        )
        assert out_err.ok is False
        assert out_err.error_code == "printer_errors_detected"
        assert "192.168.1.55" not in json.dumps(out_err.to_public_dict())
        assert "[REDACTED_IP]" in out_err.default_printer_name

        # 3. Tier-3 foreground hard block BEFORE touching winspool.drv!
        called = False

        def _should_not_call(_cap: int) -> dict[str, Any]:
            nonlocal called
            called = True
            return sample_raw

        out_t3 = await execute_read_printer_status(
            parse_read_printer_status_spec({"kind": "read_printer_status"}),
            ipc=_make_ipc(proc="1password.exe", title="1Password Vault"),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_printer_status_fn=_should_not_call,
        )
        assert out_t3.ok is False
        assert out_t3.status == "denied"
        assert out_t3.redacted is True
        assert called is False

        # 4. EMERGENCY_STOP hard block
        out_es = await execute_read_printer_status(
            parse_read_printer_status_spec({"kind": "read_printer_status"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_printer_status_fn=_should_not_call,
        )
        assert out_es.ok is False
        assert out_es.blocked_by_emergency_stop is True
        assert out_es.error_code == "emergency_stop_active"

        # 5. All assertion failure codes
        cases = [
            ({"expect_default_printer": False}, "printer_default_presence_mismatch"),
            ({"expect_default_ready": False}, "printer_default_ready_mismatch"),
            ({"expect_min_ready_count": 5}, "printer_ready_count_below_min"),
            ({"expect_max_queued_jobs": 1}, "printer_queued_jobs_exceeded"),
            ({"expect_no_errors": False}, "printer_expected_error_absent"),
            ({"expect_printer_present": "Zebra Thermal 9000"}, "printer_not_found"),
        ]
        for extra, exp_code in cases:
            r = await execute_read_printer_status(
                parse_read_printer_status_spec({"kind": "read_printer_status", **extra}),
                ipc=_make_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_printer_status_fn=lambda _cap: sample_raw,
            )
            assert r.ok is False
            assert r.error_code == exp_code

        # 6. Unavailable spooler
        out_unav = await execute_read_printer_status(
            parse_read_printer_status_spec({"kind": "read_printer_status"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_printer_status_fn=lambda _cap: None,
        )
        assert out_unav.ok is False
        assert out_unav.status == "unavailable"
        assert out_unav.error_code == "printer_status_unavailable"

    asyncio.run(_run())


def test_mcp_61_primitives_wiring_linter_and_trace_parity() -> None:
    assert len(_SEMANTIC_PARSERS) >= 61
    assert "read_printer_status" in _SEMANTIC_PARSERS
    assert set(_MCP_SEMANTIC_PARSERS.keys()) == set(_SEMANTIC_PARSERS.keys())
    assert ReadPrinterStatusSpec in _READ_ONLY_SPEC_TYPES
    assert ReadPrinterStatusSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "printer_status_result" in _STEP_DURATION_KEYS

    titles = {
        item.get("title")
        for item in (_ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or [])
    }
    assert "ReadPrinterStatusAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v66-printer-check",
            "actions": [
                {
                    "kind": "read_printer_status",
                    "expect_no_errors": True,
                }
            ],
        }
    )
    assert lint["ok"] is True

    html_doc = render_trace_html(
        "v66-trace",
        {
            "ok": True,
            "status": "ok",
            "results": [
                {
                    "step": 1,
                    "action": {"kind": "read_printer_status"},
                    "ok": True,
                    "message": "2 printers ready",
                    "printer_status_result": {"ok": True, "printer_count": 2, "elapsed_ms": 2.4},
                }
            ],
        },
    )
    assert "read_printer_status" in html_doc
    assert "2.4 ms" in html_doc


def test_fast_sweep_line_rect_union_exactness_and_windows_printer_live() -> None:
    rng = random.Random(2026)
    for sz in (0, 1, 2, 3, 5, 12, 25, 40):
        for _ in range(10):
            rects = [
                (rng.randint(-120, 600), rng.randint(-120, 600), rng.randint(-120, 800), rng.randint(-120, 800))
                for _ in range(sz)
            ]
            exp = _naive_rect_union_area(rects)
            assert _zorder_rect_union_area(rects) == exp
            assert uia._rect_union_area(rects) == exp

    if sys.platform == "win32":
        res = uia.read_win32_printer_status()
        assert res is not None
        assert isinstance(res["printer_count"], int) and res["printer_count"] >= 0
        assert isinstance(res["total_queued_jobs"], int) and res["total_queued_jobs"] >= 0

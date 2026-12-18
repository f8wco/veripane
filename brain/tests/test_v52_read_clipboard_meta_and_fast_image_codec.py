"""Unit tests for VeriPane v0.52.0 (Milestone Round 50):
- 47th Zero-Coordinate Semantic Primitive: `read_clipboard_meta` (read-only safe, zero raw text exposure)
- Optimized `core_py` & `brain` `image_codec.py` (`SHCreateMemStream` + positive-stride 3-plane BGRA<->RGB swizzle)
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.control_state import (
    ReadClipboardMetaSpec,
    execute_read_clipboard_meta,
    parse_read_clipboard_meta_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.image_codec import (
    decode_image_rgb as brain_decode_rgb,
    encode_jpeg_rgb as brain_encode_jpeg,
    encode_png_rgb as brain_encode_png,
)
from veripane_brain.mcp_server import _ACTION_ITEM_JSON_SCHEMA, VeriPanePluginRuntime
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import ForegroundWindowInfo, UiaSnapshotEvent
from veripane_brain.trace_report import _STEP_DURATION_KEYS
from veripane_core_py.image_codec import (
    decode_image_rgb as core_decode_rgb,
    encode_jpeg_rgb as core_encode_jpeg,
    encode_png_rgb as core_encode_png,
)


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
            request_id="req-v52",
            foreground=self._fg,
            elements=[],
        )


def test_parse_read_clipboard_meta_spec_validation() -> None:
    s0 = parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta"})
    assert s0 == ReadClipboardMetaSpec(
        expect_non_empty=False,
        expect_has_format="",
        expect_min_sequence=None,
        expect_sequence_changed_from=None,
        expect_owner_process="",
        max_files=20,
    )

    s1 = parse_read_clipboard_meta_spec(
        {
            "kind": "read_clipboard_meta",
            "expect_non_empty": True,
            "expect_has_format": "TEXT",
            "expect_min_sequence": 100,
            "expect_sequence_changed_from": 99,
            "expect_owner_process": "notepad.exe",
            "max_files": 10,
        }
    )
    assert s1.expect_non_empty is True
    assert s1.expect_has_format == "text"
    assert s1.expect_min_sequence == 100
    assert s1.expect_sequence_changed_from == 99
    assert s1.expect_owner_process == "notepad.exe"
    assert s1.max_files == 10

    with pytest.raises(ValueError, match="unexpected field"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "return_raw_text": True})

    with pytest.raises(ValueError, match="expect_has_format"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_has_format": "audio"})

    with pytest.raises(ValueError, match="expect_min_sequence"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_min_sequence": -1})

    with pytest.raises(ValueError, match="expect_min_sequence"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_min_sequence": True})

    with pytest.raises(ValueError, match="expect_sequence_changed_from"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_sequence_changed_from": -5})

    with pytest.raises(ValueError, match="max_files"):
        parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "max_files": 101})


def test_execute_read_clipboard_meta_assertions_and_zero_raw_text() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
    ipc = _FakeIpc()

    sample_meta: dict[str, Any] = {
        "sequence_number": 420,
        "is_empty": False,
        "format_count": 3,
        "format_ids": [13, 16, 49312],
        "format_names": ["CF_UNICODETEXT", "CF_LOCALE", "HTML Format"],
        "has_text": True,
        "has_image": False,
        "has_files": False,
        "has_html": True,
        "has_rtf": False,
        "text_char_count": 23,
        "image_width": None,
        "image_height": None,
        "image_bit_count": None,
        "file_count": 0,
        "file_paths": [],
        "owner_hwnd": 1001,
        "owner_pid": 2002,
        "owner_process_name": "notepad.exe",
        "owner_window_title": "Notes - Notepad",
        "clipboard_open_ok": True,
    }

    async def _run() -> None:
        out = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec(
                {
                    "kind": "read_clipboard_meta",
                    "expect_non_empty": True,
                    "expect_has_format": "html",
                    "expect_min_sequence": 400,
                    "expect_sequence_changed_from": 419,
                    "expect_owner_process": "notepad",
                }
            ),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: sample_meta,
        )
        assert out.ok is True
        assert out.status == "ok"
        pub = out.to_public_dict()
        assert pub["sequence_number"] == 420
        assert pub["text_char_count"] == 23
        assert pub["has_text"] is True
        assert pub["has_html"] is True
        assert pub["owner_process_name"] == "notepad.exe"
        # Privacy contract: raw text is NEVER part of the schema!
        assert "text" not in pub
        assert "raw_text" not in pub
        assert "content" not in pub

        # Format mismatch
        miss = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_has_format": "image"}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: sample_meta,
        )
        assert miss.ok is False
        assert miss.error_code == "clipboard_format_missing"

        # Sequence unchanged
        unchg = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_sequence_changed_from": 420}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: sample_meta,
        )
        assert unchg.ok is False
        assert unchg.error_code == "clipboard_sequence_unchanged"

        # Sequence too low
        low = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_min_sequence": 500}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: sample_meta,
        )
        assert low.ok is False
        assert low.error_code == "clipboard_sequence_too_low"

        # Owner mismatch
        own = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_owner_process": "msedge.exe"}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: sample_meta,
        )
        assert own.ok is False
        assert own.error_code == "clipboard_owner_mismatch"

        # Empty assertion
        empty_meta = dict(sample_meta, is_empty=True, format_count=0, format_names=[], has_text=False)
        emp = await execute_read_clipboard_meta(
            parse_read_clipboard_meta_spec({"kind": "read_clipboard_meta", "expect_non_empty": True}),
            ipc=ipc,
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: empty_meta,
        )
        assert emp.ok is False
        assert emp.error_code == "clipboard_empty"

    asyncio.run(_run())


def test_execute_read_clipboard_meta_tier3_foreground_owner_sensitive_files_and_estop() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    async def _run() -> None:
        # 1. EMERGENCY_STOP aborts immediately
        estop = await execute_read_clipboard_meta(
            ReadClipboardMetaSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
        )
        assert estop.ok is False
        assert estop.blocked_by_emergency_stop is True
        assert estop.status == "blocked_by_emergency_stop"

        # 2. Tier-3 foreground window blocks BEFORE reading clipboard!
        called = False

        def _should_not_run(_mf: int) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

        fg_pm = ForegroundWindowInfo(hwnd=9, pid=99, process_name="1Password.exe", window_title="1Password Vault")
        denied_fg = await execute_read_clipboard_meta(
            ReadClipboardMetaSpec(),
            ipc=_FakeIpc(fg_pm),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=_should_not_run,
        )
        assert denied_fg.ok is False
        assert denied_fg.status == "denied"
        assert denied_fg.redacted is True
        assert called is False

        # 3. Tier-3 clipboard OWNER (KeePass) blocked even when Notepad is in foreground!
        kp_meta = {
            "sequence_number": 77,
            "is_empty": False,
            "format_count": 1,
            "format_names": ["CF_UNICODETEXT"],
            "has_text": True,
            "text_char_count": 32,
            "owner_hwnd": 555,
            "owner_pid": 666,
            "owner_process_name": "KeePass.exe",
            "owner_window_title": "KeePass - Secrets.kdbx",
        }
        denied_owner = await execute_read_clipboard_meta(
            ReadClipboardMetaSpec(),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: kp_meta,
        )
        assert denied_owner.ok is False
        assert denied_owner.status == "denied"
        assert denied_owner.redacted is True
        assert denied_owner.text_char_count is None
        assert denied_owner.format_names == []

        # 4. Sensitive CF_HDROP paths are redacted and full directory paths are stripped to basenames
        files_meta = {
            "sequence_number": 88,
            "is_empty": False,
            "format_count": 1,
            "format_names": ["CF_HDROP"],
            "has_files": True,
            "file_count": 3,
            "file_paths": [
                r"C:\Users\Alice\Documents\quarterly_report.pdf",
                r"C:\Users\Alice\.ssh\id_ed25519",
                r"C:\Users\Alice\app\.env",
            ],
            "owner_process_name": "explorer.exe",
            "owner_window_title": "Documents",
        }
        out_files = await execute_read_clipboard_meta(
            ReadClipboardMetaSpec(expect_has_format="files"),
            ipc=_FakeIpc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_clipboard_meta_fn=lambda _mf: files_meta,
        )
        assert out_files.ok is True
        assert out_files.file_count == 3
        assert out_files.file_basenames == ["quarterly_report.pdf", "[REDACTED]", "[REDACTED]"]
        assert out_files.redacted_files == 2
        assert out_files.redacted is True
        assert all("Alice" not in b for b in out_files.file_basenames)

    asyncio.run(_run())


def test_mcp_schema_linter_trace_and_readonly_mode_for_read_clipboard_meta(tmp_path: Path) -> None:
    titles = [entry.get("title") for entry in _ACTION_ITEM_JSON_SCHEMA["oneOf"]]
    assert "ReadClipboardMetaAction" in titles
    assert "clipboard_meta_result" in _STEP_DURATION_KEYS

    lint = validate_playbook_payload(
        {
            "name": "v52-clipboard-meta-check",
            "actions": [
                {
                    "kind": "read_clipboard_meta",
                    "expect_non_empty": True,
                    "expect_has_format": "text",
                }
            ],
        }
    )
    assert lint["ok"] is True
    assert lint["errors"] == []

    # Verify read_only_mode permits read_clipboard_meta without One-Time Auth!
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
            actions=[{"kind": "read_clipboard_meta"}],
            verify_after=False,
        )
        # Must NOT return read_only_mode block!
        assert res.get("status") != "read_only_mode"
        if sys.platform == "win32":
            assert res.get("ok") is True
            cm = (res["results"][0]).get("clipboard_meta_result") or {}
            assert cm.get("status") == "ok"
            assert isinstance(cm.get("sequence_number"), int)
            assert "text" not in cm

    asyncio.run(_run())


def test_fast_image_codec_roundtrip_and_color_channel_parity() -> None:
    """Proves SHCreateMemStream + positive-stride 3-plane BGRA<->RGB swizzle preserve exact R/G/B channels."""
    img = np.zeros((120, 160, 3), dtype=np.uint8)
    img[:60, :80] = (220, 30, 40)      # Red top-left
    img[:60, 80:] = (30, 210, 40)      # Green top-right
    img[60:, :80] = (30, 40, 220)      # Blue bottom-left
    img[60:, 80:] = (240, 230, 40)     # Yellow bottom-right

    # Non-contiguous RGB view (simulating DXGI BGRA[:,:,:3] slice)
    rgba = np.empty((120, 160, 4), dtype=np.uint8)
    rgba[:, :, :3] = img
    rgba[:, :, 3] = 255
    non_contig_rgb = rgba[:, :, :3]
    assert not non_contig_rgb.flags["C_CONTIGUOUS"]

    for enc_jpeg, enc_png, dec_rgb in (
        (core_encode_jpeg, core_encode_png, core_decode_rgb),
        (brain_encode_jpeg, brain_encode_png, brain_decode_rgb),
    ):
        # Lossless PNG exact parity
        png_bytes = enc_png(non_contig_rgb)
        dec_png = dec_rgb(png_bytes)
        assert dec_png.shape == (120, 160, 3)
        assert np.array_equal(dec_png, img)

        # JPEG high-quality parity (channels must NOT be swapped R<->B!)
        jpg_bytes = enc_jpeg(non_contig_rgb, quality=92)
        dec_jpg = dec_rgb(jpg_bytes)
        assert dec_jpg.shape == (120, 160, 3)
        # Check center pixels of all 4 color quadrants
        r_px = dec_jpg[30, 40]
        g_px = dec_jpg[30, 120]
        b_px = dec_jpg[90, 40]
        y_px = dec_jpg[90, 120]
        assert int(r_px[0]) > 180 and int(r_px[2]) < 80
        assert int(g_px[1]) > 170 and int(g_px[0]) < 80
        assert int(b_px[2]) > 180 and int(b_px[0]) < 80
        assert int(y_px[0]) > 200 and int(y_px[1]) > 190 and int(y_px[2]) < 80


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Win32 clipboard smoke test")
def test_live_read_win32_clipboard_meta_smoke() -> None:
    from veripane_core_py.uia import read_win32_clipboard_meta

    res = read_win32_clipboard_meta(max_files=10)
    assert isinstance(res, dict)
    assert isinstance(res["sequence_number"], int) and res["sequence_number"] >= 0
    assert isinstance(res["format_count"], int) and res["format_count"] >= 0
    assert isinstance(res["format_names"], list)
    assert isinstance(res["is_empty"], bool)
    assert "text" not in res

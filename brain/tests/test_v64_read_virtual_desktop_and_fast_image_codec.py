"""Unit tests for VeriPane v0.64.0 (Round 62):
1. 59th Zero-Coordinate Semantic Primitive: `kind: "read_virtual_desktop"`
   (COM `IVirtualDesktopManager` + `winreg`, zero raw GUIDs, zero custom desktop names,
    Tier-3 foreground & background window shielding, read-only safe, E-Stop guarded).
2. Accelerated `image_codec.py` (both `brain` and `core_py`):
   - 24bpp GDI+ LockBits single-allocation decode + L2-cache-tiled in-place B<->R swap
   - 24bpp BGR PNG encode in `brain` + vectorized pure-Python PNG writer + zero-copy CRC32
   - Bit-exact scanline-span `draw_thick_line` (axis-aligned O(1) + diagonal span dilation)
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain import image_codec as bic
from veripane_brain.config import SafetyConfig
from veripane_brain.control_state import (
    ReadVirtualDesktopSpec,
    execute_read_virtual_desktop,
    parse_read_virtual_desktop_spec,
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
from veripane_core_py import image_codec as cic


def _make_ipc(proc: str = "notepad.exe", title: str = "Untitled - Notepad", hwnd: int = 1001) -> Any:
    fg = ForegroundWindowInfo(hwnd=hwnd, pid=4242, process_name=proc, window_title=title)
    snap = SimpleNamespace(foreground=fg, elements=[])

    class _FakeIpc:
        async def request_uia(self, max_elements: int = 0) -> Any:
            return snap

    return _FakeIpc()


def _naive_draw_thick_line(
    arr: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, int, int],
    width: int = 5,
) -> None:
    h, w, _ = arr.shape
    steps = max(2, int(max(abs(x2 - x1), abs(y2 - y1)) * 2))
    xs = np.rint(np.linspace(x1, x2, steps)).astype(np.int32)
    ys = np.rint(np.linspace(y1, y2, steps)).astype(np.int32)
    r = max(1, width // 2)
    for x, y in zip(xs, ys):
        lx = max(0, int(x) - r)
        rx = min(w, int(x) + r + 1)
        ty = max(0, int(y) - r)
        by = min(h, int(y) + r + 1)
        if rx > lx and by > ty:
            arr[ty:by, lx:rx] = color


def test_parse_read_virtual_desktop_spec_validation() -> None:
    sp = parse_read_virtual_desktop_spec(
        {
            "kind": "read_virtual_desktop",
            "target_process": "notepad.exe",
            "target_title": "Notes",
            "expect_min_desktop_count": 1,
            "expect_max_desktop_count": 4,
            "expect_current_desktop_index": 0,
            "expect_multi_desktop_active": False,
            "expect_foreground_on_current_desktop": True,
            "expect_target_on_current_desktop": True,
            "expect_max_other_desktop_windows": 2,
        }
    )
    assert isinstance(sp, ReadVirtualDesktopSpec)
    assert sp.target_process == "notepad.exe"
    assert sp.expect_min_desktop_count == 1
    assert sp.expect_max_desktop_count == 4
    assert sp.expect_target_on_current_desktop is True

    # Reject unknown field
    with pytest.raises(ValueError, match="unknown field"):
        parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", "raw_guid": True})

    # Reject expect_target_on_current_desktop without target_process / target_title
    with pytest.raises(ValueError, match="requires 'target_process' or 'target_title'"):
        parse_read_virtual_desktop_spec(
            {"kind": "read_virtual_desktop", "expect_target_on_current_desktop": True}
        )

    # Reject min > max
    with pytest.raises(ValueError, match="expect_min_desktop_count"):
        parse_read_virtual_desktop_spec(
            {
                "kind": "read_virtual_desktop",
                "expect_min_desktop_count": 5,
                "expect_max_desktop_count": 2,
            }
        )

    # Reject invalid bool & out-of-range int
    with pytest.raises(ValueError, match="boolean required"):
        parse_read_virtual_desktop_spec(
            {"kind": "read_virtual_desktop", "expect_multi_desktop_active": "yes"}  # type: ignore[dict-item]
        )
    with pytest.raises(ValueError, match="integer in \\[1, 64\\]"):
        parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", "expect_min_desktop_count": 0})


def test_execute_read_virtual_desktop_happy_assertions_and_privacy_shields() -> None:
    gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))

    sample_raw = {
        "desktop_count": 3,
        "current_desktop_index": 1,
        "multi_desktop_active": True,
        "foreground_hwnd": 1001,
        "foreground_on_current_desktop": True,
        "visible_windows_on_current_desktop": 4,
        "visible_windows_on_other_desktops": 2,
        "com_available": True,
        "windows": [
            {
                "hwnd": 2002,
                "pid": 9001,
                "process_name": "1password.exe",
                "window_title": "1Password Vault Secret",
                "on_current_desktop": False,
                "same_desktop_as_foreground": False,
            },
            {
                "hwnd": 1001,
                "pid": 4242,
                "process_name": "notepad.exe",
                "window_title": "Design Notes - Notepad",
                "on_current_desktop": True,
                "same_desktop_as_foreground": True,
            },
            {
                "hwnd": 3003,
                "pid": 5555,
                "process_name": "msedge.exe",
                "window_title": "GitHub - Microsoft Edge",
                "on_current_desktop": False,
                "same_desktop_as_foreground": False,
            },
        ],
    }

    async def _run() -> None:
        # 1. Happy multi-desktop + target match on current desktop
        out = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec(
                {
                    "kind": "read_virtual_desktop",
                    "target_process": "notepad",
                    "expect_min_desktop_count": 2,
                    "expect_max_desktop_count": 4,
                    "expect_current_desktop_index": 1,
                    "expect_multi_desktop_active": True,
                    "expect_foreground_on_current_desktop": True,
                    "expect_target_on_current_desktop": True,
                    "expect_max_other_desktop_windows": 3,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virtual_desktop_fn=lambda: sample_raw,
        )
        assert out.ok is True
        assert out.status == "ok"
        assert out.desktop_count == 3
        assert out.current_desktop_index == 1
        assert out.multi_desktop_active is True
        assert out.target_found is True
        assert out.target_on_current_desktop is True
        assert out.target_same_desktop_as_foreground is True
        assert out.target_hwnd == 1001
        assert out.target_process == "notepad.exe"
        pub = out.to_public_dict()
        # Zero raw GUIDs or custom desktop names anywhere in public payload
        serialized = json.dumps(pub).lower()
        assert "guid" not in serialized
        assert "desktop_name" not in serialized
        assert "1password" not in serialized

        # 2. Target on OTHER virtual desktop detected accurately
        out_other = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec(
                {
                    "kind": "read_virtual_desktop",
                    "target_process": "msedge.exe",
                    "expect_target_on_current_desktop": False,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virtual_desktop_fn=lambda: sample_raw,
        )
        assert out_other.ok is True
        assert out_other.target_found is True
        assert out_other.target_on_current_desktop is False
        assert out_other.target_same_desktop_as_foreground is False

        # 3. Tier-3 background window MUST NEVER be matched or leaked!
        out_t3_bg = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec(
                {
                    "kind": "read_virtual_desktop",
                    "target_process": "1password.exe",
                    "expect_target_on_current_desktop": False,
                }
            ),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virtual_desktop_fn=lambda: sample_raw,
        )
        assert out_t3_bg.ok is False
        assert out_t3_bg.error_code == "virtual_desktop_target_not_found"
        assert out_t3_bg.target_found is False
        assert out_t3_bg.target_hwnd is None

        # 4. Tier-3 foreground window hard-blocked BEFORE touching native COM!
        native_called = False

        def _should_not_call() -> dict[str, Any]:
            nonlocal native_called
            native_called = True
            return sample_raw

        out_t3_fg = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop"}),
            ipc=_make_ipc(proc="1password.exe", title="1Password - Locked"),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virtual_desktop_fn=_should_not_call,
        )
        assert out_t3_fg.ok is False
        assert out_t3_fg.status == "denied"
        assert out_t3_fg.redacted is True
        assert native_called is False

        # 5. EMERGENCY_STOP hard block
        out_es = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: True,
            native_virtual_desktop_fn=_should_not_call,
        )
        assert out_es.ok is False
        assert out_es.blocked_by_emergency_stop is True
        assert out_es.error_code == "emergency_stop_active"

        # 6. Assertion failure codes
        cases = [
            ({"expect_min_desktop_count": 5}, "virtual_desktop_count_below_min"),
            ({"expect_max_desktop_count": 2}, "virtual_desktop_count_above_max"),
            ({"expect_current_desktop_index": 0}, "virtual_desktop_index_mismatch"),
            ({"expect_multi_desktop_active": False}, "virtual_desktop_multi_mismatch"),
            ({"expect_foreground_on_current_desktop": False}, "virtual_desktop_foreground_mismatch"),
            ({"target_process": "msedge.exe", "expect_target_on_current_desktop": True}, "virtual_desktop_target_mismatch"),
            ({"expect_max_other_desktop_windows": 1}, "virtual_desktop_other_windows_exceeded"),
        ]
        for extra, exp_code in cases:
            r = await execute_read_virtual_desktop(
                parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop", **extra}),
                ipc=_make_ipc(),
                gatekeeper=gk,
                is_emergency_stopped=lambda: False,
                native_virtual_desktop_fn=lambda: sample_raw,
            )
            assert r.ok is False
            assert r.error_code == exp_code

        # 7. Unavailable backend
        out_unav = await execute_read_virtual_desktop(
            parse_read_virtual_desktop_spec({"kind": "read_virtual_desktop"}),
            ipc=_make_ipc(),
            gatekeeper=gk,
            is_emergency_stopped=lambda: False,
            native_virtual_desktop_fn=lambda: None,
        )
        assert out_unav.ok is False
        assert out_unav.status == "unavailable"
        assert out_unav.error_code == "virtual_desktop_unavailable"

    asyncio.run(_run())


def test_mcp_wiring_linter_and_trace_report_parity() -> None:
    assert len(_SEMANTIC_PARSERS) >= 59
    assert "read_virtual_desktop" in _SEMANTIC_PARSERS
    assert set(_MCP_SEMANTIC_PARSERS.keys()) == set(_SEMANTIC_PARSERS.keys())
    assert ReadVirtualDesktopSpec in _READ_ONLY_SPEC_TYPES
    assert ReadVirtualDesktopSpec in _SELF_GROUNDING_SPEC_TYPES
    assert "virtual_desktop_result" in _STEP_DURATION_KEYS

    titles = {
        item.get("title")
        for item in (_ACTION_ITEM_JSON_SCHEMA.get("oneOf") or _ACTION_ITEM_JSON_SCHEMA.get("anyOf") or [])
    }
    assert "ReadVirtualDesktopAction" in titles

    lint = validate_playbook_payload(
        {
            "name": "v64-virtual-desktop-check",
            "actions": [
                {
                    "kind": "read_virtual_desktop",
                    "expect_min_desktop_count": 1,
                    "expect_foreground_on_current_desktop": True,
                }
            ],
        }
    )
    assert lint["ok"] is True

    html_doc = render_trace_html(
        "v64-trace",
        {
            "ok": True,
            "status": "ok",
            "results": [
                {
                    "step": 1,
                    "action": {"kind": "read_virtual_desktop"},
                    "ok": True,
                    "message": "desktop 1/1",
                    "virtual_desktop_result": {"ok": True, "desktop_count": 1, "elapsed_ms": 2.35},
                }
            ],
        },
    )
    assert "read_virtual_desktop" in html_doc
    assert "2.4 ms" in html_doc or "2.35" in html_doc


def test_fast_image_codec_roundtrip_and_bit_exact_draw_thick_line() -> None:
    rng = np.random.default_rng(2026)

    # 1. Pure-Python vectorized PNG + zero-copy CRC32 + GDI+/PIL encode & decode across odd and aligned widths
    for mod in (bic, cic):
        for w in (1, 2, 3, 4, 5, 101, 103, 128):
            img = rng.integers(0, 256, (19, w, 3), dtype=np.uint8)
            py_png = mod._encode_png_pure_python(img)
            assert py_png[:8] == b"\x89PNG\r\n\x1a\n"
            dec_py = mod.decode_image_rgb(py_png)
            assert np.array_equal(dec_py, img), f"{mod.__name__} pure PNG mismatch at w={w}"

            native_png = mod.encode_png_rgb(img)
            dec_png = mod.decode_image_rgb(native_png)
            assert np.array_equal(dec_png, img), f"{mod.__name__} native PNG mismatch at w={w}"

            jpg = mod.encode_jpeg_rgb(img, quality=90)
            dec_jpg = mod.decode_image_rgb(jpg)
            assert dec_jpg.shape == img.shape and dec_jpg.dtype == np.uint8

    # 2. Scanline-span draw_thick_line must be 100% bit-exact with reference pixel-brush loop
    test_cases = [
        (10, 10, 180, 140, 7),    # diagonal
        (180, 140, 10, 10, 7),    # reversed diagonal
        (20, 50, 260, 50, 5),     # horizontal fast path
        (90, 5, 90, 195, 9),      # vertical fast path
        (50, 10, 56, 190, 5),     # steep
        (5, 80, 290, 86, 5),      # shallow
        (-15, -10, 315, 210, 11), # clipped both ends
        (-50, -50, -10, -20, 5),  # completely off-screen
        (100, 100, 100, 100, 3),  # single point
    ]
    for mod in (bic, cic):
        for x1, y1, x2, y2, lw in test_cases:
            ref = np.full((200, 300, 3), 255, dtype=np.uint8)
            got = ref.copy()
            col = (30, 144, 255)
            _naive_draw_thick_line(ref, x1, y1, x2, y2, col, width=lw)
            mod.draw_thick_line(got, x1, y1, x2, y2, col, width=lw)
            assert np.array_equal(ref, got), f"{mod.__name__} draw_thick_line mismatch on {(x1, y1, x2, y2, lw)}"

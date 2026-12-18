"""Unit tests for v0.20.0: Semantic Playbook Recorder (`veripane record`) & Fast GDI+ Image Codec."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import numpy as np

from veripane_brain.image_codec import decode_image_bgra
from veripane_brain.setup_cli import load_playbook_payload, run_playbook_async
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.recorder import (
    RecordedRawEvent,
    compile_events_to_playbook,
    find_enclosing_uia_element,
)
from veripane_core_py.image_codec import decode_image_rgb, encode_jpeg_bgra, resize_rgb


def _el(
    name: str,
    ctype: str,
    bbox: tuple[int, int, int, int] = (100, 100, 200, 140),
    *,
    aid: str = "",
    toggle_state: str | None = None,
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=ctype,
        automation_id=aid,
        bbox_norm=bbox,
        bbox_px=bbox,
        is_enabled=True,
        toggle_state=toggle_state,
    )


def test_compile_events_semantic_upgrades_and_coalescing() -> None:
    fg_cm = ForegroundWindowInfo(hwnd=10, pid=20, process_name="charmap.exe", window_title="字符映射表")
    events = [
        # 1. Click CheckBox (off -> on) => set_toggle
        RecordedRawEvent(
            kind="click",
            timestamp_ms=1000,
            x_norm=150,
            y_norm=120,
            foreground=fg_cm,
            target_element=_el("高级查看", "CheckBox", toggle_state="off"),
        ),
        # 2. Click Edit box + type with backspace correction + Enter => single type_into(submit=True)
        RecordedRawEvent(
            kind="click",
            timestamp_ms=1500,
            x_norm=300,
            y_norm=200,
            foreground=fg_cm,
            target_element=_el("搜索", "Edit"),
        ),
        RecordedRawEvent(kind="key_char", timestamp_ms=1550, char="a", foreground=fg_cm),
        RecordedRawEvent(kind="key_char", timestamp_ms=1580, char="l", foreground=fg_cm),
        RecordedRawEvent(kind="key_char", timestamp_ms=1610, char="p", foreground=fg_cm),
        RecordedRawEvent(kind="key_char", timestamp_ms=1640, char="x", foreground=fg_cm),
        RecordedRawEvent(kind="key_backspace", timestamp_ms=1670, foreground=fg_cm),
        RecordedRawEvent(kind="key_char", timestamp_ms=1700, char="h", foreground=fg_cm),
        RecordedRawEvent(kind="key_char", timestamp_ms=1730, char="a", foreground=fg_cm),
        RecordedRawEvent(kind="key_enter", timestamp_ms=1760, foreground=fg_cm),
        # 3. Click Button => click_text
        RecordedRawEvent(
            kind="click",
            timestamp_ms=2200,
            x_norm=450,
            y_norm=300,
            foreground=fg_cm,
            target_element=_el("复制", "Button"),
        ),
        # 4. Double-click on unlabeled Canvas point => single click(clicks=2)
        RecordedRawEvent(kind="click", timestamp_ms=3000, x_norm=700, y_norm=500, foreground=fg_cm),
        RecordedRawEvent(kind="click", timestamp_ms=3200, x_norm=702, y_norm=501, foreground=fg_cm),
        # 5. Two consecutive wheel scrolls => single coalesced scroll
        RecordedRawEvent(kind="scroll", timestamp_ms=4000, x_norm=500, y_norm=500, delta_y=-120, foreground=fg_cm),
        RecordedRawEvent(kind="scroll", timestamp_ms=4200, x_norm=500, y_norm=500, delta_y=-240, foreground=fg_cm),
    ]

    res = compile_events_to_playbook(events, name="charmap_demo")
    assert res.ok is True
    assert res.redacted_event_count == 0
    assert res.semantic_upgrade_count == 3

    acts = res.playbook["actions"]
    assert acts == [
        {"kind": "focus_window", "process_name": "charmap.exe"},
        {"kind": "set_toggle", "target": "高级查看", "state": "on"},
        {"kind": "type_into", "target": "搜索", "text": "alpha", "clear_first": False, "submit": True},
        {"kind": "click_text", "text": "复制"},
        {"kind": "click", "x": 700, "y": 500, "clicks": 2},
        {"kind": "scroll", "x": 500, "y": 500, "delta_y": -360},
    ]


def test_compile_events_tier3_privacy_and_secret_auto_parameterization() -> None:
    fg_safe = ForegroundWindowInfo(hwnd=11, pid=21, process_name="notepad.exe", window_title="Notes - Notepad")
    fg_vault = ForegroundWindowInfo(hwnd=99, pid=99, process_name="1password.exe", window_title="1Password Vault")
    synth_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"

    events = [
        # Events in 1Password MUST be 100% dropped!
        RecordedRawEvent(kind="click", timestamp_ms=100, x_norm=200, y_norm=200, foreground=fg_vault),
        RecordedRawEvent(kind="key_char", timestamp_ms=120, char="s", foreground=fg_vault),
        RecordedRawEvent(kind="key_char", timestamp_ms=140, char="e", foreground=fg_vault),
        # PasswordBox click inside a normal app MUST also be dropped!
        RecordedRawEvent(
            kind="click",
            timestamp_ms=300,
            x_norm=250,
            y_norm=250,
            foreground=fg_safe,
            target_element=_el("Master Password", "PasswordBox"),
        ),
        # Typing a high-confidence API token into a normal Edit box MUST be parameterized!
        RecordedRawEvent(
            kind="click",
            timestamp_ms=500,
            x_norm=300,
            y_norm=300,
            foreground=fg_safe,
            target_element=_el("API Config", "Edit"),
        ),
        *[
            RecordedRawEvent(kind="key_char", timestamp_ms=520 + i * 10, char=c, foreground=fg_safe)
            for i, c in enumerate(synth_token)
        ],
    ]

    res = compile_events_to_playbook(events, name="privacy_check")
    assert res.redacted_event_count == 4
    assert res.parameterized_secret_count == 1
    assert res.playbook["vars"] == {"secret_1": ""}

    serialized = json.dumps(res.playbook, ensure_ascii=False)
    assert synth_token not in serialized
    assert "1password" not in serialized.lower()
    assert "Master Password" not in serialized
    assert "{{secret_1}}" in serialized


def test_recorded_playbook_executes_in_veripane_run_dry_run(tmp_path: Path) -> None:
    fg_np = ForegroundWindowInfo(hwnd=1, pid=2, process_name="notepad.exe", window_title="Untitled - Notepad")
    events = [
        RecordedRawEvent(kind="click", timestamp_ms=100, x_norm=400, y_norm=400, foreground=fg_np),
        RecordedRawEvent(kind="key_char", timestamp_ms=120, char="h", foreground=fg_np),
        RecordedRawEvent(kind="key_char", timestamp_ms=130, char="i", foreground=fg_np),
        RecordedRawEvent(kind="key_enter", timestamp_ms=140, foreground=fg_np),
    ]
    res = compile_events_to_playbook(events, name="dryrun_replay")
    # Drop focus_window since no real notepad may be open in CI dry-run
    res.playbook["actions"] = [a for a in res.playbook["actions"] if a["kind"] != "focus_window"]
    pb_path = tmp_path / "rec.json"
    pb_path.write_text(json.dumps(res.playbook, ensure_ascii=False, indent=2), encoding="utf-8")

    loaded = load_playbook_payload(str(pb_path))
    rep = asyncio.run(run_playbook_async(loaded, live=False))
    assert rep["ok"] is True
    assert rep["mode"] == "dry_run"
    assert rep["executed_count"] == 2


def test_find_enclosing_uia_element_picks_smallest_interactive() -> None:
    els = [
        _el("Main Window", "Pane", (0, 0, 1000, 1000)),
        _el("Toolbar", "Group", (50, 50, 500, 180)),
        _el("Save", "Button", (100, 80, 180, 120)),
    ]
    found = find_enclosing_uia_element(els, 140, 100)
    assert found is not None
    assert found.name == "Save" and found.control_type == "Button"
    assert find_enclosing_uia_element(els, 999, 999) is not None  # hits Main Window


def test_fast_gdiplus_resize_rgb_and_zero_copy_decode_parity() -> None:
    # Solid color preservation on both 4-byte-aligned and non-4-byte-aligned odd dimensions
    solid_odd = np.full((99, 101, 3), (17, 133, 240), dtype=np.uint8)
    out_odd = resize_rgb(solid_odd, 51, 49)
    assert out_odd.shape == (49, 51, 3)
    assert out_odd.dtype == np.uint8 and out_odd.flags.c_contiguous
    assert np.all(out_odd == (17, 133, 240))

    rng = np.random.default_rng(77)
    big = rng.integers(0, 256, size=(480, 640, 3), dtype=np.uint8)
    out_even = resize_rgb(big, 320, 240)
    assert out_even.shape == (240, 320, 3) and out_even.flags.c_contiguous

    bgra = rng.integers(0, 256, size=(360, 640, 4), dtype=np.uint8)
    bgra[:, :, 3] = 255
    jpg = encode_jpeg_bgra(bgra, quality=85)
    rgb_dec = decode_image_rgb(jpg)
    bgra_dec = decode_image_bgra(jpg)
    assert rgb_dec.shape == (360, 640, 3)
    if bgra_dec is not None:
        assert np.array_equal(bgra_dec[:, :, 2::-1], rgb_dec)

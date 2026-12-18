"""Unit tests for v0.19.0: `clipboard_ops`, multi-monitor `screen_observe(monitor_index)`, and scanline flood-fill."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.clipboard_ops import (
    contains_sensitive_secret,
    execute_clipboard_ops,
    parse_clipboard_ops_spec,
)
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.image_codec import encode_jpeg_rgb
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_brain.verifier import predict_flood_fill_coverage


# Synthetic token fixtures built dynamically so repository secret scanners stay 0-hit
def _synthetic_gh_token() -> str:
    return "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"


def _synthetic_pem_key() -> str:
    return "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA..."


# ---------------------------------------------------------------------------
# 1. parse_clipboard_ops_spec & execute_clipboard_ops tests
# ---------------------------------------------------------------------------


def test_parse_clipboard_ops_spec_validation() -> None:
    s_read = parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read", "max_chars": 1000})
    assert s_read.op == "read" and s_read.max_chars == 1000

    s_write = parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "hello 世界"})
    assert s_write.op == "write" and s_write.text == "hello 世界"

    s_copy = parse_clipboard_ops_spec(
        {"kind": "clipboard_ops", "op": "copy_selection", "timeout_ms": 800, "restore_clipboard": True}
    )
    assert s_copy.op == "copy_selection" and s_copy.restore_clipboard is True

    s_clear = parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "clear"})
    assert s_clear.op == "clear"

    with pytest.raises(ValueError, match="op"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "paste_magic"})

    with pytest.raises(ValueError, match="text"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write"})

    with pytest.raises(ValueError, match="only valid when op='write'"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read", "text": "nope"})

    with pytest.raises(ValueError, match="max_chars"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read", "max_chars": 0})

    with pytest.raises(ValueError, match="unknown field"):
        parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "clear", "extra": True})


def test_clipboard_ops_secret_redaction_tier3_and_copy_restore() -> None:
    cfg = BrainConfig()
    auth = AuthorizationManager()
    auth.grant_one_time(scope="all", duration_mode="session", client_name="unit-test")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    fg_ok = ForegroundWindowInfo(hwnd=11, pid=22, process_name="notepad.exe", window_title="Notes - Notepad")
    fg_t3 = ForegroundWindowInfo(hwnd=33, pid=44, process_name="1password.exe", window_title="1Password Vault")

    clip_store = {"text": "Hello VeriPane 中文", "seq": 10}

    def _read() -> str:
        return str(clip_store["text"])

    def _write(t: str) -> bool:
        clip_store["text"] = t
        clip_store["seq"] = int(clip_store["seq"]) + 1
        return True

    def _clear() -> bool:
        clip_store["text"] = ""
        clip_store["seq"] = int(clip_store["seq"]) + 1
        return True

    def _seq() -> int:
        return int(clip_store["seq"])

    class _FakeIpc:
        def __init__(self, copied_payload: str) -> None:
            self.copied_payload = copied_payload

        async def execute_action(self, action: Any) -> Any:
            clip_store["text"] = self.copied_payload
            clip_store["seq"] = int(clip_store["seq"]) + 1
            return SimpleNamespace(ok=True, message="ctrl+c ok", executed=True, blocked_by_emergency_stop=False)

    # 1. Normal read + truncation
    r1 = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read", "max_chars": 5}),
            ipc=None,
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            read_fn=_read,
        )
    )
    assert r1.ok is True
    assert r1.text == "Hello"
    assert r1.truncated is True
    assert r1.char_count == len("Hello VeriPane 中文")

    # 2. Tier-3 foreground window redacts clipboard read (zero leakage!)
    r_t3 = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read"}),
            ipc=None,
            foreground=fg_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            read_fn=_read,
        )
    )
    assert r_t3.ok is False
    assert r_t3.status == "denied"
    assert r_t3.redacted is True
    assert r_t3.text == ""

    # 3. Secret pattern in clipboard is redacted on read
    clip_store["text"] = f"token={_synthetic_gh_token()}"
    assert contains_sensitive_secret(clip_store["text"]) == "github_token"
    assert contains_sensitive_secret(_synthetic_pem_key()) == "private_key_block"
    r_sec = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "read"}),
            ipc=None,
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            read_fn=_read,
        )
    )
    assert r_sec.ok is False
    assert r_sec.status == "denied"
    assert r_sec.error_code == "clipboard_secret_redacted"
    assert r_sec.redacted is True
    assert r_sec.text == ""

    # 4. Write + copy_selection with restore_clipboard=True
    r_w = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "sentinel-before"}),
            ipc=None,
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            write_fn=_write,
        )
    )
    assert r_w.ok is True
    assert clip_store["text"] == "sentinel-before"

    r_cp = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "copy_selection", "restore_clipboard": True}),
            ipc=_FakeIpc("Selected text 2026!"),
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            read_fn=_read,
            write_fn=_write,
            clear_fn=_clear,
            seq_fn=_seq,
        )
    )
    assert r_cp.ok is True
    assert r_cp.text == "Selected text 2026!"
    assert r_cp.restored_previous is True
    assert clip_store["text"] == "sentinel-before"

    # 5. copy_selection that hits a secret MUST redact AND still restore previous clipboard!
    r_cp_sec = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "copy_selection", "restore_clipboard": True}),
            ipc=_FakeIpc(_synthetic_pem_key()),
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            read_fn=_read,
            write_fn=_write,
            clear_fn=_clear,
            seq_fn=_seq,
        )
    )
    assert r_cp_sec.ok is False
    assert r_cp_sec.redacted is True
    assert r_cp_sec.text == ""
    assert r_cp_sec.restored_previous is True
    assert clip_store["text"] == "sentinel-before"

    # 6. Terminal foreground (`powershell.exe`): safe clipboard `write` is NOT falsely blocked by `terminal_input`,
    # dangerous shell payloads still trigger Tier-2 confirmation, and Tier-3 `1password.exe` stays hard-denied!
    fg_ps = ForegroundWindowInfo(hwnd=55, pid=66, process_name="powershell.exe", window_title="Windows PowerShell")
    r_ps_write = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "sentinel-before"}),
            ipc=None,
            foreground=fg_ps,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            write_fn=_write,
        )
    )
    assert r_ps_write.ok is True

    r_danger_write = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "rm -rf /important"}),
            ipc=None,
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            write_fn=_write,
        )
    )
    assert r_danger_write.ok is False
    assert r_danger_write.status == "confirmation_required"

    r_t3_write = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "blocked"}),
            ipc=None,
            foreground=fg_t3,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
            write_fn=_write,
        )
    )
    assert r_t3_write.ok is False
    assert r_t3_write.status == "denied"
    assert r_t3_write.tier == AuthTier.TIER_3_NEVER_TOUCH.value

    # 7. E-Stop blocks all clipboard ops
    r_es = asyncio.run(
        execute_clipboard_ops(
            parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "clear"}),
            ipc=None,
            foreground=fg_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
            clear_fn=_clear,
        )
    )
    assert r_es.ok is False
    assert r_es.status == "blocked_by_emergency_stop"
    assert clip_store["text"] == "sentinel-before"


# ---------------------------------------------------------------------------
# 2. Full MCP runtime: 11 tools, clipboard_ops read-only vs write, multi-monitor screen_observe
# ---------------------------------------------------------------------------


def test_mcp_runtime_clipboard_ops_and_multimonitor_observe(tmp_path: Path) -> None:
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

        fake_monitors = [
            {
                "index": 0,
                "left": 0,
                "top": 0,
                "width": 1920,
                "height": 1080,
                "work_area": [0, 0, 1920, 1040],
                "dpi_x": 96,
                "dpi_y": 96,
                "is_primary": True,
            },
            {
                "index": 1,
                "left": 1920,
                "top": 0,
                "width": 2560,
                "height": 1440,
                "work_area": [1920, 0, 2560, 1392],
                "dpi_x": 120,
                "dpi_y": 120,
                "is_primary": False,
            },
        ]

        captured_indices: list[int] = []

        def _fake_capture_mon(mon_dict: dict[str, Any]) -> Any:
            captured_indices.append(int(mon_dict["index"]))
            img = np.full((360, 640, 3), 240, dtype=np.uint8)
            b64 = base64.b64encode(encode_jpeg_rgb(img, quality=75)).decode("ascii")
            return SimpleNamespace(
                frame_id=999,
                timestamp_ms=int(1_700_000_000_000),
                physical_width=int(mon_dict["width"]),
                physical_height=int(mon_dict["height"]),
                encoded_width=640,
                encoded_height=360,
                capture_latency_ms=4.2,
                mime_type="image/jpeg",
                image_base64=b64,
            )

        clip_val = {"text": "Safe Clipboard Text"}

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
            clipboard_reader=lambda: clip_val["text"],
            clipboard_writer=lambda t: (clip_val.__setitem__("text", t) or True),
            clipboard_clearer=lambda: (clip_val.__setitem__("text", "") or True),
            clipboard_seq_fn=lambda: 1,
            monitor_lister=lambda: fake_monitors,
            monitor_capturer=_fake_capture_mon,
        )
        try:
            # 11 MCP tool names preserved + schema checks
            mcp = create_mcp_server(runtime)
            tools = await mcp.list_tools()
            assert len(tools) == 11
            perf = next(t for t in tools if t.name == "desktop_perform_actions")
            obs_t = next(t for t in tools if t.name == "screen_observe")
            perf_schema = str(getattr(perf, "input_schema", None) or getattr(perf, "inputSchema", ""))
            obs_schema = str(getattr(obs_t, "input_schema", None) or getattr(obs_t, "inputSchema", ""))
            assert "ClipboardOpsAction" in perf_schema and "clipboard_ops" in perf_schema
            assert "monitor_index" in obs_schema

            # Multi-monitor screen_observe targets monitor #1 cleanly
            obs1 = await runtime.tool_screen_observe(
                monitor_index=1, include_image=True, include_windows=True, max_uia=0, require_fresh=False
            )
            assert obs1["ok"] is True
            assert obs1["observed_monitor_index"] == 1
            assert obs1["monitor"]["width"] == 2560 and obs1["monitor"]["left"] == 1920
            assert obs1["monitor_count"] == 2
            assert bool(obs1.get("image_base64")) is True
            assert captured_indices == [1]

            # Out-of-range monitor_index returns clean invalid_input
            obs_bad = await runtime.tool_screen_observe(monitor_index=2, max_uia=0, require_fresh=False)
            assert obs_bad["ok"] is False
            assert obs_bad["status"] == "invalid_input"
            assert obs_bad["error_code"] == "monitor_index_out_of_range"
            assert obs_bad["available_monitors"] == 2

            # clipboard_ops write + read in dry-run (under auto-granted One-Time Auth)
            res = await runtime.tool_desktop_perform_actions(
                actions=[
                    {"kind": "clipboard_ops", "op": "write", "text": "hello"},
                    {"kind": "clipboard_ops", "op": "read"},
                ]
            )
            assert res["ok"] is True
            assert res["executed_count"] == 2
            assert res["results"][0]["clipboard_result"]["status"] == "dry_run"
            assert res["results"][1]["clipboard_result"]["text"] == "Safe Clipboard Text"
            assert _extract_step_duration_ms(res["results"][1]) >= 0.0

            # Revoke One-Time Auth -> write blocked (`read_only_mode`), read still allowed!
            runtime.auth.revoke_one_time(reason="test_revoke")
            ro_write = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "clipboard_ops", "op": "write", "text": "blocked"}]
            )
            assert ro_write["ok"] is False
            assert ro_write["status"] == "read_only_mode"

            ro_read = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "clipboard_ops", "op": "read"}]
            )
            assert ro_read["ok"] is True
            assert ro_read["results"][0]["clipboard_result"]["text"] == "Safe Clipboard Text"
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Scanline flood-fill correctness on white + colored canvases
# ---------------------------------------------------------------------------


def test_scanline_flood_fill_accuracy_white_and_colored() -> None:
    # White canvas with open U-shape + closed rectangle pocket
    img = np.full((720, 1280, 3), 255, dtype=np.uint8)
    img[:90, :] = (230, 230, 230)
    img[220:520, 260:266] = (0, 0, 0)
    img[220:520, 560:566] = (0, 0, 0)
    img[514:520, 260:566] = (0, 0, 0)
    img[240:246, 800:1040] = (0, 0, 0)
    img[474:480, 800:1040] = (0, 0, 0)
    img[240:480, 800:806] = (0, 0, 0)
    img[240:480, 1034:1040] = (0, 0, 0)
    b64 = base64.b64encode(encode_jpeg_rgb(img, quality=85)).decode("ascii")

    leak = predict_flood_fill_coverage(b64, (315, 500))
    assert leak["valid"] is True
    assert leak["is_enclosed"] is False
    assert leak["touches_canvas_border"] is True
    assert leak["predicted_fill_ratio"] > 0.70
    assert leak["safe_interior_seed_norm"] is not None
    sx, sy = leak["safe_interior_seed_norm"]
    assert 650 <= sx <= 800 and 380 <= sy <= 620

    closed = predict_flood_fill_coverage(b64, (720, 500))
    assert closed["valid"] is True
    assert closed["is_enclosed"] is True
    assert closed["touches_canvas_border"] is False
    assert 0.04 <= closed["predicted_fill_ratio"] <= 0.15

    # Non-white colored interior box (exercises both lo > 0 and hi < 255 bounds!)
    img_col = np.full((480, 640, 3), (60, 120, 180), dtype=np.uint8)
    img_col[140:146, 200:360] = (240, 20, 20)
    img_col[300:306, 200:360] = (240, 20, 20)
    img_col[140:306, 200:206] = (240, 20, 20)
    img_col[140:306, 354:360] = (240, 20, 20)
    b64_col = base64.b64encode(encode_jpeg_rgb(img_col, quality=90)).decode("ascii")
    col_res = predict_flood_fill_coverage(b64_col, (430, 460), canvas_box_norm=(0, 0, 1000, 1000))
    assert col_res["valid"] is True
    assert col_res["is_enclosed"] is True
    assert col_res["touches_canvas_border"] is False

"""Unit tests for v0.21.0: 16th primitive `file_dialog` and fast crop-first / uint32-SIMD `capture.py`."""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.file_dialog import (
    execute_file_dialog,
    find_file_dialog_controls,
    is_sensitive_file_path,
    parse_file_dialog_spec,
)
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_core_py.capture import (
    CachedFrame,
    compute_sampled_diff_ratio,
    encode_highres_crop_png,
)
from veripane_core_py.image_codec import decode_image_rgb
from veripane_core_py.protocol import MonitorInfo


def test_parse_file_dialog_spec_validation() -> None:
    s_save = parse_file_dialog_spec({"kind": "file_dialog", "path": "C:/tmp/out.txt", "mode": "save"})
    assert s_save.mode == "save" and s_save.overwrite is False and s_save.verify_file is True

    s_open = parse_file_dialog_spec(
        {"kind": "file_dialog", "path": "C:/tmp/in.png", "mode": "open", "timeout_ms": 2500}
    )
    assert s_open.mode == "open" and s_open.timeout_ms == 2500

    with pytest.raises(ValueError, match="mode"):
        parse_file_dialog_spec({"kind": "file_dialog", "path": "a.txt", "mode": "delete"})

    with pytest.raises(ValueError, match="path"):
        parse_file_dialog_spec({"kind": "file_dialog", "path": "bad\npath.txt", "mode": "save"})

    with pytest.raises(ValueError, match="unknown field"):
        parse_file_dialog_spec({"kind": "file_dialog", "path": "a.txt", "mode": "save", "extra": 1})


def test_is_sensitive_file_path_blocks_os_and_credentials() -> None:
    blocked_cases = [
        Path(r"C:\Windows\System32\drivers\etc\hosts"),
        Path(r"C:\Program Files\App\config.ini"),
        Path(r"C:\Users\Li\.ssh\id_ed25519"),
        Path(r"C:\Users\Li\Desktop\Skydive\.secrets\env"),
        Path(r"C:\Users\Li\Desktop\github_token.txt"),
        Path(r"C:\Users\Li\Documents\cert.pem"),
        Path(r"C:\Users\Li\Documents\vault.kdbx"),
        Path(r"C:\Users\Li\AppData\Local\Google\Chrome\User Data\Default\Login Data"),
    ]
    for p in blocked_cases:
        assert is_sensitive_file_path(p) != "", f"Expected sensitive path block for {p}"

    safe_cases = [
        Path(r"C:\Users\Li\Documents\report.txt"),
        Path(r"C:\Temp\veripane_output.png"),
    ]
    for p in safe_cases:
        assert is_sensitive_file_path(p) == "", f"False positive sensitive block for {p}"


def test_execute_file_dialog_safety_overwrite_and_live_mock(tmp_path: Path) -> None:
    cfg = BrainConfig()
    auth = AuthorizationManager()
    auth.grant_one_time(scope="all", duration_mode="session", client_name="unit-test")
    gk = PreActionGatekeeper(cfg.safety, auth_manager=auth)

    dialog_fg = ForegroundWindowInfo(hwnd=888, pid=100, process_name="mspaint.exe", window_title="另存为")
    app_fg = ForegroundWindowInfo(hwnd=777, pid=100, process_name="mspaint.exe", window_title="saved.png - 画图")
    dlg_els = [
        UiaElementInfo(
            name="文件名(N):",
            control_type="Edit",
            automation_id="1148",
            bbox_norm=(250, 780, 750, 810),
            bbox_px=(250, 780, 750, 810),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="保存(S)",
            control_type="Button",
            automation_id="1",
            bbox_norm=(780, 860, 860, 895),
            bbox_px=(780, 860, 860, 895),
            is_enabled=True,
        ),
    ]
    ed, bt = find_file_dialog_controls(dlg_els, "save")
    assert ed is not None and ed.automation_id == "1148"
    assert bt is not None and bt.automation_id == "1"

    out_file = tmp_path / "demo_save.png"
    existing_file = tmp_path / "already_here.txt"
    existing_file.write_text("keep me", encoding="utf-8")

    class _FakeDialogIpc:
        def __init__(self, target: Path) -> None:
            self.target = target
            self.saved = False
            self.actions_seen: list[str] = []

        async def request_uia(self, max_elements: int = 80) -> Any:
            if self.saved:
                return SimpleNamespace(foreground=app_fg, elements=[])
            return SimpleNamespace(foreground=dialog_fg, elements=dlg_els)

        async def execute_action(self, act: Any) -> Any:
            self.actions_seen.append(act.kind)
            if act.kind == "click" and getattr(act, "x", 0) >= 750:
                self.target.write_bytes(b"\x89PNG\r\n\x1a\nfakedata")
                self.saved = True
            return SimpleNamespace(ok=True, message="ok", blocked_by_emergency_stop=False)

    fake_ipc = _FakeDialogIpc(out_file)

    # 1. Tier-3 sensitive path hard-denied before touching dialog
    r_sens = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec({"kind": "file_dialog", "path": r"C:\Users\Li\.ssh\id_ed25519", "mode": "open"}),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_sens.ok is False and r_sens.status == "denied" and r_sens.tier == AuthTier.TIER_3_NEVER_TOUCH.value

    # 2. Open missing file fails fast
    r_miss = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec({"kind": "file_dialog", "path": str(tmp_path / "missing.txt"), "mode": "open"}),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_miss.ok is False and r_miss.status == "file_not_found"

    # 3. Save existing file with overwrite=False -> refused cleanly
    r_ex = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec({"kind": "file_dialog", "path": str(existing_file), "mode": "save"}),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_ex.ok is False and r_ex.status == "file_exists"

    # 4. Save existing file with overwrite=True -> requires Tier-2 local confirmation (`delete_format`)!
    r_ov = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec(
                {"kind": "file_dialog", "path": str(existing_file), "mode": "save", "overwrite": True}
            ),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_ov.ok is False and r_ov.status == "confirmation_required" and r_ov.danger_category == "delete_format"

    # 5. Live save to new file succeeds end-to-end and verifies bytes on disk
    r_live = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec({"kind": "file_dialog", "path": str(out_file), "mode": "save"}),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
    )
    assert r_live.ok is True and r_live.status == "saved"
    assert r_live.dialog_closed is True and r_live.file_exists_after is True
    assert (r_live.saved_size_bytes or 0) > 0
    assert fake_ipc.actions_seen == ["click", "hotkey", "type_text", "click"]

    # 6. E-Stop blocks before touching anything
    r_es = asyncio.run(
        execute_file_dialog(
            parse_file_dialog_spec({"kind": "file_dialog", "path": str(tmp_path / "new2.png"), "mode": "save"}),
            ipc=fake_ipc,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
    )
    assert r_es.ok is False and r_es.status == "blocked_by_emergency_stop"


def test_mcp_runtime_file_dialog_and_11_tools(tmp_path: Path) -> None:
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
            assert "FileDialogAction" in schema_str and "file_dialog" in schema_str

            target = tmp_path / "dry_save.txt"
            res = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "file_dialog", "path": str(target), "mode": "save"}]
            )
            assert res["ok"] is True
            assert res["results"][0]["file_dialog_result"]["status"] == "dry_run"
            assert _extract_step_duration_ms(res["results"][0]) >= 0.0

            # Revoke One-Time Auth -> reverts to read_only -> file_dialog blocked!
            runtime.auth.revoke_one_time(reason="test_revoke")
            ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "file_dialog", "path": str(target), "mode": "save"}]
            )
            assert ro["ok"] is False and ro["status"] == "read_only_mode"
        finally:
            await runtime.shutdown()

    asyncio.run(_run())


def test_fast_capture_crop_first_and_uint32_diff_parity() -> None:
    rng = np.random.default_rng(21)
    mon = MonitorInfo(index=0, left=0, top=0, width=1280, height=720, dpi_x=96, dpi_y=96, is_primary=True)

    bgra = rng.integers(0, 256, size=(720, 1280, 4), dtype=np.uint8)
    bgra[:, :, 3] = 255
    rgb = np.ascontiguousarray(bgra[:, :, 2::-1])

    # Crop-first PNG from BGRA must match RGB crop pixel-for-pixel!
    c_bgra = CachedFrame(frame_id=1, timestamp_ms=1, backend="dxgi", image=bgra, is_bgra=True)
    c_rgb = CachedFrame(frame_id=1, timestamp_ms=1, backend="dxgi", image=rgb, is_bgra=False)
    box1, png1_b64 = encode_highres_crop_png(c_bgra, mon, (300, 250, 500, 450))
    box2, png2_b64 = encode_highres_crop_png(c_rgb, mon, (300, 250, 500, 450))
    assert box1 == box2
    arr1 = decode_image_rgb(base64.b64decode(png1_b64))
    arr2 = decode_image_rgb(base64.b64decode(png2_b64))
    assert np.array_equal(arr1, arr2)

    # uint32 BGRA diff ratio must match 3-channel RGB across static, sparse, and heavy change!
    bgra_same = bgra.copy()
    bgra_sparse = bgra.copy()
    bgra_sparse[80:160, 100:220, :3] ^= 40
    bgra_heavy = rng.integers(0, 256, size=(720, 1280, 4), dtype=np.uint8)
    bgra_heavy[:, :, 3] = 255

    for cand in (bgra_same, bgra_sparse, bgra_heavy):
        r_u32 = compute_sampled_diff_ratio(bgra, cand)
        r_3ch = compute_sampled_diff_ratio(bgra[:, :, :3].copy(), cand[:, :, :3].copy())
        assert abs(r_u32 - r_3ch) < 1e-12

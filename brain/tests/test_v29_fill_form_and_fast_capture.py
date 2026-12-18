from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig, SafetyConfig
from veripane_brain.form_filler import execute_fill_form, parse_fill_form_spec
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.playbook_linter import validate_playbook_payload
from veripane_brain.protocol import (
    ActionResultEvent,
    ForegroundWindowInfo,
    MonitorInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
)
from veripane_brain.trace_report import _extract_step_duration_ms
from veripane_core_py.capture import _downsample_u32_view, compute_sampled_diff_ratio
from veripane_core_py.image_codec import decode_image_rgb, encode_png_bgra, encode_png_rgb


@dataclass
class _FakeIpc:
    fg: ForegroundWindowInfo
    elements: list[UiaElementInfo] = field(default_factory=list)
    executed: list[Any] = field(default_factory=list)
    emergency_stop: bool = False
    hello: Any = field(
        default_factory=lambda: type(
            "_Hello",
            (),
            {"monitor": MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=96, dpi_y=96)},
        )()
    )

    async def request_uia(self, max_elements: int = 120) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(request_id="req-ff", foreground=self.fg, elements=list(self.elements))

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        if self.emergency_stop:
            return ActionResultEvent(
                request_id="req-act", ok=False, dry_run=False, blocked_by_emergency_stop=True, message="estop"
            )
        return ActionResultEvent(
            request_id="req-act", ok=True, dry_run=False, blocked_by_emergency_stop=False, message="ok"
        )


def test_parse_fill_form_spec_validation() -> None:
    spec = parse_fill_form_spec(
        {
            "kind": "fill_form",
            "fields": [
                {"target": "查找内容", "value": "Windows"},
                {"target": "只搜索所选的类别", "value": True},
                {"target": "大小", "field_type": "slider", "value": 45},
            ],
            "submit_button": "查找",
        }
    )
    assert len(spec.fields) == 3
    assert spec.submit_button == "查找"

    for bad in (
        {"kind": "fill_form", "fields": []},
        {"kind": "fill_form", "fields": [{"target": "", "value": "x"}]},
        {"kind": "fill_form", "fields": [{"target": "a"}]},
        {"kind": "fill_form", "fields": [{"target": "a", "value": "bad", "field_type": "slider"}]},
        {"kind": "fill_form", "fields": [{"target": "a", "value": "maybe", "field_type": "toggle"}]},
        {"kind": "fill_form", "fields": [{"target": "a", "value": "x"}], "unknown": 1},
    ):
        with pytest.raises(ValueError):
            parse_fill_form_spec(bad)


def test_execute_fill_form_atomic_preaudit_and_live_routing() -> None:
    async def _run() -> None:
        gk = PreActionGatekeeper(SafetyConfig(strict_mode=False))
        fg = ForegroundWindowInfo(hwnd=555, pid=222, process_name="msinfo32.exe", window_title="系统信息")
        els = [
            UiaElementInfo(name="查找内容", control_type="Edit", automation_id="FindEdit", bbox_norm=(100, 800, 300, 830), bbox_px=(0, 0, 0, 0), is_enabled=True),
            UiaElementInfo(name="只搜索所选的类别", control_type="CheckBox", automation_id="CatChk", bbox_norm=(320, 800, 480, 830), bbox_px=(0, 0, 0, 0), is_enabled=True, toggle_state="on"),
            UiaElementInfo(name="查找", control_type="Button", automation_id="FindBtn", bbox_norm=(500, 800, 560, 830), bbox_px=(0, 0, 0, 0), is_enabled=True),
        ]

        # 1. Atomic pre-audit: dangerous submit_button blocks BEFORE touching field #1 (0 IPC actions!)
        ipc_pay = _FakeIpc(fg=fg, elements=els)
        out_pay = await execute_fill_form(
            parse_fill_form_spec(
                {
                    "kind": "fill_form",
                    "fields": [{"target": "查找内容", "value": "NeverTyped"}],
                    "submit_button": "确认付款",
                }
            ),
            ipc=ipc_pay,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_pay.ok is False and out_pay.status == "confirmation_required"
        assert out_pay.filled_count == 0 and len(ipc_pay.executed) == 0

        # 2. Atomic pre-audit: Tier-3 password field blocks BEFORE touching field #1!
        ipc_pwd = _FakeIpc(fg=fg, elements=els)
        out_pwd = await execute_fill_form(
            parse_fill_form_spec(
                {
                    "kind": "fill_form",
                    "fields": [
                        {"target": "查找内容", "value": "NeverTyped"},
                        {"target": "请输入密码", "value": "secret"},
                    ],
                }
            ),
            ipc=ipc_pwd,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_pwd.ok is False and out_pwd.status == "denied"
        assert len(ipc_pwd.executed) == 0

        # 3. Atomic pre-audit: high-risk shell command payload blocked BEFORE touching field #1!
        ipc_cmd = _FakeIpc(fg=fg, elements=els)
        out_cmd = await execute_fill_form(
            parse_fill_form_spec(
                {
                    "kind": "fill_form",
                    "fields": [{"target": "查找内容", "value": "rm -rf /tmp/foo"}],
                }
            ),
            ipc=ipc_cmd,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_cmd.ok is False and out_cmd.status == "confirmation_required"
        assert len(ipc_cmd.executed) == 0

        # 4. Happy path: text + idempotent toggle (already "on" -> 0 clicks!) + submit_button
        ipc_ok = _FakeIpc(fg=fg, elements=els)
        out_ok = await execute_fill_form(
            parse_fill_form_spec(
                {
                    "kind": "fill_form",
                    "fields": [
                        {"target": "查找内容", "value": "Windows"},
                        {"target": "只搜索所选的类别", "value": True},
                    ],
                    "submit_button": "查找",
                }
            ),
            ipc=ipc_ok,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: False,
        )
        assert out_ok.ok is True and out_ok.status == "filled"
        assert out_ok.filled_count == 2 and out_ok.already_set_count == 1 and out_ok.submitted is True
        assert any(getattr(a, "kind", "") == "type_text" and getattr(a, "text", "") == "Windows" for a in ipc_ok.executed)

        # 5. EMERGENCY_STOP aborts immediately with 0 dispatches
        ipc_es = _FakeIpc(fg=fg, elements=els)
        out_es = await execute_fill_form(
            parse_fill_form_spec({"kind": "fill_form", "fields": [{"target": "查找内容", "value": "x"}]}),
            ipc=ipc_es,
            gatekeeper=gk,
            session_id="",
            is_live=True,
            is_emergency_stopped=lambda: True,
        )
        assert out_es.ok is False and out_es.status == "blocked_by_emergency_stop" and len(ipc_es.executed) == 0

    asyncio.run(_run())


def test_mcp_schema_11_tools_readonly_guard_and_linter(tmp_path: Path) -> None:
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
            assert "FillFormAction" in schema_str and "fill_form" in schema_str

            runtime.auth.grant_one_time(client_name="test", scope="all", duration_mode="session")
            runtime.auth.revoke_one_time(reason="test_readonly")
            res_ro = await runtime.tool_desktop_perform_actions(
                actions=[{"kind": "fill_form", "fields": [{"target": "查找内容", "value": "Windows"}]}]
            )
            assert res_ro["ok"] is False and res_ro["status"] == "read_only_mode"
            assert res_ro["dispatched_count"] == 0
            assert _extract_step_duration_ms({"form_result": {"elapsed_ms": 88.4}}) == 88.4
        finally:
            await runtime.shutdown()

    asyncio.run(_run())

    rep_safe = validate_playbook_payload(
        {"name": "form_pb", "actions": [{"kind": "fill_form", "fields": [{"target": "查找内容", "value": "Win"}], "submit_button": "查找"}]},
        strict=True,
    )
    assert rep_safe["ok"] is True and rep_safe["semantic_ratio"] == 1.0

    rep_warn = validate_playbook_payload(
        {"name": "form_pay", "actions": [{"kind": "fill_form", "fields": [{"target": "金额", "value": "100"}], "submit_button": "确认付款"}]},
        strict=True,
    )
    assert rep_warn["ok"] is False and any(w["code"] == "tier2_dangerous_submit" for w in rep_warn["warnings"])


def test_fast_capture_stride_downsample_diff_and_bgra_png() -> None:
    rng = np.random.default_rng(19)
    # 1. Exact integer ratio (2560x1440 -> 1280x720)
    src_2k = rng.integers(0, 255, size=(1440, 2560, 4), dtype=np.uint8)
    v2k = src_2k.view(np.uint32).reshape((1440, 2560))
    cache: dict[tuple[int, int, int], tuple[np.ndarray, np.ndarray, int, int]] = {}
    out_2k = _downsample_u32_view(v2k, 2560, 1440, 1280, cache)
    assert out_2k.shape == (720, 1280, 4) and out_2k.flags.c_contiguous
    assert np.array_equal(out_2k[0, 0], src_2k[0, 0]) and np.array_equal(out_2k[1, 1], src_2k[2, 2])

    # 2. Non-integer ratio fallback (1920x1080 -> 1280x720)
    src_fhd = rng.integers(0, 255, size=(1080, 1920, 4), dtype=np.uint8)
    vfhd = src_fhd.view(np.uint32).reshape((1080, 1920))
    out_fhd = _downsample_u32_view(vfhd, 1920, 1080, 1280, cache)
    assert out_fhd.shape == (720, 1280, 4) and out_fhd.flags.c_contiguous

    # 3. compute_sampled_diff_ratio static & changed
    assert compute_sampled_diff_ratio(out_2k, out_2k.copy(), stride=8) == 0.0
    chg = out_2k.copy()
    chg[100:250, 200:500, :3] ^= 40
    ratio = compute_sampled_diff_ratio(out_2k, chg, stride=8)
    assert 0.04 < ratio < 0.06

    # 4. encode_png_bgra odd-width lossless equality with encode_png_rgb
    patch = out_2k[5:55, 7:74, :].copy()  # width=67 (non-multiple of 4)
    patch_rgb = patch[:, :, [2, 1, 0]].copy()
    assert np.array_equal(decode_image_rgb(encode_png_bgra(patch)), decode_image_rgb(encode_png_rgb(patch_rgb)))

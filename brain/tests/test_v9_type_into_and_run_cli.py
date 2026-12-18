from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any

import numpy as np
import pytest

from veripane_brain.config import BrainConfig
from veripane_brain.image_codec import encode_jpeg_rgb
from veripane_brain.local_hud import LocalDesktopResetHud
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.protocol import (
    AckEvent,
    ActionResultEvent,
    ClickAction,
    ForegroundWindowInfo,
    FrameEvent,
    HelloEvent,
    HotkeyAction,
    MonitorInfo,
    TypeTextAction,
    UiaElementInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from veripane_brain.setup_cli import load_playbook_payload, main as cli_main
from veripane_brain.text_grounding import (
    TypeIntoSpec,
    parse_type_into_spec,
    select_best_input_uia_match,
)
from veripane_brain.win_ocr import OcrBox, OcrResult


def _dummy_b64() -> str:
    arr = np.full((120, 200, 3), 240, dtype=np.uint8)
    return base64.b64encode(encode_jpeg_rgb(arr, quality=80)).decode("ascii")


def _uia_el(
    name: str,
    control_type: str = "Edit",
    bbox_norm: tuple[int, int, int, int] = (200, 100, 420, 140),
    automation_id: str = "",
    is_enabled: bool = True,
) -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=control_type,
        automation_id=automation_id,
        bbox_norm=bbox_norm,
        bbox_px=(bbox_norm[0] * 2, bbox_norm[1], bbox_norm[2] * 2, bbox_norm[3]),
        is_enabled=is_enabled,
    )


class _FakeOcr:
    def __init__(self, boxes: list[OcrBox]) -> None:
        self._boxes = boxes
        self.calls = 0

    def recognize_base64(self, image_base64: str, **kwargs: Any) -> OcrResult:
        self.calls += 1
        return OcrResult(ok=True, boxes=self._boxes, elapsed_ms=20.0, active_language="zh-Hans-CN")

    def close(self) -> None:
        pass


class _FakeFrameSlot:
    def __init__(self) -> None:
        self._fid = 0
        self._cur: FrameEvent | None = None
        self._b64 = _dummy_b64()

    def peek(self) -> FrameEvent | None:
        return self._cur

    def push(self) -> FrameEvent:
        self._fid += 1
        self._cur = FrameEvent(
            frame_id=self._fid,
            timestamp_ms=int(time.time() * 1000),
            backend="mock",
            physical_width=1920,
            physical_height=1080,
            encoded_width=200,
            encoded_height=120,
            mime_type="image/jpeg",
            dirty_rect_count=1,
            dirty_ratio=0.1,
            capture_latency_ms=1.0,
            image_base64=self._b64,
        )
        return self._cur

    async def wait_next(self, timeout: float | None = None, min_frame_id: int = 0) -> FrameEvent | None:
        return self._cur


class _FakeIpc:
    def __init__(self, uia_snap: UiaSnapshotEvent, *, live: bool = False) -> None:
        mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True)
        vd = VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=not live,
            dpi_aware=True,
            capture_backend="mock",
            monitor=mon,
            virtual_desktop=vd,
            emergency_stop=False,
        )
        self.emergency_stop = False
        self.frames = _FakeFrameSlot()
        self.uia = uia_snap
        self.uia_calls = 0
        self.executed: list[Any] = []

    async def request_frame(self) -> AckEvent:
        self.frames.push()
        return AckEvent(request_id="f", ok=True, message="ok")

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        self.uia_calls += 1
        return self.uia

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed.append(action)
        return ActionResultEvent(
            request_id="a",
            ok=True,
            dry_run=bool(self.hello.dry_run),
            blocked_by_emergency_stop=False,
            message="ok",
        )


def test_parse_type_into_spec_validation() -> None:
    s = parse_type_into_spec({"kind": "type_into", "target": "搜索目标", "text": "alpha", "submit": True})
    assert s.target == "搜索目标"
    assert s.text == "alpha"
    assert s.clear_first is True
    assert s.submit is True
    assert s.source == "auto"

    # Empty text is allowed when clear_first=True (clears an input box!)
    s_clr = parse_type_into_spec({"kind": "type_into", "target": "Search", "text": "", "clear_first": True})
    assert s_clr.text == "" and s_clr.clear_first is True

    with pytest.raises(ValueError, match="target"):
        parse_type_into_spec({"kind": "type_into", "target": "   ", "text": "hi"})
    with pytest.raises(ValueError, match="text"):
        parse_type_into_spec({"kind": "type_into", "target": "Search", "text": "", "clear_first": False})
    with pytest.raises(ValueError, match="clear_first"):
        parse_type_into_spec({"kind": "type_into", "target": "Search", "text": "hi", "clear_first": "yes"})
    with pytest.raises(ValueError, match="unknown field"):
        parse_type_into_spec({"kind": "type_into", "target": "Search", "text": "hi", "foo": 1})


def test_select_best_input_uia_match_direct_and_adjacent_label() -> None:
    # 1) Direct named Edit control wins over Text label with same name
    els_direct = [
        _uia_el("搜索目标", "Text", (50, 200, 150, 230)),
        _uia_el("搜索目标(S):", "Edit", (160, 198, 400, 232)),
    ]
    el, strategy, lbl, cnt = select_best_input_uia_match(
        els_direct, TypeIntoSpec(target="搜索目标", text="alpha")
    )
    assert el is not None
    assert strategy == "direct_input"
    assert el.control_type == "Edit"
    assert cnt >= 1

    # 2) Label-to-adjacent unnamed Edit pairing (horizontal right)
    els_adj = [
        _uia_el("Project Name", "Text", (60, 150, 180, 180)),
        _uia_el("", "Edit", (195, 146, 460, 184), automation_id="txtProj"),
        _uia_el("", "Edit", (195, 320, 460, 358), automation_id="txtOther"),
    ]
    el2, strategy2, lbl2, _ = select_best_input_uia_match(
        els_adj, TypeIntoSpec(target="Project Name", text="VeriPane")
    )
    assert el2 is not None
    assert strategy2 == "adjacent_input"
    assert el2.automation_id == "txtProj"
    assert lbl2 == "Project Name"


def test_type_into_execution_safety_ocr_and_deferred_uia(tmp_path) -> None:
    async def _run() -> None:
        uia_snap = UiaSnapshotEvent(
            request_id="u",
            foreground=ForegroundWindowInfo(hwnd=10, pid=10, process_name="charmap.exe", window_title="字符映射表"),
            elements=[
                _uia_el("搜索目标(S):", "Edit", (200, 400, 440, 440)),
            ],
        )
        fake_ocr = _FakeOcr([OcrBox("Custom Canvas Input", "Custom Canvas Input", (300, 300, 520, 350), (300, 300, 520, 350))])
        cfg = BrainConfig()
        rt = VeriPanePluginRuntime(
            config=cfg,
            embedded_core=False,
            core_live=False,
            enable_hooks=False,
            enable_overlay=False,
            audit_log_path=tmp_path / "audit.jsonl",
            memory_path=tmp_path / "mem.json",
            ocr_engine=fake_ocr,
        )
        ipc = _FakeIpc(uia_snap, live=True)
        rt._ipc = ipc

        # 1) Direct UIA type_into with clear_first + submit AND deferred initial UIA (only 1 request_uia call!)
        res = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "type_into", "target": "搜索目标", "text": "alpha", "clear_first": True, "submit": True}
            ],
            verify_after=False,
        )
        assert res["ok"] is True
        assert ipc.uia_calls == 1, f"Expected deferred initial UIA (1 call), got {ipc.uia_calls}"
        assert res["results"][0]["resolved_target"]["source"] == "com_uia"
        assert res["results"][0]["resolved_target"]["strategy"] == "direct_input"
        assert res["results"][0]["resolved_target"]["center_norm"] == [320, 420]
        assert isinstance(ipc.executed[0], ClickAction)
        assert isinstance(ipc.executed[1], HotkeyAction) and ipc.executed[1].keys == ["ctrl", "a"]
        assert isinstance(ipc.executed[2], HotkeyAction) and ipc.executed[2].keys == ["backspace"]
        assert isinstance(ipc.executed[3], TypeTextAction) and ipc.executed[3].text == "alpha"
        assert isinstance(ipc.executed[4], HotkeyAction) and ipc.executed[4].keys == ["enter"]

        # 2) Tier-3 NEVER TOUCH: typing into unnamed Edit adjacent to "支付密码" label MUST be DENIED (0 OS events!)
        ipc.executed.clear()
        ipc.uia = UiaSnapshotEvent(
            request_id="u_pwd",
            foreground=ForegroundWindowInfo(hwnd=10, pid=10, process_name="wallet.exe", window_title="Checkout"),
            elements=[
                _uia_el("支付密码", "Text", (100, 500, 200, 530)),
                _uia_el("", "Edit", (220, 498, 420, 532), automation_id="pwdBox"),
            ],
        )
        res_pwd = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "type_into", "target": "支付密码", "text": "123456"}],
            verify_after=False,
        )
        assert res_pwd["ok"] is False
        assert res_pwd["status"] == "denied"
        assert res_pwd["tier"] == "tier3_never_touch"
        assert len(ipc.executed) == 0

        # 3) Tier-2 Confirmation: dangerous shell command payload MUST be blocked BEFORE even clicking the Edit!
        ipc.executed.clear()
        ipc.uia = uia_snap
        res_cmd = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "type_into", "target": "搜索目标", "text": "powershell -enc abc"}],
            verify_after=False,
        )
        assert res_cmd["ok"] is False
        assert res_cmd["status"] == "confirmation_required"
        assert len(ipc.executed) == 0

        # 4) Zero-UIA OCR fallback works cleanly!
        ipc.executed.clear()
        ipc.uia = UiaSnapshotEvent(
            request_id="u2",
            foreground=ForegroundWindowInfo(hwnd=11, pid=11, process_name="canvas.exe", window_title="Canvas"),
            elements=[],
        )
        res_ocr = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "type_into", "target": "Custom Canvas Input", "text": "hello", "clear_first": False}],
            verify_after=False,
        )
        assert res_ocr["ok"] is True
        assert res_ocr["results"][0]["resolved_target"]["source"] == "win_ocr"
        assert res_ocr["results"][0]["resolved_target"]["center_norm"] == [410, 325]
        assert fake_ocr.calls == 1

        # 5) EMERGENCY_STOP aborts immediately!
        ipc.emergency_stop = True
        res_es = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "type_into", "target": "Custom Canvas Input", "text": "blocked"}],
            verify_after=False,
        )
        assert res_es["ok"] is False
        assert res_es["status"] == "blocked_by_emergency_stop"

    asyncio.run(_run())


def test_playbook_loader_and_cli_run_dry_run(tmp_path, capsys) -> None:
    pb_file = tmp_path / "demo.json"
    pb_file.write_text(
        json.dumps(
            {
                "name": "Safe dry-run demo",
                "actions": [
                    {"kind": "wait", "ms": 10},
                ],
                "verify_after": False,
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    loaded = load_playbook_payload(str(pb_file))
    assert loaded["name"] == "Safe dry-run demo"
    assert len(loaded["actions"]) == 1

    # Array shorthand format
    arr_file = tmp_path / "arr.json"
    arr_file.write_text(json.dumps([{"kind": "wait", "ms": 5}]), encoding="utf-8")
    loaded_arr = load_playbook_payload(str(arr_file))
    assert loaded_arr["name"] == "arr.json"
    assert len(loaded_arr["actions"]) == 1

    # CLI run defaults strictly to dry_run and exits 0!
    rc = cli_main(["run", str(pb_file), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True
    assert out["mode"] == "dry_run"
    assert out["executed_count"] == 1

    # Invalid/missing file returns exit code 1 with structured JSON
    rc_bad = cli_main(["run", str(tmp_path / "does_not_exist.json"), "--json"])
    out_bad = json.loads(capsys.readouterr().out)
    assert rc_bad == 1
    assert out_bad["ok"] is False
    assert out_bad["status"] == "invalid_playbook"


def test_hud_status_exposes_noactivate_and_mcp_keeps_11_tools(tmp_path) -> None:
    async def _noop() -> None:
        return None

    hud = LocalDesktopResetHud(on_request_reset=_noop, on_request_estop=_noop, enabled=False)
    st = hud.status_dict()
    assert "noactivate" in st
    assert st["noactivate"] is False

    rt = VeriPanePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    mcp = create_mcp_server(rt)
    tools = asyncio.run(mcp.list_tools())
    assert len(tools) == 11
    act_tool = next(t for t in tools if t.name == "desktop_perform_actions")
    schema_str = str(getattr(act_tool, "input_schema", None) or getattr(act_tool, "inputSchema", None))
    assert "type_into" in schema_str
    assert "click_text" in schema_str

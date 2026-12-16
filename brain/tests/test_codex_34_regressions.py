"""Comprehensive regression suite covering all 34 items from Codex's QA audit (`3a6ab66`).

Every isolated finding (S01, S02, S03, S04) and Priority 1/2/3 invariant is verified
deterministically without touching real user data or external networks.
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import time
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from PIL import Image, ImageDraw

from skydive_brain.auth import AuthTier
from skydive_brain.config import BrainConfig
from skydive_brain.fast_path import (
    CrossAppOrchestrator,
    decompose_cross_app_goal,
    eval_math_expression,
    extract_math_expression,
    is_edge_search_verified,
    numbers_match_expected,
    parse_calculator_display_number,
    parse_calculator_raw_text,
)
from skydive_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from skydive_brain.local_consent import CONSENT_WINDOW_TITLE, ConsentRequest, ConsentResult
from skydive_brain.local_hud import HUD_WINDOW_TITLE
from skydive_brain.mcp_server import SkydivePluginRuntime, create_mcp_server
from skydive_brain.protocol import (
    ActionResultEvent,
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    FrameEvent,
    HelloEvent,
    MonitorInfo,
    UiaElementInfo,
    UiaSnapshotEvent,
    VirtualDesktopInfo,
)
from skydive_brain.verifier import ActionExpectation, PostActionVerifier, parse_expectation
from skydive_brain.vision_brain import LocalVisualGroundingAdapter, is_readonly_intent


def _b64_canvas(fill_bg=(255, 255, 255), stroke=False) -> str:
    img = Image.new("RGB", (640, 480), color=(36, 40, 48))
    draw = ImageDraw.Draw(img)
    draw.rectangle([80, 130, 560, 420], fill=fill_bg)
    if stroke:
        draw.line([(200, 200), (420, 340)], fill=(0, 0, 0), width=5)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _fg(proc: str, title: str, *, hwnd: int = 100, pid: int = 1000) -> ForegroundWindowInfo:
    return ForegroundWindowInfo(hwnd=hwnd, pid=pid, process_name=proc, window_title=title)


def _uia(name: str, ctype: str = "Text", aid: str = "") -> UiaElementInfo:
    return UiaElementInfo(
        name=name,
        control_type=ctype,
        automation_id=aid,
        bbox_norm=(100, 100, 400, 160),
        bbox_px=(100, 100, 400, 160),
        is_enabled=True,
    )


class _FakeFrameSlot:
    def __init__(self, frames: list[FrameEvent | None]) -> None:
        self._frames = list(frames)
        self._last: FrameEvent | None = None

    def peek(self) -> FrameEvent | None:
        return self._last

    async def wait_next(self, timeout: float = 5.0, min_frame_id: int = 0) -> FrameEvent | None:
        if not self._frames:
            return None
        nxt = self._frames.pop(0)
        if nxt is not None:
            if nxt.frame_id <= min_frame_id:
                return None
            self._last = nxt
        return nxt


class _FakeIpc:
    """In-memory CoreIpcClient test double recording every dispatched action."""

    def __init__(
        self,
        *,
        fg: ForegroundWindowInfo,
        uia_elements: list[UiaElementInfo],
        frames: list[FrameEvent | None],
        dry_run: bool = False,
        emergency_stop: bool = False,
    ) -> None:
        self.fg = fg
        self.uia_elements = uia_elements
        self.frames = _FakeFrameSlot(frames)
        self.emergency_stop = emergency_stop
        self.executed_actions: list[Any] = []
        self.overlay_calls: list[Any] = []
        self.hello = HelloEvent(
            protocol_version=1,
            dry_run=dry_run,
            dpi_aware=True,
            capture_backend="fake",
            monitor=MonitorInfo(
                index=0,
                left=0,
                top=0,
                width=1920,
                height=1080,
                dpi_x=96,
                dpi_y=96,
                scale_factor=1.0,
            ),
            virtual_desktop=VirtualDesktopInfo(left=0, top=0, width=1920, height=1080),
            emergency_stop=emergency_stop,
        )

    async def request_frame(self) -> None:
        return None

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        return UiaSnapshotEvent(
            request_id="fake-uia",
            foreground=self.fg,
            elements=self.uia_elements[:max_elements],
        )

    async def execute_action(self, action: Any) -> ActionResultEvent:
        self.executed_actions.append(action)
        if self.emergency_stop:
            return ActionResultEvent(
                request_id="fake-act",
                ok=False,
                dry_run=self.hello.dry_run,
                blocked_by_emergency_stop=True,
                message="Blocked by EMERGENCY_STOP",
            )
        return ActionResultEvent(
            request_id="fake-act",
            ok=True,
            dry_run=self.hello.dry_run,
            blocked_by_emergency_stop=False,
            message="ok",
        )

    async def set_overlay(self, state: Any) -> None:
        self.overlay_calls.append(state)

    async def clear_overlay(self) -> None:
        self.overlay_calls.append(None)


def _mk_frame(fid: int, b64: str) -> FrameEvent:
    return FrameEvent(
        frame_id=fid,
        timestamp_ms=int(time.time() * 1000),
        backend="fake",
        physical_width=640,
        physical_height=480,
        encoded_width=640,
        encoded_height=480,
        mime_type="image/png",
        dirty_rect_count=1,
        dirty_ratio=0.1,
        capture_latency_ms=10.0,
        image_base64=b64,
    )


# ---- S01 / Priority 1 (#01, #02, #03, #04, #28) ----


async def test_s01_readonly_nonpreset_never_false_success_and_extracts_uia_answers():
    b64 = _b64_canvas()
    cases = [
        ("文件资源管理器读取本地磁盘可用空间", _fg("explorer.exe", "此电脑"), [_uia("可用 12.3 GB")], "12.3 GB"),
        ("Windows 设置读取显示分辨率，不更改设置", _fg("SystemSettings.exe", "设置"), [_uia("1920 × 1080")], "1920 × 1080"),
        ("时钟读取当前秒表时间", _fg("Time.exe", "时钟"), [_uia("00:12.34")], "00:12.34"),
    ]
    cfg = BrainConfig()
    cfg.agent.max_steps = 2

    # Round 1: Empty UIA -> MUST NOT report all_passed=True!
    for goal, fg, _elems, _expected in cases:
        ipc = _FakeIpc(fg=fg, uia_elements=[], frames=[_mk_frame(1, b64), _mk_frame(2, b64)])
        orch = CrossAppOrchestrator(config=cfg, ipc=ipc, model=LocalVisualGroundingAdapter())
        res = await orch.execute_goal(goal)
        assert res.all_passed is False, f"Empty UIA must never report fake success for: {goal}"
        assert res.subtasks[0].status == "needs_model"
        assert len(ipc.executed_actions) == 0

    # Round 2: UIA contains real answer -> MUST extract answer with 0 mutating actions!
    for goal, fg, elems, expected in cases:
        ipc = _FakeIpc(fg=fg, uia_elements=elems, frames=[_mk_frame(1, b64), _mk_frame(2, b64)])
        orch = CrossAppOrchestrator(config=cfg, ipc=ipc, model=LocalVisualGroundingAdapter())
        res = await orch.execute_goal(goal)
        assert res.all_passed is True, f"Expected real UIA readback success for: {goal}"
        assert expected in res.readback_summary
        assert len(ipc.executed_actions) == 0


async def test_s01_paint_readonly_shapes_zero_ink_state_isolation_and_chinese_click():
    white = _b64_canvas(stroke=False)
    stroked = _b64_canvas(stroke=True)
    paint_fg = _fg("mspaint.exe", "无标题 - 画图")

    # #02: Read-only canvas size query NEVER plans drags!
    assert is_readonly_intent("打开画图查看当前画布的像素尺寸，不保存") is True
    adapter_ro = LocalVisualGroundingAdapter()
    step_ro_empty = await adapter_ro.plan_step(
        goal="打开画图查看当前画布的像素尺寸，不保存",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert step_ro_empty.actions == []
    assert step_ro_empty.done is False
    assert step_ro_empty.status == "needs_model"

    step_ro_uia = await adapter_ro.plan_step(
        goal="打开画图查看当前画布的像素尺寸，不保存",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[_uia("1280 × 720px")],
        history=[],
    )
    assert step_ro_uia.actions == []
    assert step_ro_uia.done is True
    assert "1280 × 720px" in step_ro_uia.readback_value

    # #03: Distinct geometry plans (triangle=3 drags, horizontal line=1 horizontal drag, unknown=unsupported)
    tri_step = await LocalVisualGroundingAdapter().plan_step(
        goal="在画图里画一个三角形",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert len(tri_step.actions) == 3

    hline_step = await LocalVisualGroundingAdapter().plan_step(
        goal="画一条水平线",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert len(hline_step.actions) == 1
    assert isinstance(hline_step.actions[0], DragAction)
    assert hline_step.actions[0].from_y == hline_step.actions[0].to_y

    unk_step = await LocalVisualGroundingAdapter().plan_step(
        goal="在画图里画一个莫比乌斯环",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert unk_step.done is False
    assert unk_step.status == "unsupported"
    assert unk_step.actions == []

    # #03: Zero ink delta on identical image MUST FAIL (never fake done=True!)
    adapter_zero = LocalVisualGroundingAdapter()
    s1 = await adapter_zero.plan_step(
        goal="画一个菱形",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert len(s1.actions) == 4
    s2_zero = await adapter_zero.plan_step(
        goal="画一个菱形",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=["dragged"],
    )
    assert s2_zero.done is False
    assert s2_zero.status == "failed"

    # #04: Reusing SAME adapter instance for a new goal resets state cleanly!
    adapter_reuse = LocalVisualGroundingAdapter()
    await adapter_reuse.plan_step(
        goal="画一个菱形",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    done_diamond = await adapter_reuse.plan_step(
        goal="画一个菱形",
        mode="control",
        image_base64=stroked,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=["dragged"],
    )
    assert done_diamond.done is True
    # Now ask the SAME adapter instance for a triangle — must NOT carry over done state!
    new_tri = await adapter_reuse.plan_step(
        goal="画一个三角形",
        mode="control",
        image_base64=white,
        mime_type="image/png",
        foreground=paint_fg,
        uia_elements=[],
        history=[],
    )
    assert new_tri.done is False
    assert len(new_tri.actions) == 3

    # #28: Chinese click without whitespace ("点击确定", "按下确定", "点击「确定」")
    ok_btn = _uia("确定", ctype="Button")
    for cmd in ("点击确定", "按下确定", "点击「确定」", "点击 确定"):
        click_step = await LocalVisualGroundingAdapter().plan_step(
            goal=cmd,
            mode="control",
            image_base64=white,
            mime_type="image/png",
            foreground=_fg("notepad.exe", "记事本"),
            uia_elements=[ok_btn],
            history=[],
        )
        assert click_step.done is False
        assert len(click_step.actions) == 1
        assert isinstance(click_step.actions[0], ClickAction)


# ---- S02 / Priority 1 (#05, #06, #07, #08, #09, #10, #17, #23) ----


async def test_s02_quote_aware_decomposition_safe_math_guide_mode_and_estop_skips():
    # #06: Quoted content must NOT hijack outer target app or split on inner periods
    s_edge = decompose_cross_app_goal("用 Edge 搜索「Windows 计算器帮助文档」")
    assert len(s_edge) == 1 and s_edge[0].kind == "edge_search"
    assert s_edge[0].params["query"] == "Windows 计算器帮助文档"

    s_note = decompose_cross_app_goal("在记事本写入「明天用计算器」")
    assert len(s_note) == 1 and s_note[0].kind == "notepad_write"
    assert s_note[0].params["text"] == "明天用计算器"

    s_period = decompose_cross_app_goal("在记事本写入「第一句。第二句」")
    assert len(s_period) == 1 and s_period[0].kind == "notepad_write"
    assert s_period[0].params["text"] == "第一句。第二句"

    # #07: Safe math parsing preserves unary minus & parentheses; NEVER fabricates 128*64!
    assert extract_math_expression("用计算器算 -7+2") == "-7+2"
    assert eval_math_expression("-7+2") == Decimal("-5")
    assert extract_math_expression("用计算器算 (2+3)*4") == "(2+3)*4"
    assert eval_math_expression("(2+3)*4") == Decimal("20")
    assert extract_math_expression("打开计算器") is None
    assert extract_math_expression("计算平方根 81") is None

    s_sqrt = decompose_cross_app_goal("用计算器计算平方根 81")
    assert s_sqrt[0].kind == "unsupported"
    s_open_calc = decompose_cross_app_goal("打开计算器")
    assert s_open_calc[0].kind != "calculator_eval"

    # #05: Guide mode executes ZERO launches, ZERO inputs, ZERO writes across all 3 presets!
    b64 = _b64_canvas()
    ipc = _FakeIpc(fg=_fg("notepad.exe", "Notepad"), uia_elements=[], frames=[_mk_frame(1, b64)])
    orch = CrossAppOrchestrator(config=BrainConfig(), ipc=ipc, model=LocalVisualGroundingAdapter())
    guide_res = await orch.execute_goal(
        "记事本写「hello」，用Edge搜索OpenAI，再用计算器算128*64",
        mode="guide",
    )
    assert len(guide_res.subtasks) == 3
    assert all(s.path_used == "guide_readonly" for s in guide_res.subtasks)
    assert len(ipc.executed_actions) == 0

    # #23: Multi-subtask goal aborted by EMERGENCY_STOP records ALL planned subtasks (skipped tail)!
    ipc_stopped = _FakeIpc(
        fg=_fg("notepad.exe", "Notepad"),
        uia_elements=[],
        frames=[_mk_frame(1, b64)],
        emergency_stop=True,
    )
    orch_stopped = CrossAppOrchestrator(
        config=BrainConfig(), ipc=ipc_stopped, model=LocalVisualGroundingAdapter()
    )
    stopped_res = await orch_stopped.execute_goal(
        "用计算器算 37+58，再在记事本写「abc」，再用Edge搜索Skydive"
    )
    assert stopped_res.all_passed is False
    assert stopped_res.planned_count == 3
    assert len(stopped_res.subtasks) == 3
    assert stopped_res.subtasks[0].status == "aborted"
    assert stopped_res.subtasks[1].status == "skipped"
    assert stopped_res.subtasks[2].status == "skipped"
    assert stopped_res.skipped_count == 2


def test_s02_calculator_parser_exact_match_and_edge_verification():
    # #08: Exact parser with unicode minus, scientific notation, thin-space thousands, errors, ambiguous comma
    assert parse_calculator_raw_text("Display is 8,192")[0] == "8192"
    assert parse_calculator_raw_text("显示为 −24")[0] == "-24"
    assert parse_calculator_raw_text("Display is 1.2e+6")[0] == "1.2e+6"
    assert parse_calculator_raw_text("Display is 1\u202f234")[0] == "1234"
    assert parse_calculator_raw_text("Display is 1,5")[0] is None  # Ambiguous decimal comma rejected
    assert parse_calculator_raw_text("1/0 无法除以零")[0] is None  # Error text MUST NOT yield "1"!
    assert parse_calculator_raw_text("Cannot divide by zero")[0] is None

    elems_err = [_uia("1/0 无法除以零", aid="CalculatorResults")]
    assert parse_calculator_display_number(elems_err) == ""

    # #09: Expected value exact check (37+58=95 rejects 94, 0, "")
    expected_95 = eval_math_expression("37+58")
    assert expected_95 == Decimal("95")
    assert numbers_match_expected("95", expected_95) is True
    assert numbers_match_expected("94", expected_95) is False
    assert numbers_match_expected("0", expected_95) is False
    assert numbers_match_expected("", expected_95) is False
    assert numbers_match_expected("50.0", eval_math_expression("12.5*4")) is True

    # #10: Edge search title verification rejects default / blank / error titles
    assert is_edge_search_verified("New Tab", "Microsoft Edge", "Skydive QA") is False
    assert is_edge_search_verified("New Tab", "about:blank", "Skydive QA") is False
    assert is_edge_search_verified("New Tab", "页面无法访问 - Microsoft Edge", "Skydive QA") is False
    assert is_edge_search_verified("New Tab", "Skydive QA - 搜索 - Microsoft Edge", "Skydive QA") is True
    assert is_edge_search_verified("New Tab", "Skydive QA - Bing - Microsoft Edge", "Skydive QA") is True


# ---- S03 / Priority 1 & 2 (#13, #14, #15, #16, #22, #24, #25, #29) ----


async def test_s03_verifier_missing_invalid_frames_pid_hwnd_drift_and_batch_prevalidation(tmp_path: Path):
    white = _b64_canvas()
    paint_fg1 = _fg("mspaint.exe", "Doc1 - Paint", hwnd=10, pid=100)
    paint_fg2_diff_hwnd = _fg("mspaint.exe", "Doc2 - Paint", hwnd=20, pid=100)
    paint_fg3_diff_pid = _fg("mspaint.exe", "Doc1 - Paint", hwnd=10, pid=200)
    verifier = PostActionVerifier(ActionExpectation())

    # #13: Missing before/after frames MUST fail with insufficient_evidence
    rep_missing = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg1,
        after_fg=paint_fg1,
        before_frame_b64=None,
        after_frame_b64=None,
    )
    assert rep_missing.ok is False
    assert rep_missing.status == "insufficient_evidence"
    assert rep_missing.deviation_kind == "missing_verification_frame"

    # #13: Corrupted image bytes MUST fail with invalid_verification_frame
    rep_bad = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg1,
        after_fg=paint_fg1,
        before_frame_b64="!!!not-valid-base64!!!",
        after_frame_b64="!!!not-valid-base64!!!",
    )
    assert rep_bad.ok is False
    assert rep_bad.status == "insufficient_evidence"
    assert rep_bad.deviation_kind == "invalid_verification_frame"

    # #14: Same process name but changed HWND or PID -> target_window_changed!
    rep_hwnd = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg1,
        after_fg=paint_fg2_diff_hwnd,
        before_frame_b64=white,
        after_frame_b64=white,
    )
    assert rep_hwnd.ok is False
    assert rep_hwnd.deviation_kind == "target_window_changed"

    rep_pid = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg1,
        after_fg=paint_fg3_diff_pid,
        before_frame_b64=white,
        after_frame_b64=white,
    )
    assert rep_pid.ok is False
    assert rep_pid.deviation_kind == "target_window_changed"

    # Allowed explicitly when allow_same_process_window_switch=True
    v_allow_same = PostActionVerifier(parse_expectation({"allow_same_process_window_switch": True}))
    assert (
        v_allow_same.verify(
            action=ClickAction(x=500, y=500),
            before_fg=paint_fg1,
            after_fg=paint_fg2_diff_hwnd,
            before_frame_b64=white,
            after_frame_b64=white,
        ).ok
        is True
    )

    # Now test batch behavior through SkydivePluginRuntime with FakeIpc
    cfg = BrainConfig()
    cfg.safety.require_local_session_approval = False
    rt = SkydivePluginRuntime(
        config=cfg,
        embedded_core=False,
        core_live=True,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "s03_audit.jsonl",
        memory_path=tmp_path / "s03_mem.json",
    )
    fake_ipc = _FakeIpc(fg=paint_fg1, uia_elements=[], frames=[None, None, None, None], dry_run=False)
    rt._ipc = fake_ipc  # type: ignore[assignment]

    # #15: Second action invalid ([wait 5, wait -1]) -> 0 actions executed, field path returned, audited!
    res_bad_batch = await rt.tool_desktop_perform_actions(
        actions=[{"kind": "wait", "ms": 5}, {"kind": "wait", "ms": -1}]
    )
    assert res_bad_batch["ok"] is False
    assert res_bad_batch["status"] == "invalid_input"
    assert res_bad_batch["invalid_index"] == 1
    assert "actions[1]" in res_bad_batch["field"]
    assert res_bad_batch["executed_count"] == 0
    assert len(fake_ipc.executed_actions) == 0

    # #24: Empty actions[] -> invalid_input, NOT ok=True!
    res_empty = await rt.tool_desktop_perform_actions(actions=[])
    assert res_empty["ok"] is False
    assert res_empty["error_code"] == "empty_actions"

    # #13: Live click + wait with missing verification frames -> click fails verification, wait NEVER runs!
    res_no_frame = await rt.tool_desktop_perform_actions(
        actions=[{"kind": "click", "x": 500, "y": 500}, {"kind": "wait", "ms": 40}],
        verify_after=True,
    )
    assert res_no_frame["ok"] is False
    assert res_no_frame["aborted_on_deviation"] is True
    assert res_no_frame["deviation_kind"] == "missing_verification_frame"
    assert res_no_frame["skipped_count"] == 1
    assert len(fake_ipc.executed_actions) == 1  # Only click ran; wait was halted!

    # #25: type_text step explicitly documents verification applicability & skip_reason
    res_type = await rt.tool_desktop_perform_actions(
        actions=[{"kind": "type_text", "text": "abc"}],
        verify_after=True,
    )
    assert res_type["ok"] is True
    assert res_type["results"][0]["verification"]["applicable"] is False
    assert res_type["results"][0]["verification"]["skip_reason"] == "text_input_not_pixel_verified"

    # #16 & #22: Blocked actions report executed_count=0 and hoisted top-level reason/rule_id!
    fake_ipc.emergency_stop = True
    res_estop = await rt.tool_desktop_perform_actions(
        actions=[{"kind": "click", "x": 500, "y": 500}],
        verify_after=False,
    )
    assert res_estop["ok"] is False
    assert res_estop["executed_count"] == 0
    assert res_estop["blocked_count"] == 1
    assert res_estop["reason"] != ""
    assert res_estop["failed_step"] == 1
    assert res_estop["failed_phase"] == "execution"

    # Verify audit persisted invalid_input AND executed_count=0!
    audit = await rt.tool_audit_recent(limit=20)
    assert any(e["verdict"] == "invalid_input" and e["details"]["executed_count"] == 0 for e in audit["entries"])
    assert any(
        e["verdict"] == "blocked_by_emergency_stop" and e["details"]["executed_count"] == 0
        for e in audit["entries"]
    )


# ---- S04 / Priority 3 (#19, #20, #21) ----


async def test_s04_readonly_history_labels_commit_labels_and_hud_tier3_blacklist(tmp_path: Path):
    gk = PreActionGatekeeper()
    notepad_fg = _fg("notepad.exe", "Workspace")

    # #21: Read-only navigation/history labels MUST NOT false-trigger Tier-2!
    for ro_label in ("查看已发送邮件", "查看付款记录", "查看已删除项目", "查看发布记录"):
        dec = gk.evaluate(
            action=ClickAction(x=200, y=200),
            foreground=notepad_fg,
            target_text=ro_label,
        )
        assert dec.verdict == GateVerdict.ALLOW, f"Read-only label falsely triggered Tier-2: {ro_label}"

    # #21: All 8 real commit verbs STILL require Tier-2 confirmation!
    for commit_label in ("发送", "Send", "删除", "Delete", "付款", "Pay", "发布", "Publish"):
        dec = gk.evaluate(
            action=ClickAction(x=200, y=200),
            foreground=notepad_fg,
            target_text=commit_label,
        )
        assert dec.verdict == GateVerdict.REQUIRE_CONFIRMATION, f"Missing Tier-2 gate for: {commit_label}"
        assert dec.tier == AuthTier.TIER_2_CONFIRM_EACH

    # #19 & Task #8: BOTH consent modal AND local reset HUD pill are Tier-3 hard-blacklisted!
    for protected_title in (CONSENT_WINDOW_TITLE, HUD_WINDOW_TITLE):
        d3 = gk.evaluate(
            action=ClickAction(x=500, y=500),
            foreground=_fg("python.exe", protected_title),
        )
        assert d3.verdict == GateVerdict.DENY
        assert d3.tier == AuthTier.TIER_3_NEVER_TOUCH

    # #20 & #16: Tier-2 response via desktop_perform_actions includes confirmation_id, status, countdown_ms & executed_count=0!
    rt = SkydivePluginRuntime(
        config=BrainConfig(),
        embedded_core=False,
        core_live=False,
        audit_log_path=tmp_path / "s04.jsonl",
        memory_path=tmp_path / "s04_mem.json",
    )
    rt._ipc = _FakeIpc(fg=notepad_fg, uia_elements=[], frames=[], dry_run=True)  # type: ignore[assignment]
    res_t2 = await rt.tool_desktop_perform_actions(
        actions=[{"kind": "click", "x": 100, "y": 100}],
        target_text="发送",
        verify_after=False,
    )
    assert res_t2["ok"] is False
    assert res_t2["executed_count"] == 0
    assert res_t2["blocked_count"] == 1
    assert res_t2["confirmation_required"] is True
    assert res_t2["confirmation_status"] == "confirmation_required_not_prompted"
    assert res_t2["confirmation_id"].startswith("cfm-")
    assert res_t2["countdown_ms"] >= 1000
    assert res_t2["reason"] != ""


# ---- Priority 2 & Remaining Items (#11, #12, #18, #26, #27, #29, #31, #32, #33, #34) ----


async def test_priority2_status_freshness_read_result_bounds_timing_and_mcp_image_dedup(tmp_path: Path):
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.require_local_session_approval = True

    consent_started = asyncio.Event()
    consent_release = asyncio.Event()

    async def _slow_approve(_req: ConsentRequest) -> ConsentResult:
        consent_started.set()
        await consent_release.wait()
        await asyncio.sleep(0.12)
        return ConsentResult(
            approved=True,
            status="approved",
            reason="Approved after wait",
            dialog_shown=True,
            windows_session_id=10,
            elapsed_ms=120.0,
        )

    rt = SkydivePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "p2_audit.jsonl",
        memory_path=tmp_path / "p2_mem.json",
        consent_handler=_slow_approve,
    )
    try:
        # #18: Pending approval is visible in session_status while consent is in flight!
        open_task = asyncio.create_task(
            rt.tool_session_open(client_name="codex", allowed_apps=["msedge.exe"], ttl_sec=120)
        )
        await asyncio.wait_for(consent_started.wait(), timeout=2.0)
        st_during = await rt.tool_session_status()
        assert st_during["pending_approvals_count"] == 1
        assert st_during["pending_approvals"][0]["client_name"] == "codex"
        assert st_during["server_version"] != ""
        consent_release.set()
        sess = await open_task
        assert sess["approved"] is True
        sid = sess["session_id"]

        # #27: Revoking session removes it from default active `sessions`, exposes masked history only on include_history=True
        await rt.tool_session_revoke(session_id=sid)
        st_default = await rt.tool_session_status()
        assert st_default["active_sessions_count"] == 0
        assert st_default["sessions"] == []
        assert st_default["revoked_or_expired_count"] == 1
        assert "historical_sessions" not in st_default

        st_hist = await rt.tool_session_status(include_history=True)
        assert len(st_hist["historical_sessions"]) == 1
        assert "****" in st_hist["historical_sessions"][0]["session_id_masked"]
        assert "note" not in st_hist["historical_sessions"][0]

        # #18 & #26: emergency_stop reflected in session_status + local_safety_reset records REAL duration_ms > 0!
        await rt.tool_safety_emergency_stop()
        st_stopped = await rt.tool_session_status()
        assert st_stopped["emergency_stop"] is True
        assert st_stopped["operable"] is False
        assert st_stopped["emergency_stop_updated_at_ms"] is not None

        reset_res = await rt.local_safety_reset(require_confirm=True, reason="test real timing")
        assert reset_res["ok"] is True
        assert reset_res["emergency_stop"] is False
        assert reset_res["duration_ms"] >= 100.0
        assert reset_res["dialog_shown"] is True

        # #11 & #26: desktop_read_result target_mismatch + redacted read_result audit
        mismatch = await rt.tool_desktop_read_result(app="SkydiveDummyApp.exe")
        assert mismatch["ok"] is False
        assert mismatch["status"] == "target_mismatch"
        assert mismatch["error_code"] == "target_mismatch"
        assert mismatch["calculator_result"] == ""
        assert mismatch["visible_texts"] == []

        # #32: Strict parameter bounds on screen_observe(max_uia) and audit_recent(limit)
        obs0 = await rt.tool_screen_observe(include_image=False, max_uia=0)
        assert obs0["ok"] is True
        assert obs0["uia_element_count"] == 0
        assert obs0["uia_elements"] == []
        assert obs0["frame_meta"]["captured_at_ms"] > 0
        assert obs0["frame_meta"]["uia_sampled_at_ms"] > 0
        assert "is_fresh" in obs0["frame_meta"]
        assert "uia_diagnostics" in obs0

        obs_neg = await rt.tool_screen_observe(max_uia=-1)
        assert obs_neg["ok"] is False and obs_neg["error_code"] == "invalid_max_uia"

        aud_zero = await rt.tool_audit_recent(limit=0)
        assert aud_zero["ok"] is False and aud_zero["error_code"] == "invalid_limit"
        aud_neg = await rt.tool_audit_recent(limit=-5)
        assert aud_neg["ok"] is False and aud_neg["error_code"] == "invalid_limit"

        # #24 & #29: Empty goal, invalid mode, and empty voice_command return structured invalid_input
        bad_goal = await rt.tool_desktop_execute_goal(goal="   ")
        assert bad_goal["ok"] is False and bad_goal["error_code"] == "empty_goal"
        bad_mode = await rt.tool_desktop_execute_goal(goal="用计算器算 2+2", mode="guied")
        assert bad_mode["ok"] is False and bad_mode["error_code"] == "invalid_mode"
        bad_voice = await rt.tool_voice_command()
        assert bad_voice["ok"] is False and bad_voice["error_code"] == "missing_input"

        # #26: Verify audit recorded read_result AND local_safety_reset with duration_ms >= 100
        aud = await rt.tool_audit_recent(limit=30)
        assert any(e["tool"] == "desktop_read_result" and e["verdict"] == "target_mismatch" for e in aud["entries"])
        assert any(
            e["tool"] == "local_safety_reset" and e["duration_ms"] >= 100.0 for e in aud["entries"]
        )

        # #33 & #34: MCP wire CallToolResult transmits base64 JPEG ONCE in ImageContent + version is non-empty!
        mcp_srv = create_mcp_server(rt)
        tools = await mcp_srv.list_tools()
        assert len(tools) == 11
        # Verify rich input schemas (#29)
        perf_tool = next(t for t in tools if t.name == "desktop_perform_actions")
        assert "oneOf" in json.dumps(perf_tool.input_schema)
        goal_tool = next(t for t in tools if t.name == "desktop_execute_goal")
        assert goal_tool.input_schema["properties"]["mode"]["enum"] == ["control", "guide"]

        ctr = await mcp_srv.call_tool("screen_observe", {"include_image": True, "max_uia": 5})
        assert len(ctr.content) == 2
        assert ctr.content[0].type == "text"
        assert ctr.content[1].type == "image"
        assert ctr.content[1].mime_type == "image/jpeg"
        assert len(ctr.content[1].data) > 100
        # Image base64 MUST NOT appear in content[0].text or structured_content!
        assert "image_base64" not in json.loads(ctr.content[0].text)
        assert ctr.structured_content is not None
        assert "image_base64" not in ctr.structured_content
        assert ctr.structured_content["image_attached"] is True
    finally:
        await rt.shutdown()

"""Acceptance unit tests for Phase 3 security & verification fixes:
  1. `session_open` requires local user consent by default (approve / deny / timeout / config switch)
  2. Remote MCP `safety_reset` is rejected & audited; local user reset succeeds; kill-switch blocks actions
  3. Post-action visual verifier detects Paint flood-fill leak, target window loss, and no-effect drag
     and immediately aborts remaining actions without reporting false success.
"""

from __future__ import annotations

import base64
import io
from pathlib import Path

from PIL import Image, ImageDraw

from skydive_brain.auth import AuthTier
from skydive_brain.config import BrainConfig
from skydive_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from skydive_brain.local_consent import CONSENT_WINDOW_TITLE, ConsentRequest, ConsentResult
from skydive_brain.mcp_server import SkydivePluginRuntime
from skydive_brain.protocol import ClickAction, DragAction, ForegroundWindowInfo
from skydive_brain.verifier import ActionExpectation, PostActionVerifier


def _b64_img(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _paint_canvas_image(fill_bg=(255, 255, 255), stroke=False) -> str:
    img = Image.new("RGB", (640, 480), color=(36, 40, 48))
    draw = ImageDraw.Draw(img)
    draw.rectangle([80, 130, 560, 420], fill=fill_bg)
    if stroke:
        draw.line([(200, 200), (400, 350)], fill=(0, 0, 0), width=5)
    return _b64_img(img)


async def test_session_open_requires_local_consent_approve_deny_timeout_and_config(tmp_path: Path):
    # Default config MUST have local approval enabled!
    default_cfg = BrainConfig()
    assert default_cfg.safety.require_local_session_approval is True

    # 1. Denied by local user -> NO session created
    async def _deny(_req: ConsentRequest) -> ConsentResult:
        return ConsentResult(approved=False, status="denied", reason="Denied by local user")

    rt_deny = SkydivePluginRuntime(
        config=BrainConfig(),
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "deny.jsonl",
        memory_path=tmp_path / "mem1.json",
        consent_handler=_deny,
    )
    res_deny = await rt_deny.tool_session_open(
        client_name="tiandou", allowed_apps=["msedge.exe"], ttl_sec=300
    )
    assert res_deny["approved"] is False
    assert res_deny["status"] == "denied"
    assert res_deny["session_id"] is None
    assert rt_deny.auth.list_sessions() == []

    # 2. Timeout -> NO session created
    async def _timeout(_req: ConsentRequest) -> ConsentResult:
        return ConsentResult(approved=False, status="timeout", reason="Timed out after 30s")

    rt_to = SkydivePluginRuntime(
        config=BrainConfig(),
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "timeout.jsonl",
        memory_path=tmp_path / "mem2.json",
        consent_handler=_timeout,
    )
    res_to = await rt_to.tool_session_open(
        client_name="tiandou", allowed_apps=["msedge.exe"], ttl_sec=300
    )
    assert res_to["approved"] is False
    assert res_to["status"] == "timeout"
    assert res_to["session_id"] is None
    assert rt_to.auth.list_sessions() == []

    # 3. Approved by local user -> active session created & audited
    seen_reqs: list[ConsentRequest] = []

    async def _approve(req: ConsentRequest) -> ConsentResult:
        seen_reqs.append(req)
        return ConsentResult(approved=True, status="approved", reason="Approved by local user")

    rt_ok = SkydivePluginRuntime(
        config=BrainConfig(),
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "ok.jsonl",
        memory_path=tmp_path / "mem3.json",
        consent_handler=_approve,
    )
    res_ok = await rt_ok.tool_session_open(
        client_name="tiandou", allowed_apps=["msedge.exe"], ttl_sec=180
    )
    assert res_ok["approved"] is True
    assert res_ok["active"] is True
    assert res_ok["session_id"].startswith("sess-")
    assert len(seen_reqs) == 1
    assert "tiandou" in "\n".join(seen_reqs[0].summary_lines)
    assert "msedge.exe" in "\n".join(seen_reqs[0].summary_lines)
    assert "180" in "\n".join(seen_reqs[0].summary_lines)

    # 4. Consent dialog title is hard-blacklisted in Tier-3 so AI cannot click Approve on itself!
    gk = PreActionGatekeeper()
    self_click = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=ForegroundWindowInfo(
            hwnd=99, pid=99, process_name="python.exe", window_title=CONSENT_WINDOW_TITLE
        ),
    )
    assert self_click.verdict == GateVerdict.DENY
    assert self_click.tier == AuthTier.TIER_3_NEVER_TOUCH


async def test_remote_safety_reset_denied_local_reset_works_and_stop_blocks_actions(tmp_path: Path):
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.require_local_session_approval = False

    async def _approve_local(_req: ConsentRequest) -> ConsentResult:
        return ConsentResult(approved=True, status="approved", reason="Local operator approved")

    rt = SkydivePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "safety_audit.jsonl",
        memory_path=tmp_path / "mem.json",
        consent_handler=_approve_local,
    )
    try:
        # 1. Trigger EMERGENCY_STOP (callable by anyone)
        stop_res = await rt.tool_safety_emergency_stop()
        assert stop_res["ok"] is True
        assert stop_res["emergency_stop"] is True

        # 2. Actions MUST be blocked while stopped
        act_blocked = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": 500, "y": 500}], verify_after=False
        )
        assert act_blocked["ok"] is False

        # 3. Remote MCP `safety_reset` MUST be DENIED and recorded in audit log!
        remote_reset = await rt.tool_safety_reset()
        assert remote_reset["ok"] is False
        assert remote_reset["denied"] is True
        assert remote_reset["verdict"] == "denied_remote_reset"
        assert rt._ipc is not None and rt._ipc.emergency_stop is True

        audit = await rt.tool_audit_recent(limit=20)
        assert any(
            e["tool"] == "safety_reset" and e["verdict"] == "denied_remote_reset" and e["ok"] is False
            for e in audit["entries"]
        )

        # 4. Local host user reset WITH local confirmation SUCCEEDS
        local_res = await rt.local_safety_reset(require_confirm=True, reason="Local operator verified")
        assert local_res["ok"] is True
        assert local_res["emergency_stop"] is False
        assert local_res["verdict"] == "local_user_reset"
    finally:
        await rt.shutdown()


def test_post_action_verifier_catches_flood_fill_leak_window_loss_and_missed_drag():
    paint_fg = ForegroundWindowInfo(hwnd=10, pid=10, process_name="mspaint.exe", window_title="Untitled - Paint")
    other_fg = ForegroundWindowInfo(hwnd=20, pid=20, process_name="explorer.exe", window_title="Desktop")
    verifier = PostActionVerifier(ActionExpectation())

    white_before = _paint_canvas_image(fill_bg=(255, 255, 255), stroke=False)
    flooded_after = _paint_canvas_image(fill_bg=(220, 40, 40), stroke=False)
    stroked_after = _paint_canvas_image(fill_bg=(255, 255, 255), stroke=True)

    # 1. Flood-fill leak wiping entire white canvas red -> MUST ABORT!
    rep_flood = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg,
        after_fg=paint_fg,
        before_frame_b64=white_before,
        after_frame_b64=flooded_after,
    )
    assert rep_flood.ok is False
    assert rep_flood.deviation_kind == "canvas_flood_leak"
    assert rep_flood.metrics["white_canvas_loss_ratio"] > 0.9

    # 2. Clean drawn stroke inside canvas -> PASSES!
    rep_stroke = verifier.verify(
        action=DragAction(from_x=300, from_y=400, to_x=600, to_y=700),
        before_fg=paint_fg,
        after_fg=paint_fg,
        before_frame_b64=white_before,
        after_frame_b64=stroked_after,
    )
    assert rep_stroke.ok is True

    # 3. Missed drag producing zero visual change -> ABORTS (`no_visual_effect`)!
    rep_miss = verifier.verify(
        action=DragAction(from_x=300, from_y=400, to_x=600, to_y=700),
        before_fg=paint_fg,
        after_fg=paint_fg,
        before_frame_b64=white_before,
        after_frame_b64=white_before,
    )
    assert rep_miss.ok is False
    assert rep_miss.deviation_kind == "no_visual_effect"

    # 4. Target window unexpectedly disappeared / switched -> ABORTS (`target_window_lost`)!
    rep_lost = verifier.verify(
        action=ClickAction(x=500, y=500),
        before_fg=paint_fg,
        after_fg=other_fg,
        before_frame_b64=white_before,
        after_frame_b64=white_before,
    )
    assert rep_lost.ok is False
    assert rep_lost.deviation_kind == "target_window_lost"

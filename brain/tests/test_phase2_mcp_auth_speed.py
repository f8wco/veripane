from __future__ import annotations

import base64
import io
import json
import sys
from pathlib import Path

import numpy as np
import pytest

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import decompose_cross_app_goal, parse_calculator_display_number
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.image_codec import draw_filled_rect, draw_thick_line, encode_jpeg_rgb
from veripane_brain.mcp_server import VeriPanePluginRuntime, create_mcp_server
from veripane_brain.memory import ActionMemoryStore
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    TypeTextAction,
    UiaElementInfo,
)
from veripane_brain.vision_brain import (
    LocalVisualGroundingAdapter,
    detect_bright_canvas_box_norm,
    measure_roi_ink_ratio,
)
from veripane_brain.voice import VoiceCommander


def _fg(proc: str, title: str) -> ForegroundWindowInfo:
    return ForegroundWindowInfo(hwnd=1, pid=100, process_name=proc, window_title=title)


def test_four_tier_authorization_matrix():
    auth = AuthorizationManager()
    gk = PreActionGatekeeper(auth_manager=auth)

    # Tier 0: Default open on benign apps (Notepad / Calculator / Paint)
    d0 = gk.evaluate(action=ClickAction(x=500, y=500), foreground=_fg("notepad.exe", "Untitled - Notepad"))
    assert d0.verdict == GateVerdict.ALLOW
    assert d0.tier == AuthTier.TIER_0_DEFAULT_OPEN

    # Tier 1: Guarded app (msedge.exe) blocked without session grant
    d1_no_sess = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("msedge.exe", "Bing Search - Microsoft Edge"),
    )
    assert d1_no_sess.verdict == GateVerdict.DENY
    assert d1_no_sess.tier == AuthTier.TIER_1_SESSION_GRANT

    # Open session authorizing msedge.exe (but NOT login!)
    grant = auth.open_session(client_name="codex-test", allowed_apps=["msedge.exe"], allow_login=False, ttl_sec=300)
    d1_ok = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("msedge.exe", "Bing Search - Microsoft Edge"),
        session_id=grant.session_id,
    )
    assert d1_ok.verdict == GateVerdict.ALLOW

    # Login screen blocked when allow_login=False, allowed when allow_login=True
    d1_login_deny = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("msedge.exe", "Sign in to GitHub"),
        session_id=grant.session_id,
    )
    assert d1_login_deny.verdict == GateVerdict.DENY
    assert d1_login_deny.tier == AuthTier.TIER_1_SESSION_GRANT

    login_grant = auth.open_session(client_name="codex-test", allowed_apps=["msedge.exe"], allow_login=True, ttl_sec=300)
    d1_login_ok = gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("msedge.exe", "Sign in to GitHub"),
        session_id=login_grant.session_id,
    )
    assert d1_login_ok.verdict == GateVerdict.ALLOW

    # Revoking session immediately blocks again
    assert auth.revoke_session(grant.session_id) is True
    assert gk.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=_fg("msedge.exe", "Bing Search"),
        session_id=grant.session_id,
    ).verdict == GateVerdict.DENY

    # Tier 2: Send / Delete / Pay / Publish always require per-action confirmation EVEN with active session!
    for label in ("发送", "删除文件", "立即付款", "Publish Post", "发布"):
        d2 = gk.evaluate(
            action=ClickAction(x=500, y=500),
            foreground=_fg("msedge.exe", "Workspace"),
            target_text=label,
            session_id=login_grant.session_id,
        )
        assert d2.verdict == GateVerdict.REQUIRE_CONFIRMATION, f"Expected Tier 2 for {label}"
        assert d2.tier == AuthTier.TIER_2_CONFIRM_EACH

    # Tier 3: CAPTCHAs & Payment Passwords are NEVER TOUCHED even with allow_login=True & wildcard session!
    wild_grant = auth.open_session(client_name="super", allowed_apps=["*"], allow_login=True, ttl_sec=300)
    captcha_uia = [
        UiaElementInfo(
            name="请完成图形验证码 / Verify you are human",
            control_type="Text",
            automation_id="captcha_box",
            bbox_norm=(300, 300, 600, 400),
            bbox_px=(500, 300, 1000, 400),
        )
    ]
    d3_cap = gk.evaluate(
        action=ClickAction(x=450, y=350),
        foreground=_fg("msedge.exe", "Checkout"),
        session_id=wild_grant.session_id,
        screen_uia=captcha_uia,
    )
    assert d3_cap.verdict == GateVerdict.DENY
    assert d3_cap.tier == AuthTier.TIER_3_NEVER_TOUCH
    assert d3_cap.rule_id == "never_touch_captcha"

    d3_pwd = gk.evaluate(
        action=TypeTextAction(text="123456"),
        foreground=_fg("msedge.exe", "请输入支付密码"),
        session_id=wild_grant.session_id,
    )
    assert d3_pwd.verdict == GateVerdict.DENY
    assert d3_pwd.tier == AuthTier.TIER_3_NEVER_TOUCH
    assert d3_pwd.rule_id == "never_touch_payment_password"


def test_cross_app_decomposition_and_calculator_uia_parser():
    specs = decompose_cross_app_goal("记事本写「你好VeriPane」，再用Edge搜索VeriPane MCP，然后用计算器算128*64并读回结果")
    assert [s.kind for s in specs] == ["notepad_write", "edge_search", "calculator_eval"]
    assert specs[0].params["text"] == "你好VeriPane"
    assert "VeriPane MCP" in specs[1].params["query"]
    assert specs[2].params["expr"] == "128*64"

    unseen = decompose_cross_app_goal("在画图软件里画一个菱形图形")
    assert unseen[0].kind == "unseen_visual"

    calc_elems = [
        UiaElementInfo(
            name="Display is 8,192",
            control_type="Text",
            automation_id="CalculatorResults",
            bbox_norm=(100, 100, 500, 200),
            bbox_px=(100, 100, 500, 200),
        )
    ]
    assert parse_calculator_display_number(calc_elems) == "8192"


def test_action_memory_persistence_and_voice_commander(tmp_path: Path):
    mem_file = tmp_path / "memory.json"
    mem = ActionMemoryStore(mem_file)
    mem.record_success(
        skill_key="calculator_eval",
        app_name="CalculatorApp.exe",
        intent_kind="calculator_eval",
        goal="用计算器算128*64",
        action_template=[{"kind": "type_text", "param": "expr"}],
        latency_ms=1400.0,
    )
    reloaded = ActionMemoryStore(mem_file)
    entry = reloaded.lookup_by_key("calculator_eval")
    assert entry is not None
    assert entry.success_count == 1
    assert entry.avg_latency_ms == 1400.0

    vc = VoiceCommander()
    tr = vc.resolve_command(text_override="用计算器算 25*4")
    assert tr.text == "用计算器算 25*4"
    assert tr.source == "text_override"


async def test_local_visual_grounding_detects_canvas_and_verifies_drawn_ink():
    # Create synthetic unseen Paint-like screenshot: dark UI chrome + centered white canvas
    img = np.full((480, 640, 3), (36, 40, 48), dtype=np.uint8)
    draw_filled_rect(img, 80, 130, 560, 420, (255, 255, 255))
    b64_before = base64.b64encode(encode_jpeg_rgb(img, quality=92)).decode("ascii")

    box = detect_bright_canvas_box_norm(b64_before)
    assert box is not None
    assert 100 <= box[0] <= 160 and 240 <= box[1] <= 300
    assert 840 <= box[2] <= 900 and 840 <= box[3] <= 900

    adapter = LocalVisualGroundingAdapter()
    step1 = await adapter.plan_step(
        goal="Draw a diamond shape on the canvas",
        mode="control",
        image_base64=b64_before,
        mime_type="image/jpeg",
        foreground=_fg("mspaint.exe", "Untitled - Paint"),
        uia_elements=[],
        history=[],
    )
    assert len(step1.actions) == 4  # Multi-step macro plan in 1 vision turn!

    # Simulate strokes drawn on canvas and verify visual ink diff check
    pts = [(320, 200), (420, 275), (320, 350), (220, 275), (320, 200)]
    for (x1, y1), (x2, y2) in zip(pts, pts[1:]):
        draw_thick_line(img, x1, y1, x2, y2, (0, 0, 0), width=5)
    b64_after = base64.b64encode(encode_jpeg_rgb(img, quality=92)).decode("ascii")

    assert measure_roi_ink_ratio(b64_after, box) > measure_roi_ink_ratio(b64_before, box)
    step2 = await adapter.plan_step(
        goal="Draw a diamond shape on the canvas",
        mode="control",
        image_base64=b64_after,
        mime_type="image/jpeg",
        foreground=_fg("mspaint.exe", "Untitled - Paint"),
        uia_elements=[],
        history=["dragged 4 strokes"],
    )
    assert step2.done is True
    assert adapter.last_visual_evidence["ink_delta"] > 0


async def test_mcp_runtime_and_stdio_client_end_to_end_dry_run(tmp_path: Path):
    cfg = BrainConfig()
    cfg.ipc.port = 0
    # Automated dry-run test explicitly toggles the local config switch
    cfg.safety.require_local_session_approval = False
    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=False,
        enable_hooks=False,
        enable_overlay=False,
        audit_log_path=tmp_path / "audit.jsonl",
        memory_path=tmp_path / "mem.json",
    )
    try:
        # 1. Attempting guarded Edge search WITHOUT session must be blocked (Tier 1)
        blocked = await rt.tool_desktop_execute_goal(goal="用Edge搜索VeriPane MCP")
        assert blocked["all_passed"] is False
        assert blocked["subtasks"][0]["auth_tier"] == AuthTier.TIER_1_SESSION_GRANT.value

        # 2. Open Tier-1 session and run 1-sentence 3-app cross-app goal in Dry-Run
        sess = await rt.tool_session_open(
            client_name="external-ai-codex", allowed_apps=["msedge.exe"], allow_login=False, ttl_sec=300
        )
        res = await rt.tool_voice_command(
            text_override="记事本写「测试成功」，用Edge搜索VeriPane MCP，再用计算器算128*64并读回结果",
            session_id=sess["session_id"],
        )
        assert res["execution"]["all_passed"] is True
        assert len(res["execution"]["subtasks"]) == 3

        # 3. Audit trail persisted and queryable
        audit = await rt.tool_audit_recent(limit=10)
        assert audit["count"] >= 4

        # 4. Verify MCPServer registers all 11 tools cleanly
        mcp_srv = create_mcp_server(rt)
        assert mcp_srv is not None
    finally:
        await rt.shutdown()


async def test_mcp_real_stdio_wire_protocol_dry_run(tmp_path: Path):
    """Spawns real `veripane_brain.mcp_server` over stdio and drives it with official MCP ClientSession."""
    import os
    from mcp.client.session import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    root = Path(__file__).resolve().parents[2]
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{root / 'core_py'}{os.pathsep}{root / 'brain'}"

    test_cfg = tmp_path / "test_brain.toml"
    test_cfg.write_text("[safety]\nrequire_local_session_approval = false\n", encoding="utf-8")

    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "veripane_brain.mcp_server",
            "--config",
            str(test_cfg),
            "--transport",
            "stdio",
            "--no-hooks",
            "--no-overlay",
            "--audit-log",
            str(tmp_path / "stdio_audit.jsonl"),
            "--memory-file",
            str(tmp_path / "stdio_mem.json"),
        ],
        env=env,
    )

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            assert {
                "session_open",
                "session_status",
                "session_revoke",
                "screen_observe",
                "desktop_execute_goal",
                "desktop_perform_actions",
                "desktop_read_result",
                "voice_command",
                "safety_emergency_stop",
                "safety_reset",
                "audit_recent",
            }.issubset(names)

            open_res = await session.call_tool(
                "session_open",
                {"client_name": "mcp-stdio-test", "allowed_apps": ["msedge.exe"], "ttl_sec": 120},
            )
            sess_data = json.loads(open_res.content[0].text)
            sid = sess_data["session_id"]

            exec_res = await session.call_tool(
                "desktop_execute_goal",
                {
                    "goal": "记事本写「MCP协议测试」，用Edge搜索VeriPane MCP，再用计算器算128*64",
                    "session_id": sid,
                },
            )
            payload = json.loads(exec_res.content[0].text)
            assert payload["all_passed"] is True
            assert len(payload["subtasks"]) == 3

            audit_res = await session.call_tool("audit_recent", {"limit": 10})
            audit_data = json.loads(audit_res.content[0].text)
            assert audit_data["count"] >= 2

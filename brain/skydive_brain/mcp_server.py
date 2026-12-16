"""MCP Computer-Use Server Plugin for external AI tools (Claude / Codex / Gemini / Antigravity / 甜豆).

Exposes live desktop vision, Windows IUIAutomation control inspection, 4-tier session
authorization, multi-step / fast-path / action-memory execution, voice command entry,
hardware kill-switch control, and structured JSONL audit logs over MCP (stdio / SSE / Streamable HTTP).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from skydive_brain.audit import AuditLogger
from skydive_brain.auth import AuthTier, AuthorizationManager
from skydive_brain.config import BrainConfig
from skydive_brain.fast_path import CrossAppOrchestrator, parse_calculator_display_number
from skydive_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from skydive_brain.ipc_client import CoreIpcClient
from skydive_brain.local_consent import (
    ConsentHandler,
    build_reset_consent_request,
    build_session_consent_request,
    prompt_local_desktop_consent,
)
from skydive_brain.memory import ActionMemoryStore
from skydive_brain.models.factory import create_model_adapter
from skydive_brain.protocol import (
    ACTION_ADAPTER,
    Action,
    ClickAction,
    DragAction,
    HotkeyAction,
    OverlayState,
)
from skydive_brain.verifier import ActionExpectation, PostActionVerifier
from skydive_brain.vision_brain import LocalVisualGroundingAdapter
from skydive_brain.voice import VoiceCommander

logger = logging.getLogger(__name__)


def _load_mcp_server_class():
    try:
        from mcp.server.mcpserver import MCPServer

        return MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # type: ignore

        return FastMCP


class SkydivePluginRuntime:
    """Stateful runtime backing the MCP server tools (reusable in-process for tests & stdio/HTTP)."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        embedded_core: bool = True,
        core_live: bool = False,
        enable_hooks: bool = True,
        enable_overlay: bool = True,
        audit_log_path: str | Path | None = None,
        memory_path: str | Path | None = None,
        consent_handler: ConsentHandler | None = None,
    ) -> None:
        self.config = config
        self.embedded_core = embedded_core
        self.core_live = core_live
        self.enable_hooks = enable_hooks
        self.enable_overlay = enable_overlay
        self.consent_handler: ConsentHandler = consent_handler or prompt_local_desktop_consent

        root = Path(__file__).resolve().parents[2]
        log_dir = root / "logs"
        self.audit = AuditLogger(audit_log_path or (log_dir / "mcp_audit.jsonl"))
        self.memory = ActionMemoryStore(memory_path or (log_dir / "action_memory.json"))
        self.auth = AuthorizationManager()
        self.gatekeeper = PreActionGatekeeper(config.safety, auth_manager=self.auth)
        self.voice = VoiceCommander()

        self._embedded_server: Any = None
        self._ipc: CoreIpcClient | None = None
        self._orchestrator: CrossAppOrchestrator | None = None
        self._init_lock = asyncio.Lock()

    async def ensure_connected(self) -> CoreIpcClient:
        async with self._init_lock:
            if self._ipc is not None and self._ipc.hello is not None:
                return self._ipc

            if self.embedded_core and self._embedded_server is None:
                # Ensure sibling core_py is importable
                core_py_dir = str(Path(__file__).resolve().parents[2] / "core_py")
                if core_py_dir not in sys.path:
                    sys.path.insert(0, core_py_dir)
                from skydive_core_py.config import EngineConfig
                from skydive_core_py.ipc import CoreEngineServer

                core_cfg = EngineConfig(
                    host=self.config.ipc.host,
                    port=0 if self.config.ipc.port == 0 else self.config.ipc.port,
                    auth_token=self.config.ipc.token,
                    dry_run=not self.core_live,
                    enable_hooks=self.enable_hooks,
                    enable_overlay=self.enable_overlay,
                    max_fps=10,
                    scale_width=1280,
                )
                self._embedded_server = CoreEngineServer(core_cfg)
                bound_port = await self._embedded_server.start()
                self.config.ipc.port = bound_port

            self._ipc = CoreIpcClient(self.config.ipc)
            await self._ipc.connect()

            # Choose configured cloud/local VLM if API key or local server is configured;
            # otherwise fall back to zero-key LocalVisualGroundingAdapter (live screenshot + UIA).
            api_key = self.config.model.resolved_api_key()
            if api_key and self.config.model.provider not in ("ollama", "ui-tars"):
                model_adapter = create_model_adapter(self.config.model)
            else:
                model_adapter = LocalVisualGroundingAdapter()

            self._orchestrator = CrossAppOrchestrator(
                config=self.config,
                ipc=self._ipc,
                model=model_adapter,
                auth_manager=self.auth,
                gatekeeper=self.gatekeeper,
                memory=self.memory,
            )
            return self._ipc

    async def shutdown(self) -> None:
        if self._ipc is not None:
            await self._ipc.close()
            self._ipc = None
        if self._embedded_server is not None:
            await self._embedded_server.stop()
            self._embedded_server = None
        self._orchestrator = None

    # ---- Tool implementations (also callable directly in Python tests) ----

    async def tool_session_open(
        self,
        *,
        client_name: str,
        allowed_apps: list[str],
        allow_login: bool = False,
        ttl_sec: int = 600,
        note: str = "",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.config.safety.require_local_session_approval:
            req = build_session_consent_request(
                client_name=client_name,
                allowed_apps=allowed_apps,
                allow_login=allow_login,
                ttl_sec=ttl_sec,
                note=note,
                timeout_sec=self.config.safety.session_approval_timeout_sec,
            )
            consent = await self.consent_handler(req)
            if not consent.approved:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                self.audit.record(
                    event_type="session",
                    tool="session_open",
                    client_name=client_name,
                    session_id="",
                    auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                    verdict=f"local_consent_{consent.status}",
                    ok=False,
                    duration_ms=ms,
                    details={
                        "allowed_apps": allowed_apps,
                        "allow_login": allow_login,
                        "ttl_sec": ttl_sec,
                        "reason": consent.reason,
                    },
                )
                return {
                    "approved": False,
                    "active": False,
                    "status": consent.status,
                    "session_id": None,
                    "client_name": client_name,
                    "allowed_apps": allowed_apps,
                    "reason": consent.reason or f"Local user consent {consent.status}",
                }
            verdict_label = "approved_by_local_user"
        else:
            verdict_label = "granted_config_bypass"

        grant = self.auth.open_session(
            client_name=client_name,
            allowed_apps=allowed_apps,
            allow_login=allow_login,
            ttl_sec=ttl_sec,
            note=note,
        )
        res = {
            **grant.to_public_dict(),
            "approved": True,
            "status": "approved" if self.config.safety.require_local_session_approval else "approved_by_config",
        }
        self.audit.record(
            event_type="session",
            tool="session_open",
            client_name=grant.client_name,
            session_id=grant.session_id,
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict=verdict_label,
            ok=True,
            duration_ms=(time.perf_counter() - t0) * 1000,
            details={"allowed_apps": res["allowed_apps"], "allow_login": allow_login, "ttl_sec": ttl_sec},
        )
        return res

    async def tool_session_status(self) -> dict[str, Any]:
        return {
            "dry_run": not self.core_live,
            "require_local_session_approval": self.config.safety.require_local_session_approval,
            "remote_safety_reset_allowed": False,
            "guarded_apps": sorted(self.auth.guarded_apps),
            "sessions": self.auth.list_sessions(),
            "memory_stats": self.memory.stats(),
        }

    async def tool_session_revoke(self, *, session_id: str) -> dict[str, Any]:
        ok = self.auth.revoke_session(session_id)
        self.audit.record(
            event_type="session",
            tool="session_revoke",
            session_id=session_id,
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict="revoked" if ok else "not_found",
            ok=ok,
        )
        return {"revoked": ok, "session_id": session_id}

    async def tool_screen_observe(
        self, *, include_image: bool = False, max_uia: int = 80
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        ipc = await self.ensure_connected()
        await ipc.request_frame()
        frame = await ipc.frames.wait_next(timeout=3.0)
        uia = await ipc.request_uia(max_elements=max_uia)
        ms = round((time.perf_counter() - t0) * 1000, 1)

        out: dict[str, Any] = {
            "emergency_stop": ipc.emergency_stop,
            "dry_run": ipc.hello.dry_run if ipc.hello else True,
            "monitor": ipc.hello.monitor.model_dump() if ipc.hello else None,
            "foreground": uia.foreground.model_dump() if uia.foreground else None,
            "uia_element_count": len(uia.elements),
            "uia_elements": [e.model_dump() for e in uia.elements[:max_uia]],
            "frame_meta": (
                {
                    "frame_id": frame.frame_id,
                    "physical_size": [frame.physical_width, frame.physical_height],
                    "encoded_size": [frame.encoded_width, frame.encoded_height],
                    "capture_latency_ms": frame.capture_latency_ms,
                }
                if frame
                else None
            ),
            "duration_ms": ms,
        }
        if include_image and frame is not None:
            out["image_base64"] = frame.image_base64
            out["mime_type"] = frame.mime_type

        self.audit.record(
            event_type="observe",
            tool="screen_observe",
            auth_tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            verdict="allow",
            ok=True,
            duration_ms=ms,
            details={
                "foreground": uia.foreground.process_name if uia.foreground else "",
                "uia_count": len(uia.elements),
            },
        )
        return out

    async def tool_desktop_execute_goal(
        self,
        *,
        goal: str,
        session_id: str = "",
        mode: str = "control",
        allow_fast_path: bool = True,
        allow_memory_replay: bool = True,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        await self.ensure_connected()
        assert self._orchestrator is not None
        res = await self._orchestrator.execute_goal(
            goal,
            session_id=session_id,
            mode=mode,
            allow_fast_path=allow_fast_path,
            allow_memory_replay=allow_memory_replay,
        )
        ms = round((time.perf_counter() - t0) * 1000, 1)
        payload = asdict(res)
        grant = self.auth.get_session(session_id) if session_id else None
        self.audit.record(
            event_type="execute_goal",
            tool="desktop_execute_goal",
            client_name=grant.client_name if grant else "",
            session_id=session_id,
            auth_tier="mixed",
            verdict="allow" if res.all_passed else "partial_or_blocked",
            ok=res.all_passed,
            duration_ms=ms,
            details={
                "goal": goal,
                "readback_summary": res.readback_summary,
                "subtask_count": len(res.subtasks),
            },
        )
        return payload

    async def tool_desktop_perform_actions(
        self,
        *,
        actions: list[dict[str, Any]],
        session_id: str = "",
        target_text: str = "",
        verify_after: bool = True,
        expect: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        ipc = await self.ensure_connected()
        uia = await ipc.request_uia(max_elements=60)
        results: list[dict[str, Any]] = []
        all_ok = True
        aborted_on_deviation = False
        deviation_kind = ""
        deviation_reason = ""
        deviation_metrics: dict[str, Any] = {}

        exp_kwargs = {}
        if isinstance(expect, dict):
            for k in (
                "keep_process",
                "max_click_change_ratio",
                "max_white_canvas_loss_ratio",
                "max_dominant_fill_ratio",
                "min_drag_change_ratio",
                "max_drag_change_ratio",
                "allow_window_switch",
            ):
                if k in expect:
                    exp_kwargs[k] = expect[k]
        verifier = PostActionVerifier(ActionExpectation(**exp_kwargs))
        is_live = bool(ipc.hello and not ipc.hello.dry_run)

        for idx, raw in enumerate(actions):
            act: Action = ACTION_ADAPTER.validate_python(raw)
            decision = self.gatekeeper.evaluate(
                action=act,
                foreground=uia.foreground,
                target_text=target_text,
                session_id=session_id,
                screen_uia=uia.elements,
            )
            if decision.verdict != GateVerdict.ALLOW:
                all_ok = False
                results.append(
                    {
                        "step": idx + 1,
                        "action": raw,
                        "ok": False,
                        "verdict": decision.verdict.value,
                        "tier": decision.tier.value,
                        "rule_id": decision.rule_id,
                        "message": decision.reason,
                    }
                )
                break

            should_verify = verify_after and is_live and isinstance(act, (ClickAction, DragAction))
            before_b64: str | None = None
            before_fid = 0
            before_fg = uia.foreground
            if should_verify:
                prev_f = ipc.frames.peek()
                prev_fid = prev_f.frame_id if prev_f else 0
                await ipc.request_frame()
                bf = await ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                if bf is None:
                    bf = ipc.frames.peek()
                if bf is not None:
                    before_b64 = bf.image_base64
                    before_fid = bf.frame_id

            exec_res = await ipc.execute_action(act)
            step_record: dict[str, Any] = {
                "step": idx + 1,
                "action": raw,
                "ok": exec_res.ok,
                "dry_run": exec_res.dry_run,
                "blocked_by_emergency_stop": exec_res.blocked_by_emergency_stop,
                "tier": decision.tier.value,
                "message": exec_res.message,
            }
            results.append(step_record)
            if not exec_res.ok:
                all_ok = False
                break

            if should_verify:
                await asyncio.sleep(0.18)
                await ipc.request_frame()
                af = await ipc.frames.wait_next(timeout=1.5, min_frame_id=before_fid)
                if af is None:
                    af = ipc.frames.peek()
                after_uia = await ipc.request_uia(max_elements=40)
                vrep = verifier.verify(
                    action=act,
                    before_fg=before_fg,
                    after_fg=after_uia.foreground,
                    before_frame_b64=before_b64,
                    after_frame_b64=af.image_base64 if af else None,
                )
                step_record["verification"] = {
                    "ok": vrep.ok,
                    "deviation_kind": vrep.deviation_kind,
                    "metrics": vrep.metrics,
                }
                if not vrep.ok:
                    all_ok = False
                    aborted_on_deviation = True
                    deviation_kind = vrep.deviation_kind
                    deviation_reason = vrep.reason
                    deviation_metrics = vrep.metrics
                    step_record["ok"] = False
                    step_record["message"] = vrep.reason
                    try:
                        await ipc.set_overlay(
                            OverlayState(
                                visible=True,
                                mode="paused",
                                status_text=f"Post-action deviation aborted: {vrep.deviation_kind}",
                            )
                        )
                    except Exception:
                        pass
                    break
                uia = after_uia

        ms = round((time.perf_counter() - t0) * 1000, 1)
        grant = self.auth.get_session(session_id) if session_id else None
        verdict = (
            f"aborted_{deviation_kind}"
            if aborted_on_deviation
            else ("allow" if all_ok else "blocked_or_failed")
        )
        self.audit.record(
            event_type="perform_actions",
            tool="desktop_perform_actions",
            client_name=grant.client_name if grant else "",
            session_id=session_id,
            verdict=verdict,
            ok=all_ok,
            duration_ms=ms,
            details={
                "requested_count": len(actions),
                "executed_count": len(results),
                "aborted_on_deviation": aborted_on_deviation,
                "deviation_kind": deviation_kind,
                "deviation_reason": deviation_reason,
                "deviation_metrics": deviation_metrics,
                "results": results,
            },
        )
        return {
            "ok": all_ok,
            "aborted_on_deviation": aborted_on_deviation,
            "deviation_kind": deviation_kind,
            "reason": deviation_reason,
            "metrics": deviation_metrics,
            "duration_ms": ms,
            "results": results,
        }

    async def tool_desktop_read_result(self, *, app: str = "foreground") -> dict[str, Any]:
        t0 = time.perf_counter()
        ipc = await self.ensure_connected()
        uia = await ipc.request_uia(max_elements=80)
        calc_num = parse_calculator_display_number(uia.elements)
        texts = [e.name for e in uia.elements if e.name.strip()][:20]
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return {
            "app": app,
            "foreground": uia.foreground.model_dump() if uia.foreground else None,
            "calculator_result": calc_num,
            "visible_texts": texts,
            "duration_ms": ms,
        }

    async def tool_voice_command(
        self,
        *,
        audio_path: str = "",
        text_override: str = "",
        session_id: str = "",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        transcript = self.voice.resolve_command(
            audio_path=audio_path or None, text_override=text_override
        )
        goal_res = await self.tool_desktop_execute_goal(
            goal=transcript.text, session_id=session_id
        )
        ms = round((time.perf_counter() - t0) * 1000, 1)
        self.audit.record(
            event_type="voice_command",
            tool="voice_command",
            session_id=session_id,
            ok=bool(goal_res.get("all_passed")),
            duration_ms=ms,
            details={"transcript": transcript.text, "source": transcript.source},
        )
        return {
            "transcript": transcript.text,
            "language": transcript.language,
            "source": transcript.source,
            "execution": goal_res,
        }

    async def tool_safety_emergency_stop(self) -> dict[str, Any]:
        ipc = await self.ensure_connected()
        ack = await ipc.trigger_emergency_stop()
        self.audit.record(
            event_type="safety",
            tool="safety_emergency_stop",
            verdict="stopped",
            ok=ack.ok,
            details={"message": ack.message},
        )
        return {"ok": ack.ok, "emergency_stop": True, "message": ack.message}

    async def tool_safety_reset(self) -> dict[str, Any]:
        """Remote MCP callers are strictly forbidden from resetting EMERGENCY_STOP."""
        reason = (
            "Remote safety_reset is denied for security: EMERGENCY_STOP can only be reset "
            "by the local host user via local desktop confirmation or local operator console."
        )
        current_stop = self._ipc.emergency_stop if self._ipc is not None else False
        self.audit.record(
            event_type="safety",
            tool="safety_reset",
            auth_tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            verdict="denied_remote_reset",
            ok=False,
            details={"reason": reason, "emergency_stop": current_stop},
        )
        return {
            "ok": False,
            "denied": True,
            "verdict": "denied_remote_reset",
            "emergency_stop": current_stop,
            "message": reason,
        }

    async def local_safety_reset(
        self, *, require_confirm: bool = True, reason: str = ""
    ) -> dict[str, Any]:
        """Local-only host operator reset (NOT callable remotely by MCP AI clients)."""
        if require_confirm:
            req = build_reset_consent_request(reason=reason)
            consent = await self.consent_handler(req)
            if not consent.approved:
                self.audit.record(
                    event_type="safety",
                    tool="local_safety_reset",
                    verdict=f"local_reset_{consent.status}",
                    ok=False,
                    details={"reason": consent.reason},
                )
                return {
                    "ok": False,
                    "status": consent.status,
                    "emergency_stop": self._ipc.emergency_stop if self._ipc else True,
                    "message": consent.reason,
                }
        ipc = await self.ensure_connected()
        ack = await ipc.reset_emergency_stop()
        self.audit.record(
            event_type="safety",
            tool="local_safety_reset",
            verdict="local_user_reset",
            ok=ack.ok,
            details={"message": ack.message, "reason": reason},
        )
        return {"ok": ack.ok, "emergency_stop": False, "verdict": "local_user_reset", "message": ack.message}

    async def tool_audit_recent(self, *, limit: int = 20) -> dict[str, Any]:
        entries = self.audit.recent(limit=limit)
        return {"log_path": str(self.audit.log_path), "count": len(entries), "entries": entries}


def create_mcp_server(runtime: SkydivePluginRuntime):
    """Builds the MCP server instance registering all 11 computer-use tools."""
    ServerCls = _load_mcp_server_class()
    mcp = ServerCls("skydive-win-agent")

    @mcp.tool()
    async def session_open(
        client_name: str,
        allowed_apps: list[str],
        allow_login: bool = False,
        ttl_sec: int = 600,
        note: str = "",
    ) -> str:
        """Open a time-bounded Tier-1 user authorization session for guarded apps or login flows."""
        res = await runtime.tool_session_open(
            client_name=client_name,
            allowed_apps=allowed_apps,
            allow_login=allow_login,
            ttl_sec=ttl_sec,
            note=note,
        )
        return json.dumps(res, ensure_ascii=False)

    @mcp.tool()
    async def session_status() -> str:
        """Return current authorization sessions, guarded app policy, dry-run mode, and memory stats."""
        return json.dumps(await runtime.tool_session_status(), ensure_ascii=False)

    @mcp.tool()
    async def session_revoke(session_id: str) -> str:
        """Immediately revoke an active Tier-1 authorization session."""
        return json.dumps(await runtime.tool_session_revoke(session_id=session_id), ensure_ascii=False)

    @mcp.tool()
    async def screen_observe(include_image: bool = False, max_uia: int = 80) -> str:
        """Observe the live Windows screen (foreground app, UIA semantic tree, and optional base64 JPEG)."""
        return json.dumps(
            await runtime.tool_screen_observe(include_image=include_image, max_uia=max_uia),
            ensure_ascii=False,
        )

    @mcp.tool()
    async def desktop_execute_goal(
        goal: str,
        session_id: str = "",
        mode: str = "control",
        allow_fast_path: bool = True,
        allow_memory_replay: bool = True,
    ) -> str:
        """Execute a natural-language single-app or cross-app Windows desktop goal with readback."""
        res = await runtime.tool_desktop_execute_goal(
            goal=goal,
            session_id=session_id,
            mode=mode,
            allow_fast_path=allow_fast_path,
            allow_memory_replay=allow_memory_replay,
        )
        return json.dumps(res, ensure_ascii=False)

    @mcp.tool()
    async def desktop_perform_actions(
        actions: list[dict[str, Any]],
        session_id: str = "",
        target_text: str = "",
        verify_after: bool = True,
        expect: dict[str, Any] | None = None,
    ) -> str:
        """Execute a batch of normalized [0,1000] actions with 4-tier gating and post-action visual verification."""
        res = await runtime.tool_desktop_perform_actions(
            actions=actions,
            session_id=session_id,
            target_text=target_text,
            verify_after=verify_after,
            expect=expect,
        )
        return json.dumps(res, ensure_ascii=False)

    @mcp.tool()
    async def desktop_read_result(app: str = "foreground") -> str:
        """Read back live UIA display values and visible text from the foreground Windows app."""
        return json.dumps(await runtime.tool_desktop_read_result(app=app), ensure_ascii=False)

    @mcp.tool()
    async def voice_command(
        audio_path: str = "",
        text_override: str = "",
        session_id: str = "",
    ) -> str:
        """Transcribe local audio via offline faster-whisper (or accept transcript) and execute cross-app goal."""
        res = await runtime.tool_voice_command(
            audio_path=audio_path, text_override=text_override, session_id=session_id
        )
        return json.dumps(res, ensure_ascii=False)

    @mcp.tool()
    async def safety_emergency_stop() -> str:
        """Trigger immediate EMERGENCY_STOP halting all desktop input injection."""
        return json.dumps(await runtime.tool_safety_emergency_stop(), ensure_ascii=False)

    @mcp.tool()
    async def safety_reset() -> str:
        """Remote reset is disabled for safety; returns rejection and writes an audit record."""
        return json.dumps(await runtime.tool_safety_reset(), ensure_ascii=False)

    @mcp.tool()
    async def audit_recent(limit: int = 20) -> str:
        """Return recent JSONL audit log entries for external AI desktop operations."""
        return json.dumps(await runtime.tool_audit_recent(limit=limit), ensure_ascii=False)

    return mcp


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="skydive-mcp",
        description="MCP Computer-Use Plugin Server for external AI tools (Claude/Codex/Gemini/甜豆)",
    )
    p.add_argument("--config", default=None, help="Optional Brain TOML config path")
    p.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host for HTTP/SSE transports (strictly loopback-only, default: 127.0.0.1)",
    )
    p.add_argument(
        "--http-port",
        type=int,
        default=18766,
        help="HTTP/SSE MCP server port (default: 18766)",
    )
    p.add_argument(
        "--live",
        action="store_true",
        help="Enable LIVE Win32 SendInput (default is safe DRY-RUN mode)",
    )
    p.add_argument(
        "--external-core",
        action="store_true",
        help="Connect to an already-running skydive-core/skydive-core-py instead of embedding core_py",
    )
    p.add_argument("--port", type=int, default=0, help="IPC port (0 = ephemeral when embedded)")
    p.add_argument("--no-hooks", action="store_true")
    p.add_argument("--no-overlay", action="store_true")
    p.add_argument("--audit-log", default=None, help="Override JSONL audit log path")
    p.add_argument("--memory-file", default=None, help="Override action memory JSON path")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # CRITICAL for MCP stdio transport: all logs MUST go to stderr so stdout stays pure JSON-RPC!
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.transport in ("streamable-http", "sse"):
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit(
                f"Refusing non-loopback bind host {args.host!r}; only 127.0.0.1 / localhost / ::1 is allowed."
            )

    cfg = BrainConfig.load(args.config)
    if args.port:
        cfg.ipc.port = args.port
    elif not args.external_core:
        cfg.ipc.port = 0  # Ephemeral loopback port for embedded core_py
    if args.live:
        cfg.agent.dry_run = False

    runtime = SkydivePluginRuntime(
        config=cfg,
        embedded_core=not args.external_core,
        core_live=args.live,
        enable_hooks=not args.no_hooks,
        enable_overlay=not args.no_overlay,
        audit_log_path=args.audit_log,
        memory_path=args.memory_file,
    )
    mcp = create_mcp_server(runtime)
    if args.transport in ("streamable-http", "sse"):
        logger.info(
            "Starting MCP server (%s) on http://%s:%d/mcp (live=%s)",
            args.transport,
            args.host,
            args.http_port,
            args.live,
        )
        try:
            mcp.run(transport=args.transport, host=args.host, port=args.http_port)
        except TypeError:
            # Backward-compatible fallback for mcp 1.x FastMCP where host/port live on settings
            if hasattr(mcp, "settings"):
                mcp.settings.host = args.host
                mcp.settings.port = args.http_port
            mcp.run(transport=args.transport)
    else:
        mcp.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
import websockets

from veripane_brain.config import BrainConfig
from veripane_brain.ipc_client import CoreIpcClient, LatestFrameSlot
from veripane_brain.models.base import CropRefinement, PlannedStep, VisionModelAdapter
from veripane_brain.pipeline import VeriPanePipeline
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    FrameEvent,
    OverlayAnnotation,
    TypeTextAction,
    UiaElementInfo,
)


class ScriptedVisionModel(VisionModelAdapter):
    def __init__(self, steps: list[PlannedStep], crop_result: CropRefinement | None = None) -> None:
        self._steps = list(steps)
        self._crop_result = crop_result or CropRefinement(x=500, y=500, confidence=0.95)
        self.plan_calls = 0
        self.crop_calls = 0

    async def plan_step(self, **kwargs: Any) -> PlannedStep:
        self.plan_calls += 1
        if not self._steps:
            return PlannedStep(thought="done", done=True, done_summary="finished")
        return self._steps.pop(0)

    async def refine_on_crop(self, **kwargs: Any) -> CropRefinement:
        self.crop_calls += 1
        return self._crop_result


class MockRustCoreServer:
    """In-process loopback WebSocket mock mirroring `veripane-core` IPC behavior."""

    def __init__(
        self,
        *,
        foreground: ForegroundWindowInfo | None = None,
        uia_elements: list[UiaElementInfo] | None = None,
        trigger_emergency_after_actions: int | None = None,
    ) -> None:
        self.foreground = foreground or ForegroundWindowInfo(
            hwnd=101, pid=4242, process_name="notepad.exe", window_title="Untitled - Notepad"
        )
        self.uia_elements = uia_elements or [
            UiaElementInfo(
                name="Text Editor",
                control_type="Edit",
                automation_id="15",
                bbox_norm=(100, 150, 900, 850),
                bbox_px=(192, 162, 1728, 918),
                is_enabled=True,
            )
        ]
        self.trigger_emergency_after_actions = trigger_emergency_after_actions
        self.executed_actions: list[dict] = []
        self.overlay_updates: list[dict] = []
        self.crop_requests: list[list[int]] = []
        self._frame_id = 0
        self._server: Any = None
        self.port: int = 0

    async def __aenter__(self) -> "MockRustCoreServer":
        self._server = await websockets.serve(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _send_frame(self, ws: Any) -> None:
        self._frame_id += 1
        await ws.send(
            json.dumps(
                {
                    "type": "frame",
                    "frame_id": self._frame_id,
                    "timestamp_ms": 1765840000000 + self._frame_id,
                    "backend": "dxgi",
                    "physical_width": 1920,
                    "physical_height": 1080,
                    "encoded_width": 1280,
                    "encoded_height": 720,
                    "mime_type": "image/jpeg",
                    "dirty_rect_count": 1,
                    "dirty_ratio": 0.12,
                    "capture_latency_ms": 6.2,
                    "image_base64": "AAAA",
                }
            )
        )

    async def _handle(self, ws: Any) -> None:
        await ws.send(
            json.dumps(
                {
                    "type": "hello",
                    "protocol_version": 1,
                    "dry_run": True,
                    "dpi_aware": True,
                    "capture_backend": "dxgi",
                    "monitor": {
                        "index": 0,
                        "left": 0,
                        "top": 0,
                        "width": 1920,
                        "height": 1080,
                        "dpi_x": 144,
                        "dpi_y": 144,
                        "is_primary": True,
                    },
                    "virtual_desktop": {"left": 0, "top": 0, "width": 1920, "height": 1080},
                    "emergency_stop": False,
                }
            )
        )

        async for raw in ws:
            msg = json.loads(raw)
            mtype = msg["type"]
            req_id = msg.get("request_id", "")

            if mtype == "request_frame":
                await ws.send(json.dumps({"type": "ack", "request_id": req_id, "ok": True, "message": "ok"}))
                await self._send_frame(ws)
            elif mtype == "request_uia":
                await ws.send(
                    json.dumps(
                        {
                            "type": "uia_snapshot",
                            "request_id": req_id,
                            "foreground": self.foreground.model_dump() if self.foreground else None,
                            "elements": [e.model_dump() for e in self.uia_elements],
                        }
                    )
                )
            elif mtype == "request_crop":
                box = msg["box_norm"]
                self.crop_requests.append(box)
                await ws.send(
                    json.dumps(
                        {
                            "type": "crop_result",
                            "request_id": req_id,
                            "frame_id": self._frame_id,
                            "box_norm": box,
                            "physical_box": [0, 0, 100, 100],
                            "mime_type": "image/png",
                            "image_base64": "CCCC",
                        }
                    )
                )
            elif mtype == "set_overlay":
                self.overlay_updates.append(msg["state"])
                await ws.send(json.dumps({"type": "ack", "request_id": req_id, "ok": True, "message": "ok"}))
            elif mtype == "clear_overlay":
                self.overlay_updates.append({"visible": False})
                await ws.send(json.dumps({"type": "ack", "request_id": req_id, "ok": True, "message": "ok"}))
            elif mtype == "execute_action":
                self.executed_actions.append(msg["action"])
                await ws.send(
                    json.dumps(
                        {
                            "type": "action_result",
                            "request_id": req_id,
                            "ok": True,
                            "dry_run": True,
                            "blocked_by_emergency_stop": False,
                            "message": f"[dry-run] {msg['action']['kind']}",
                        }
                    )
                )
                if (
                    self.trigger_emergency_after_actions is not None
                    and len(self.executed_actions) >= self.trigger_emergency_after_actions
                ):
                    await ws.send(
                        json.dumps(
                            {
                                "type": "safety_event",
                                "emergency_stop": True,
                                "reason": "human_mouse_override",
                                "timestamp_ms": 1765840009999,
                            }
                        )
                    )
                else:
                    await self._send_frame(ws)
            elif mtype == "ping":
                await ws.send(json.dumps({"type": "ack", "request_id": req_id, "ok": True, "message": "pong"}))


async def test_latest_frame_slot_drops_stale_frames():
    slot = LatestFrameSlot()
    for fid in (1, 2, 3):
        slot.put(
            FrameEvent(
                frame_id=fid,
                timestamp_ms=fid * 10,
                backend="dxgi",
                physical_width=1920,
                physical_height=1080,
                encoded_width=1280,
                encoded_height=720,
                mime_type="image/jpeg",
                dirty_rect_count=1,
                dirty_ratio=0.1,
                capture_latency_ms=5.0,
                image_base64="AA",
            )
        )
    latest = await slot.wait_next(timeout=1.0)
    assert latest is not None
    assert latest.frame_id == 3
    assert slot.dropped_count == 2


async def test_end_to_end_stage2_crop_uia_snap_and_completion():
    async with MockRustCoreServer() as server:
        cfg = BrainConfig()
        cfg.ipc.port = server.port
        cfg.agent.step_cooldown_ms = 10

        model = ScriptedVisionModel(
            steps=[
                # Low-confidence click triggers Stage-2 high-res ROI crop + UIA snap
                PlannedStep(
                    thought="Click Notepad editor",
                    confidence=0.55,
                    target_text="Text Editor",
                    actions=[ClickAction(x=480, y=490)],
                ),
                PlannedStep(
                    thought="Type greeting in Chinese",
                    confidence=0.95,
                    actions=[TypeTextAction(text="你好 VeriPane")],
                ),
                PlannedStep(thought="Verified text typed", confidence=0.98, done=True, done_summary="Done"),
            ],
            crop_result=CropRefinement(x=510, y=505, confidence=0.96),
        )

        ipc = CoreIpcClient(cfg.ipc)
        await ipc.connect()
        try:
            res = await VeriPanePipeline(config=cfg, ipc=ipc, model=model).run("Write greeting in Notepad")
        finally:
            await ipc.close()

    assert res.completed is True
    assert res.stopped_by_emergency is False
    assert model.crop_calls == 1
    assert len(server.crop_requests) == 1
    assert len(server.executed_actions) == 2
    # Snapped to center of UIA Text Editor box (100,150,900,850) -> (500, 500)
    assert server.executed_actions[0]["x"] == 500
    assert server.executed_actions[0]["y"] == 500
    assert server.executed_actions[1]["text"] == "你好 VeriPane"


async def test_hardware_emergency_stop_halts_pipeline_immediately():
    async with MockRustCoreServer(trigger_emergency_after_actions=1) as server:
        cfg = BrainConfig()
        cfg.ipc.port = server.port
        cfg.agent.step_cooldown_ms = 20

        model = ScriptedVisionModel(
            steps=[
                PlannedStep(
                    thought="Click once",
                    confidence=0.9,
                    actions=[ClickAction(x=500, y=500), TypeTextAction(text="must not run")],
                )
            ]
        )
        ipc = CoreIpcClient(cfg.ipc)
        await ipc.connect()
        try:
            res = await VeriPanePipeline(config=cfg, ipc=ipc, model=model).run("Test override")
        finally:
            await ipc.close()

    assert res.completed is False
    assert res.stopped_by_emergency is True
    # Only the first action ran before human_mouse_override arrived!
    assert len(server.executed_actions) == 1
    assert any(ov.get("mode") == "paused" for ov in server.overlay_updates)


async def test_high_risk_action_triggers_overlay_countdown_and_auto_cancels():
    pay_btn = UiaElementInfo(
        name="立即支付",
        control_type="Button",
        automation_id="PayBtn",
        bbox_norm=(450, 600, 550, 660),
        bbox_px=(864, 648, 1056, 712),
        is_enabled=True,
    )
    async with MockRustCoreServer(uia_elements=[pay_btn]) as server:
        cfg = BrainConfig()
        cfg.ipc.port = server.port
        cfg.safety.confirmation_countdown_ms = 600
        cfg.agent.step_cooldown_ms = 10

        model = ScriptedVisionModel(
            steps=[
                PlannedStep(
                    thought="Click pay button",
                    confidence=0.95,
                    target_text="立即支付",
                    actions=[ClickAction(x=500, y=630)],
                )
            ]
        )
        ipc = CoreIpcClient(cfg.ipc)
        await ipc.connect()
        try:
            res = await VeriPanePipeline(config=cfg, ipc=ipc, model=model).run("Pay order")
        finally:
            await ipc.close()

    assert res.completed is False
    assert res.blocked_by_safety is True
    assert len(server.executed_actions) == 0
    assert any(ov.get("mode") == "confirm" and ov.get("countdown") is not None for ov in server.overlay_updates)


async def test_guide_mode_never_injects_input_only_renders_annotations():
    async with MockRustCoreServer() as server:
        cfg = BrainConfig()
        cfg.ipc.port = server.port
        cfg.agent.mode = "guide"
        cfg.agent.max_steps = 2
        cfg.agent.step_cooldown_ms = 10

        model = ScriptedVisionModel(
            steps=[
                PlannedStep(
                    thought="Circle the File menu for the user",
                    confidence=0.95,
                    annotations=[
                        OverlayAnnotation(kind="circle", box_norm=(10, 10, 80, 40), label="File", color="#34C759")
                    ],
                    actions=[ClickAction(x=45, y=25)],  # Must be ignored in Guide mode!
                ),
                PlannedStep(thought="User clicked File", confidence=0.98, done=True),
            ]
        )
        ipc = CoreIpcClient(cfg.ipc)
        await ipc.connect()
        try:
            res = await VeriPanePipeline(config=cfg, ipc=ipc, model=model).run("Show me how to save")
        finally:
            await ipc.close()

    assert len(server.executed_actions) == 0
    assert any(ov.get("mode") == "guide" for ov in server.overlay_updates)

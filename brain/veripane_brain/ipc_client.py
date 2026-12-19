from __future__ import annotations

import asyncio
import json
import logging
import uuid
from typing import Any, Callable

import websockets
from websockets.asyncio.client import ClientConnection

from veripane_brain.config import IpcConfig
from veripane_brain.protocol import (
    CORE_EVENT_ADAPTER,
    CORE_EVENT_VALIDATOR,
    AckEvent,
    Action,
    ActionResultEvent,
    CoreEvent,
    CropResultEvent,
    ErrorEvent,
    FrameEvent,
    HelloEvent,
    OverlayState,
    SafetyEvent,
    UiaSnapshotEvent,
)

logger = logging.getLogger(__name__)
_FAST_JSON_ENCODE = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


class LatestFrameSlot:
    """Drop-oldest single-slot buffer ensuring VLM reasoning always reads the freshest screen frame."""

    def __init__(self) -> None:
        self._frame: FrameEvent | None = None
        self._event = asyncio.Event()
        self._dropped_count = 0

    def put(self, frame: FrameEvent) -> None:
        if self._frame is not None:
            self._dropped_count += 1
        self._frame = frame
        self._event.set()

    def peek(self) -> FrameEvent | None:
        return self._frame

    @property
    def dropped_count(self) -> int:
        return self._dropped_count

    async def wait_next(self, timeout: float | None = None, min_frame_id: int = 0) -> FrameEvent | None:
        if self._frame is not None and self._frame.frame_id > min_frame_id:
            self._event.clear()
            return self._frame

        self._event.clear()
        try:
            await asyncio.wait_for(self._event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            return self._frame if (self._frame and self._frame.frame_id > min_frame_id) else None
        self._event.clear()
        return self._frame


class CoreIpcClient:
    """Async WebSocket client talking to the Rust `veripane-core` engine over loopback."""

    def __init__(
        self,
        config: IpcConfig,
        on_safety_event: Callable[[SafetyEvent], Any] | None = None,
    ) -> None:
        self.config = config
        self._ws: ClientConnection | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._pending: dict[str, asyncio.Future[CoreEvent]] = {}
        self._on_safety_event = on_safety_event

        self.hello: HelloEvent | None = None
        self.frames = LatestFrameSlot()
        self.emergency_stop: bool = False
        self.emergency_stop_event = asyncio.Event()
        self._hello_ready = asyncio.Event()
        self._req_seq: int = 0

    async def connect(self) -> HelloEvent:
        self._ws = await websockets.connect(
            self.config.ws_url,
            max_size=20 * 1024 * 1024,  # Allow high-res lossless PNG ROI crops
        )
        self._reader_task = asyncio.create_task(self._read_loop(), name="ipc-reader")
        await asyncio.wait_for(self._hello_ready.wait(), timeout=self.config.request_timeout_sec)
        assert self.hello is not None
        return self.hello

    async def close(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except asyncio.CancelledError:
                pass
            self._reader_task = None
        if self._ws is not None:
            await self._ws.close()
            self._ws = None
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("IPC client closed"))
        self._pending.clear()

    async def _read_loop(self) -> None:
        assert self._ws is not None
        try:
            async for raw in self._ws:
                if not isinstance(raw, str):
                    continue
                try:
                    event = CORE_EVENT_VALIDATOR(raw)
                except Exception as exc:
                    logger.warning("Failed to parse CoreEvent: %s", exc)
                    continue

                if isinstance(event, HelloEvent):
                    self.hello = event
                    self.emergency_stop = event.emergency_stop
                    if event.emergency_stop:
                        self.emergency_stop_event.set()
                    self._hello_ready.set()
                elif isinstance(event, FrameEvent):
                    self.frames.put(event)
                elif isinstance(event, SafetyEvent):
                    self.emergency_stop = event.emergency_stop
                    if event.emergency_stop:
                        self.emergency_stop_event.set()
                        logger.warning("Hardware SAFETY_EVENT: EMERGENCY_STOP (%s)", event.reason)
                    else:
                        self.emergency_stop_event.clear()
                    if self._on_safety_event is not None:
                        self._on_safety_event(event)
                else:
                    req_id = getattr(event, "request_id", None)
                    if req_id and req_id in self._pending:
                        fut = self._pending.pop(req_id)
                        if not fut.done():
                            fut.set_result(event)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.info("IPC read loop ended: %s", exc)
            for fut in self._pending.values():
                if not fut.done():
                    fut.set_exception(ConnectionError(f"IPC disconnected: {exc}"))
            self._pending.clear()

    async def _request(self, payload: dict[str, Any]) -> CoreEvent:
        if self._ws is None:
            raise RuntimeError("IPC client is not connected")
        self._req_seq += 1
        req_id = f"req-{self._req_seq}"
        payload["request_id"] = req_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[CoreEvent] = loop.create_future()
        self._pending[req_id] = fut
        await self._ws.send(_FAST_JSON_ENCODE(payload))
        try:
            resp = await asyncio.wait_for(fut, timeout=self.config.request_timeout_sec)
        except Exception:
            self._pending.pop(req_id, None)
            raise
        if isinstance(resp, ErrorEvent):
            raise RuntimeError(f"Core error: {resp.message}")
        return resp

    async def ping(self) -> AckEvent:
        resp = await self._request({"type": "ping"})
        assert isinstance(resp, AckEvent)
        return resp

    async def request_frame(self) -> AckEvent:
        resp = await self._request({"type": "request_frame"})
        assert isinstance(resp, AckEvent)
        return resp

    async def request_crop(self, box_norm: tuple[int, int, int, int]) -> CropResultEvent:
        resp = await self._request({"type": "request_crop", "box_norm": list(box_norm)})
        assert isinstance(resp, CropResultEvent)
        return resp

    async def request_uia(self, max_elements: int = 80) -> UiaSnapshotEvent:
        resp = await self._request({"type": "request_uia", "max_elements": max_elements})
        assert isinstance(resp, UiaSnapshotEvent)
        return resp

    async def set_overlay(self, state: OverlayState) -> AckEvent:
        resp = await self._request({"type": "set_overlay", "state": state.model_dump()})
        assert isinstance(resp, AckEvent)
        return resp

    async def clear_overlay(self) -> AckEvent:
        resp = await self._request({"type": "clear_overlay"})
        assert isinstance(resp, AckEvent)
        return resp

    async def execute_action(self, action: Action) -> ActionResultEvent:
        resp = await self._request({"type": "execute_action", "action": action.model_dump()})
        assert isinstance(resp, ActionResultEvent)
        return resp

    async def trigger_emergency_stop(self) -> AckEvent:
        resp = await self._request({"type": "emergency_stop"})
        assert isinstance(resp, AckEvent)
        if resp.ok:
            self.emergency_stop = True
            self.emergency_stop_event.set()
        return resp

    async def reset_emergency_stop(self) -> AckEvent:
        resp = await self._request({"type": "reset_emergency_stop"})
        assert isinstance(resp, AckEvent)
        if resp.ok:
            self.emergency_stop = False
            self.emergency_stop_event.clear()
        return resp

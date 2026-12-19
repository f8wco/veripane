from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import http
import json
import logging
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

from pydantic import TypeAdapter
from websockets.asyncio.server import Server, ServerConnection, serve

from veripane_core_py.capture import (
    CapturedFramePacket,
    FrameStore,
    ScreenCapturer,
    encode_highres_crop_png,
)
from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_virtual_desktop
from veripane_core_py.input_exec import InputExecutor
from veripane_core_py.overlay import OverlayManager
from veripane_core_py.protocol import (
    BRAIN_COMMAND_ADAPTER,
    ClearOverlayCommand,
    EmergencyStopCommand,
    ExecuteActionCommand,
    ForegroundWindowInfo,
    MonitorInfo,
    PingCommand,
    PROTOCOL_VERSION,
    RequestCropCommand,
    RequestFrameCommand,
    RequestUiaCommand,
    ResetEmergencyStopCommand,
    SetOverlayCommand,
    UiaElementInfo,
    VirtualDesktopInfo,
)
from veripane_core_py.safety import SafetyController, SafetySignal
from veripane_core_py.uia import capture_uia_snapshot

logger = logging.getLogger(__name__)

_FAST_JSON_ENCODE = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode
_UIA_ELEMENTS_ADAPTER: TypeAdapter[list[UiaElementInfo]] = TypeAdapter(list[UiaElementInfo])
_FG_ADAPTER: TypeAdapter[ForegroundWindowInfo | None] = TypeAdapter(ForegroundWindowInfo | None)
_CONCURRENT_CMD_TYPES = (
    PingCommand,
    RequestFrameCommand,
    RequestUiaCommand,
    RequestCropCommand,
    EmergencyStopCommand,
)


def _serialize_uia_snapshot(request_id: str | None, fg: Any, elements: list[Any]) -> str:
    """Zero-dict Rust pydantic_core UTF-8 JSON serializer for UIA snapshots (~4x faster)."""
    rid_json = "null" if request_id is None else _FAST_JSON_ENCODE(request_id)
    fg_json = "null" if fg is None else _FG_ADAPTER.dump_json(fg).decode("utf-8")
    el_json = "[]" if not elements else _UIA_ELEMENTS_ADAPTER.dump_json(elements).decode("utf-8")
    return f'{{"type":"uia_snapshot","request_id":{rid_json},"foreground":{fg_json},"elements":{el_json}}}'


_BRAIN_CMD_VALIDATE_JSON = BRAIN_COMMAND_ADAPTER.validator.validate_json


def _parse_brain_command(raw_json: str) -> Any:
    """Single-pass Rust pydantic_core JSON parser (bypasses TypeAdapter Python wrapper)."""
    return _BRAIN_CMD_VALIDATE_JSON(raw_json)


def validate_token(path: str, headers: Any, expected_token: str) -> bool:
    if not expected_token:
        return True
    auth = headers.get("Authorization") or headers.get("authorization") or ""
    if auth.startswith("Bearer ") and auth[7:].strip() == expected_token:
        return True
    qs = parse_qs(urlparse(path).query)
    tokens = qs.get("token") or []
    return any(t == expected_token for t in tokens)


class CoreEngineServer:
    """Loopback WebSocket IPC server wrapping the pure-Python ctypes Win32 engine."""

    def __init__(self, config: EngineConfig) -> None:
        self.config = config
        self.dpi_aware = init_dpi_awareness()
        monitors = query_monitors()
        idx = config.monitor_index if 0 <= config.monitor_index < len(monitors) else 0
        self.monitor: MonitorInfo = monitors[idx]
        self.virtual_desktop: VirtualDesktopInfo = query_virtual_desktop()

        # Step 1 (Brakes first): arm SafetyController before capture/input
        self.safety = SafetyController(
            mouse_threshold_px=config.mouse_override_threshold_px,
            double_esc_window_ms=config.double_esc_window_ms,
        )
        self.frame_store = FrameStore()
        self.capturer = ScreenCapturer(
            monitor=self.monitor,
            scale_width=config.scale_width,
            jpeg_quality=config.jpeg_quality,
            min_dirty_ratio=config.min_dirty_ratio,
            store=self.frame_store,
        )
        self.executor = InputExecutor(
            dry_run=config.dry_run,
            monitor=self.monitor,
            virtual_desktop=self.virtual_desktop,
            safety=self.safety,
        )
        self.overlay = OverlayManager(self.monitor if config.enable_overlay else None)

        self._loop: asyncio.AbstractEventLoop | None = None
        self._server: Server | None = None
        self._clients: set[ServerConnection] = set()
        self._capture_stop = threading.Event()
        self._force_frame = threading.Event()
        self._capture_thread: threading.Thread | None = None
        self._uia_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="veripane-uia")
        self.bound_port: int = config.port

    async def start(self) -> int:
        self._loop = asyncio.get_running_loop()

        if self.config.enable_hooks:
            self.safety.start_hooks()
        if self.config.enable_overlay:
            self.overlay.start()

        self.safety.add_listener(self._on_safety_signal_from_thread)

        async def _process_request(conn: ServerConnection, request: Any):
            if not validate_token(request.path, request.headers, self.config.auth_token):
                logger.warning("Rejected unauthorized IPC WebSocket client")
                return conn.respond(http.HTTPStatus.UNAUTHORIZED, "Unauthorized IPC token\n")
            return None

        self._server = await serve(
            self._handle_client,
            self.config.host,
            self.config.port,
            process_request=_process_request,
            max_size=20 * 1024 * 1024,
        )
        sock = self._server.sockets[0]
        self.bound_port = int(sock.getsockname()[1])

        self._capture_stop.clear()
        self._capture_thread = threading.Thread(
            target=self._capture_loop, name="veripane-capture-py", daemon=True
        )
        self._capture_thread.start()

        logger.info(
            "veripane-core-py listening on ws://%s:%d/ws (dry_run=%s, hooks=%s, overlay=%s)",
            self.config.host,
            self.bound_port,
            self.config.dry_run,
            self.safety.hooks_active,
            self.config.enable_overlay,
        )
        return self.bound_port

    async def stop(self) -> None:
        self._capture_stop.set()
        self._force_frame.set()
        if self._capture_thread is not None and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=2.0)
        self._capture_thread = None

        self.safety.remove_listener(self._on_safety_signal_from_thread)
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

        self.overlay.shutdown()
        self.safety.stop_hooks()
        self._uia_executor.shutdown(wait=False)

    def _on_safety_signal_from_thread(self, sig: SafetySignal) -> None:
        if self._loop is None or self._loop.is_closed():
            return
        payload = _FAST_JSON_ENCODE(
            {
                "type": "safety_event",
                "emergency_stop": sig.emergency_stop,
                "reason": sig.reason,
                "timestamp_ms": sig.timestamp_ms,
            }
        )
        self._loop.call_soon_threadsafe(self._schedule_broadcast, payload)

    def _schedule_broadcast(self, raw_json: str) -> None:
        for ws in list(self._clients):
            asyncio.create_task(self._safe_send(ws, raw_json))

    async def _safe_send(self, ws: ServerConnection, raw_json: str) -> None:
        try:
            await ws.send(raw_json)
        except Exception:
            pass

    def _capture_loop(self) -> None:
        from veripane_core_py.capture import is_interactive_desktop_available

        interval = self.config.frame_interval_sec()
        last_err_log_ts = 0.0
        suppressed_err_count = 0
        while not self._capture_stop.is_set():
            forced = self._force_frame.is_set()
            if forced:
                self._force_frame.clear()

            if self._clients or forced:
                try:
                    pkt = self.capturer.capture_next(force=forced)
                    if suppressed_err_count > 0:
                        logger.info("Capture recovered after %d failed tick(s)", suppressed_err_count)
                        suppressed_err_count = 0
                    if pkt is not None and self._loop is not None and not self._loop.is_closed():
                        self._loop.call_soon_threadsafe(
                            self._schedule_broadcast, _serialize_frame_event(pkt)
                        )
                except Exception as exc:
                    now_ts = time.monotonic()
                    if (now_ts - last_err_log_ts) >= 10.0:
                        hint = (
                            " (interactive Windows desktop locked or RDP-disconnected)"
                            if not is_interactive_desktop_available()
                            else ""
                        )
                        extra = f" (+{suppressed_err_count} suppressed)" if suppressed_err_count else ""
                        logger.warning("Capture tick failed: %s%s%s", exc, hint, extra)
                        last_err_log_ts = now_ts
                        suppressed_err_count = 0
                    else:
                        suppressed_err_count += 1

            # Wake up early when a forced frame is requested or shutting down
            self._force_frame.wait(timeout=interval)

    async def _handle_client(self, ws: ServerConnection) -> None:
        self._clients.add(ws)
        try:
            hello = {
                "type": "hello",
                "protocol_version": PROTOCOL_VERSION,
                "dry_run": self.config.dry_run,
                "dpi_aware": self.dpi_aware,
                "capture_backend": self.capturer.backend_name,
                "monitor": self.monitor.model_dump(),
                "virtual_desktop": self.virtual_desktop.model_dump(),
                "emergency_stop": self.safety.is_stopped(),
            }
            await ws.send(_FAST_JSON_ENCODE(hello))

            action_lock = asyncio.Lock()
            in_flight: set[asyncio.Task[None]] = set()

            async def _run_serialized(cmd_obj: Any) -> None:
                async with action_lock:
                    await self._dispatch_parsed_command(ws, cmd_obj)

            def _spawn(coro: Any) -> None:
                t = asyncio.create_task(coro)
                in_flight.add(t)
                t.add_done_callback(in_flight.discard)

            try:
                async for raw in ws:
                    if not isinstance(raw, str):
                        continue
                    # Single-pass Rust JSON parse + routing so read-only queries and emergency_stop
                    # never stall behind slow UIA walks or action execution (eliminates double JSON parse).
                    try:
                        cmd_obj = _parse_brain_command(raw)
                    except Exception as exc:
                        await self._safe_send(
                            ws,
                            _FAST_JSON_ENCODE(
                                {"type": "error", "request_id": None, "message": f"Invalid command: {exc}"}
                            ),
                        )
                        continue
                    if isinstance(cmd_obj, _CONCURRENT_CMD_TYPES):
                        _spawn(self._dispatch_parsed_command(ws, cmd_obj))
                    else:
                        _spawn(_run_serialized(cmd_obj))
            finally:
                for t in list(in_flight):
                    if not t.done():
                        t.cancel()
                if in_flight:
                    await asyncio.gather(*in_flight, return_exceptions=True)
        except Exception as exc:
            logger.debug("IPC client disconnected: %s", exc)
        finally:
            self._clients.discard(ws)

    async def _dispatch_command(self, ws: ServerConnection, raw_json: str) -> None:
        try:
            cmd = _parse_brain_command(raw_json)
        except Exception as exc:
            await self._safe_send(
                ws, _FAST_JSON_ENCODE({"type": "error", "request_id": None, "message": f"Invalid command: {exc}"})
            )
            return
        await self._dispatch_parsed_command(ws, cmd)

    async def _dispatch_parsed_command(self, ws: ServerConnection, cmd: Any) -> None:
        if isinstance(cmd, PingCommand):
            await self._safe_send(
                ws, _FAST_JSON_ENCODE({"type": "ack", "request_id": cmd.request_id, "ok": True, "message": "pong"})
            )
            return

        if isinstance(cmd, EmergencyStopCommand):
            self.safety.trigger_stop("manual_stop")
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "ack",
                        "request_id": cmd.request_id,
                        "ok": True,
                        "message": "EMERGENCY_STOP activated",
                    }
                ),
            )
            return

        if isinstance(cmd, ResetEmergencyStopCommand):
            self.safety.reset()
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "ack",
                        "request_id": cmd.request_id,
                        "ok": True,
                        "message": "EMERGENCY_STOP cleared",
                    }
                ),
            )
            return

        if isinstance(cmd, RequestFrameCommand):
            self._force_frame.set()
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "ack",
                        "request_id": cmd.request_id,
                        "ok": True,
                        "message": "frame_requested",
                    }
                ),
            )
            return

        if isinstance(cmd, RequestCropCommand):
            cached = self.frame_store.latest()
            if cached is None:
                await self._safe_send(
                    ws,
                    _FAST_JSON_ENCODE(
                        {
                            "type": "error",
                            "request_id": cmd.request_id,
                            "message": "No cached frame available yet for crop",
                        }
                    ),
                )
                return
            try:
                phys_box, b64 = await asyncio.to_thread(
                    encode_highres_crop_png, cached, self.monitor, cmd.box_norm
                )
                await self._safe_send(
                    ws,
                    _FAST_JSON_ENCODE(
                        {
                            "type": "crop_result",
                            "request_id": cmd.request_id,
                            "frame_id": cached.frame_id,
                            "box_norm": list(cmd.box_norm),
                            "physical_box": list(phys_box),
                            "mime_type": "image/png",
                            "image_base64": b64,
                        }
                    ),
                )
            except Exception as exc:
                await self._safe_send(
                    ws,
                    _FAST_JSON_ENCODE({"type": "error", "request_id": cmd.request_id, "message": str(exc)}),
                )
            return

        if isinstance(cmd, RequestUiaCommand):
            limit = 80 if cmd.max_elements is None else max(0, min(200, int(cmd.max_elements)))
            loop = asyncio.get_running_loop()
            fg, elements = await loop.run_in_executor(
                self._uia_executor, capture_uia_snapshot, self.monitor, limit
            )
            await self._safe_send(ws, _serialize_uia_snapshot(cmd.request_id, fg, elements))
            return

        if isinstance(cmd, SetOverlayCommand):
            self.overlay.update(cmd.state)
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "ack",
                        "request_id": cmd.request_id,
                        "ok": True,
                        "message": "overlay_updated",
                    }
                ),
            )
            return

        if isinstance(cmd, ClearOverlayCommand):
            self.overlay.clear()
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "ack",
                        "request_id": cmd.request_id,
                        "ok": True,
                        "message": "overlay_cleared",
                    }
                ),
            )
            return

        if isinstance(cmd, ExecuteActionCommand):
            if not self.config.dry_run:
                self.safety.mark_agent_active(1500)
            outcome = await asyncio.to_thread(self.executor.execute, cmd.action)
            await self._safe_send(
                ws,
                _FAST_JSON_ENCODE(
                    {
                        "type": "action_result",
                        "request_id": cmd.request_id,
                        "ok": outcome.ok,
                        "dry_run": outcome.dry_run,
                        "blocked_by_emergency_stop": outcome.blocked_by_emergency_stop,
                        "message": outcome.message,
                    }
                ),
            )


def _serialize_frame_event(pkt: CapturedFramePacket) -> str:
    """Zero-escaping direct JSON envelope builder for pure ASCII base64 frame payloads."""
    b64 = pkt.image_base64
    backend = pkt.backend
    mime = pkt.mime_type
    if '"' in backend or '"' in mime or '"' in b64:
        return _FAST_JSON_ENCODE(
            {
                "type": "frame",
                "frame_id": pkt.frame_id,
                "timestamp_ms": pkt.timestamp_ms,
                "backend": backend,
                "physical_width": pkt.physical_width,
                "physical_height": pkt.physical_height,
                "encoded_width": pkt.encoded_width,
                "encoded_height": pkt.encoded_height,
                "mime_type": mime,
                "dirty_rect_count": pkt.dirty_rect_count,
                "dirty_ratio": pkt.dirty_ratio,
                "capture_latency_ms": pkt.capture_latency_ms,
                "image_base64": b64,
            }
        )
    return (
        f'{{"type":"frame","frame_id":{pkt.frame_id},"timestamp_ms":{pkt.timestamp_ms},'
        f'"backend":"{backend}","physical_width":{pkt.physical_width},'
        f'"physical_height":{pkt.physical_height},"encoded_width":{pkt.encoded_width},'
        f'"encoded_height":{pkt.encoded_height},"mime_type":"{mime}",'
        f'"dirty_rect_count":{pkt.dirty_rect_count},"dirty_ratio":{pkt.dirty_ratio},'
        f'"capture_latency_ms":{pkt.capture_latency_ms},"image_base64":"{b64}"}}'
    )

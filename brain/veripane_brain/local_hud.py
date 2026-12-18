"""Local interactive desktop HUD pill for one-click EMERGENCY_STOP reset (with confirmation).

Runs in an isolated Python/tkinter subprocess spawned directly inside the interactive desktop
MCP server session (e.g. Windows Session 10, never Session 0) so the host user ALWAYS has a
visible, ergonomic reset button on-screen after an emergency stop.

Security invariants:
- Window title `VeriPane 本地急停控制条` is Tier-3 hard-blacklisted in `gatekeeper.py`, so remote AI
  clients can NEVER click it.
- Clicking "点此复位急停" triggers `runtime.local_safety_reset(require_confirm=True, ...)`, which
  opens the Tier-3-blacklisted `VeriPane 本地安全授权确认` dialog before resetting EMERGENCY_STOP.
- Remote MCP `safety_reset` remains permanently denied.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any, Awaitable, Callable

from veripane_brain.local_consent import get_current_windows_session_id

logger = logging.getLogger(__name__)

HUD_WINDOW_TITLE = "VeriPane 本地急停控制条"

_TK_HUD_SCRIPT = r"""
import ctypes
import json
import os
import queue
import sys
import threading
import tkinter as tk

def _get_session_id():
    if sys.platform != "win32":
        return None
    try:
        sid = ctypes.c_uint32(0)
        ok = ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid))
        return int(sid.value) if ok else None
    except Exception:
        return None

def _emit(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()

cfg = json.loads(sys.argv[1])
win_sid = _get_session_id()
cmd_q = queue.Queue()

def _stdin_reader():
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            cmd_q.put(json.loads(raw))
        except Exception:
            pass
    cmd_q.put({"cmd": "quit"})

threading.Thread(target=_stdin_reader, daemon=True).start()

root = tk.Tk()
root.title(cfg["window_title"])
root.resizable(False, False)
root.attributes("-topmost", True)
root.configure(bg="#151C28")

# Exclude from capture if possible? NO — keep visible to user; Tier-3 title blacklist protects it from AI clicks!
w, h = 290, 46
sw = root.winfo_screenwidth()
sh = root.winfo_screenheight()
root.geometry(f"{w}x{h}+{max(0, sw - w - 18)}+{max(0, sh - h - 68)}")

state = {"emergency_stop": False, "pending_approvals": 0, "active_sessions": 0}

status_var = tk.StringVar(value="● VeriPane 待命")
status_lbl = tk.Label(
    root,
    textvariable=status_var,
    fg="#4ADE80",
    bg="#151C28",
    font=("Segoe UI", 9, "bold"),
    anchor="w",
    padx=10,
)
status_lbl.pack(side="left", fill="both", expand=True)

def on_action():
    if state["emergency_stop"]:
        _emit({"event": "request_reset"})
    else:
        _emit({"event": "request_estop"})

action_btn = tk.Button(
    root,
    text="急停",
    command=on_action,
    bg="#334155",
    fg="#FFFFFF",
    font=("Segoe UI", 9, "bold"),
    relief="flat",
    padx=10,
    pady=4,
    cursor="hand2",
)
action_btn.pack(side="right", padx=8, pady=6)

def _refresh_ui():
    if state["emergency_stop"]:
        root.configure(bg="#3B1219")
        status_lbl.configure(bg="#3B1219", fg="#FCA5A5")
        status_var.set("■ 已急停 (STOP)")
        action_btn.configure(text="点此复位急停", bg="#D97706", fg="#FFFFFF")
    else:
        root.configure(bg="#151C28")
        status_lbl.configure(bg="#151C28", fg="#4ADE80")
        extra = ""
        if state["pending_approvals"] > 0:
            extra = f" | 待批:{state['pending_approvals']}"
        elif state["active_sessions"] > 0:
            extra = f" | 会话:{state['active_sessions']}"
        status_var.set(f"● VeriPane 待命{extra}")
        action_btn.configure(text="急停", bg="#334155", fg="#FFFFFF")

def _poll_commands():
    try:
        while True:
            msg = cmd_q.get_nowait()
            cmd = msg.get("cmd")
            if cmd == "quit":
                root.destroy()
                return
            if cmd == "state":
                state["emergency_stop"] = bool(msg.get("emergency_stop", False))
                state["pending_approvals"] = int(msg.get("pending_approvals", 0))
                state["active_sessions"] = int(msg.get("active_sessions", 0))
                _refresh_ui()
    except queue.Empty:
        pass
    root.after(150, _poll_commands)

# Prevent accidental close from killing the reset pill; minimize instead.
root.protocol("WM_DELETE_WINDOW", root.iconify)

def _notify_ready():
    excluded = False
    try:
        root.update_idletasks()
        # Exclude HUD from screen capture (WDA_EXCLUDEFROMCAPTURE = 0x11) and avoid stealing focus (WS_EX_NOACTIVATE)
        if sys.platform == "win32":
            user32 = ctypes.windll.user32
            hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
            excluded = bool(user32.SetWindowDisplayAffinity(hwnd, 0x00000011))
            GWL_EXSTYLE = -20
            WS_EX_NOACTIVATE = 0x08000000
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE)
        visible = bool(root.winfo_viewable()) and (win_sid != 0)
    except Exception:
        visible = False
    _emit({"event": "ready", "windows_session_id": win_sid, "visible": visible, "excluded_from_capture": excluded})

root.after(120, _notify_ready)
root.after(150, _poll_commands)
root.mainloop()
"""


class LocalDesktopResetHud:
    """Manages the local interactive floating HUD button inside the MCP server session."""

    def __init__(
        self,
        *,
        on_request_reset: Callable[[], Awaitable[Any]],
        on_request_estop: Callable[[], Awaitable[Any]],
        enabled: bool = True,
    ) -> None:
        self._on_request_reset = on_request_reset
        self._on_request_estop = on_request_estop
        self.enabled = enabled
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._visible: bool = False
        self._excluded_from_capture: bool = False
        self._windows_session_id: int | None = get_current_windows_session_id()
        self._last_state: dict[str, Any] = {
            "emergency_stop": False,
            "pending_approvals": 0,
            "active_sessions": 0,
        }
        self._reset_in_flight = False

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def status_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self.running,
            "visible": self._visible and self.running,
            "excluded_from_capture": self._excluded_from_capture and self.running,
            "windows_session_id": self._windows_session_id,
            "window_title": HUD_WINDOW_TITLE,
        }

    async def start(self) -> None:
        if not self.enabled or self.running:
            return
        if sys.platform != "win32":
            return
        if self._windows_session_id == 0:
            logger.warning(
                "Skipping LocalDesktopResetHud launch in non-interactive Windows Session 0."
            )
            return
        try:
            payload = {"window_title": HUD_WINDOW_TITLE}
            self._proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                _TK_HUD_SCRIPT,
                json.dumps(payload, ensure_ascii=False),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._reader_task = asyncio.create_task(self._read_events())
            logger.info("LocalDesktopResetHud spawned (pid=%s, session=%s)", self._proc.pid, self._windows_session_id)
        except Exception as exc:
            logger.warning("Failed to spawn LocalDesktopResetHud: %s", exc)
            self._proc = None

    async def update_state(
        self,
        *,
        emergency_stop: bool,
        pending_approvals: int = 0,
        active_sessions: int = 0,
    ) -> None:
        self._last_state = {
            "emergency_stop": bool(emergency_stop),
            "pending_approvals": int(pending_approvals),
            "active_sessions": int(active_sessions),
        }
        if not self.running or self._proc is None or self._proc.stdin is None:
            return
        msg = {"cmd": "state", **self._last_state}
        try:
            self._proc.stdin.write((json.dumps(msg, ensure_ascii=False) + "\n").encode("utf-8"))
            await self._proc.stdin.drain()
        except Exception:
            pass

    async def stop(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.write(b'{"cmd":"quit"}\n')
                    await self._proc.stdin.drain()
            except Exception:
                pass
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
        self._proc = None
        self._visible = False

    async def _read_events(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            while True:
                line = await self._proc.stdout.readline()
                if not line:
                    break
                try:
                    ev = json.loads(line.decode("utf-8", errors="replace").strip())
                except Exception:
                    continue
                kind = ev.get("event")
                if kind == "ready":
                    self._visible = bool(ev.get("visible", False))
                    self._excluded_from_capture = bool(ev.get("excluded_from_capture", False))
                    if ev.get("windows_session_id") is not None:
                        self._windows_session_id = ev.get("windows_session_id")
                    await self.update_state(**self._last_state)
                elif kind == "request_reset":
                    if not self._reset_in_flight:
                        self._reset_in_flight = True
                        asyncio.create_task(self._handle_reset())
                elif kind == "request_estop":
                    asyncio.create_task(self._handle_estop())
        except asyncio.CancelledError:
            return
        except Exception as exc:
            logger.debug("LocalDesktopResetHud reader stopped: %s", exc)
        finally:
            self._visible = False

    async def _handle_reset(self) -> None:
        try:
            await self._on_request_reset()
        except Exception as exc:
            logger.warning("HUD local reset callback failed: %s", exc)
        finally:
            self._reset_in_flight = False

    async def _handle_estop(self) -> None:
        try:
            await self._on_request_estop()
        except Exception as exc:
            logger.warning("HUD local estop callback failed: %s", exc)

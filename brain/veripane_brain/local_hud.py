"""Local interactive desktop HUD pill showing live One-Time Auth status, remaining TTL, one-click Revoke & E-Stop/Reset.

Runs in an isolated Python/tkinter subprocess spawned directly inside the interactive desktop
MCP server session (never Session 0) so the host user ALWAYS sees:
- Current authorization status (One-Time Auth scope + live remaining time / Read-Only / Strict Mode)
- One-click `撤销授权` button (immediately reverts to Read-Only mode!)
- One-click `急停` / `点此复位急停` button

Security invariants:
- Window title `VeriPane 本地急停控制条` is Tier-3 hard-blacklisted in `gatekeeper.py`, so remote AI
  clients can NEVER click it.
- Applied with `WS_EX_NOACTIVATE` + `WDA_EXCLUDEFROMCAPTURE` + `SW_SHOWNOACTIVATE` so it NEVER steals
  foreground focus and NEVER appears in screen captures.
- Remote MCP `safety_reset` remains permanently denied.
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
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

_prev_fg_hwnd = 0
if sys.platform == "win32":
    try:
        _u32_init = ctypes.windll.user32
        _u32_init.GetForegroundWindow.restype = ctypes.c_void_p
        _prev_fg_hwnd = int(_u32_init.GetForegroundWindow() or 0)
    except Exception:
        _prev_fg_hwnd = 0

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
# Hide immediately BEFORE first paint so we can apply WS_EX_NOACTIVATE + WDA_EXCLUDEFROMCAPTURE
# and reveal via SW_SHOWNOACTIVATE without EVER stealing foreground focus from the active app!
root.withdraw()
root.title(cfg["window_title"])
root.resizable(False, False)
root.configure(bg="#151C28")

w, h = 420, 48
sw = root.winfo_screenwidth()
sh = root.winfo_screenheight()
pos_x = max(0, sw - w - 18)
pos_y = max(0, sh - h - 68)
root.geometry(f"{w}x{h}+{pos_x}+{pos_y}")

state = {
    "emergency_stop": False,
    "pending_approvals": 0,
    "active_sessions": 0,
    "strict_mode": False,
    "auth_state": "not_granted",
    "auth_scope": "read_only",
    "auth_remaining_human": "未授权(只读)",
    "can_revoke": False,
}

status_var = tk.StringVar(value="◐ 只读模式 (未授权)")
status_lbl = tk.Label(
    root,
    textvariable=status_var,
    fg="#93C5FD",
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

def on_revoke():
    _emit({"event": "request_revoke_auth"})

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
action_btn.pack(side="right", padx=(4, 8), pady=6)

revoke_btn = tk.Button(
    root,
    text="撤销授权",
    command=on_revoke,
    bg="#7C2D12",
    fg="#FED7AA",
    font=("Segoe UI", 9, "bold"),
    relief="flat",
    padx=8,
    pady=4,
    cursor="hand2",
)
_revoke_visible = [False]

def _refresh_ui():
    if state["emergency_stop"]:
        root.configure(bg="#3B1219")
        status_lbl.configure(bg="#3B1219", fg="#FCA5A5")
        status_var.set("■ 已急停 (STOP)")
        action_btn.configure(text="点此复位急停", bg="#D97706", fg="#FFFFFF")
        if _revoke_visible[0]:
            revoke_btn.pack_forget()
            _revoke_visible[0] = False
        return

    action_btn.configure(text="急停", bg="#334155", fg="#FFFFFF")
    if state["pending_approvals"] > 0:
        root.configure(bg="#272013")
        status_lbl.configure(bg="#272013", fg="#FCD34D")
        status_var.set(f"▲ 等待本机确认 ({state['pending_approvals']})")
    elif state["strict_mode"]:
        root.configure(bg="#151C28")
        status_lbl.configure(bg="#151C28", fg="#4ADE80")
        extra = f" | 会话:{state['active_sessions']}" if state["active_sessions"] > 0 else ""
        status_var.set(f"● 严格模式{extra}")
    elif state["auth_state"] == "authorized":
        root.configure(bg="#0F241D")
        status_lbl.configure(bg="#0F241D", fg="#4ADE80")
        scope_cn = "全部" if state["auth_scope"] == "all" else "白名单"
        rem = state["auth_remaining_human"] or "本次会话"
        status_var.set(f"● 一次授权({scope_cn}) {rem}")
    elif state["auth_state"] == "expired":
        root.configure(bg="#1E2430")
        status_lbl.configure(bg="#1E2430", fg="#FBBF24")
        status_var.set("◐ 只读模式 (授权已过期)")
    elif state["auth_state"] == "revoked":
        root.configure(bg="#1E2430")
        status_lbl.configure(bg="#1E2430", fg="#94A3B8")
        status_var.set("◐ 只读模式 (已撤销)")
    else:
        root.configure(bg="#151C28")
        status_lbl.configure(bg="#151C28", fg="#93C5FD")
        if state["active_sessions"] > 0:
            status_var.set(f"● 会话授权中 ({state['active_sessions']})")
        else:
            status_var.set("◐ 只读模式 (待一次授权)")

    should_show_revoke = bool(state["can_revoke"] and not state["emergency_stop"])
    if should_show_revoke and not _revoke_visible[0]:
        revoke_btn.pack(side="right", padx=(4, 2), pady=6)
        _revoke_visible[0] = True
    elif not should_show_revoke and _revoke_visible[0]:
        revoke_btn.pack_forget()
        _revoke_visible[0] = False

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
                state["strict_mode"] = bool(msg.get("strict_mode", False))
                state["auth_state"] = str(msg.get("auth_state", "not_granted"))
                state["auth_scope"] = str(msg.get("auth_scope", "read_only"))
                state["auth_remaining_human"] = str(msg.get("auth_remaining_human", ""))
                state["can_revoke"] = bool(msg.get("can_revoke", False))
                _refresh_ui()
    except queue.Empty:
        pass
    root.after(150, _poll_commands)

# Prevent accidental close from killing the control pill; minimize instead.
root.protocol("WM_DELETE_WINDOW", root.iconify)

def _reveal_without_focus():
    excluded = False
    noactivate_applied = False
    visible = False
    try:
        root.update_idletasks()
        if sys.platform == "win32":
            user32 = ctypes.windll.user32
            user32.GetParent.argtypes = [ctypes.c_void_p]
            user32.GetParent.restype = ctypes.c_void_p
            user32.GetWindowLongW.argtypes = [ctypes.c_void_p, ctypes.c_int]
            user32.GetWindowLongW.restype = ctypes.c_long
            user32.SetWindowLongW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long]
            user32.SetWindowLongW.restype = ctypes.c_long
            user32.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
            user32.ShowWindow.restype = ctypes.c_int
            user32.SetWindowPos.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_uint,
            ]
            user32.SetWindowPos.restype = ctypes.c_int
            user32.SetWindowDisplayAffinity.argtypes = [ctypes.c_void_p, ctypes.c_uint]
            user32.SetWindowDisplayAffinity.restype = ctypes.c_int
            user32.IsWindowVisible.argtypes = [ctypes.c_void_p]
            user32.IsWindowVisible.restype = ctypes.c_int
            user32.GetForegroundWindow.restype = ctypes.c_void_p
            user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
            user32.SetForegroundWindow.restype = ctypes.c_int
            user32.IsWindow.argtypes = [ctypes.c_void_p]
            user32.IsWindow.restype = ctypes.c_int

            hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()
            GWL_EXSTYLE = -20
            WS_EX_TOPMOST = 0x00000008
            WS_EX_TOOLWINDOW = 0x00000080
            WS_EX_NOACTIVATE = 0x08000000
            SW_SHOWNOACTIVATE = 4
            HWND_TOPMOST = ctypes.c_void_p(-1 & 0xFFFFFFFFFFFFFFFF)
            SWP_NOMOVE = 0x0002
            SWP_NOSIZE = 0x0001
            SWP_NOACTIVATE = 0x0010
            SWP_SHOWWINDOW = 0x0040
            SWP_FRAMECHANGED = 0x0020

            ex = int(user32.GetWindowLongW(hwnd, GWL_EXSTYLE))
            user32.SetWindowLongW(hwnd, GWL_EXSTYLE, ex | WS_EX_NOACTIVATE | WS_EX_TOPMOST | WS_EX_TOOLWINDOW)
            noactivate_applied = bool(int(user32.GetWindowLongW(hwnd, GWL_EXSTYLE)) & WS_EX_NOACTIVATE)
            excluded = bool(user32.SetWindowDisplayAffinity(hwnd, 0x00000011))
            user32.ShowWindow(hwnd, SW_SHOWNOACTIVATE)
            user32.SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                pos_x,
                pos_y,
                w,
                h,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_FRAMECHANGED,
            )
            cur_fg = int(user32.GetForegroundWindow() or 0)
            if _prev_fg_hwnd and cur_fg == int(hwnd) and user32.IsWindow(_prev_fg_hwnd):
                user32.SetForegroundWindow(_prev_fg_hwnd)
            visible = bool(user32.IsWindowVisible(hwnd)) and (win_sid != 0)
        else:
            root.deiconify()
            visible = bool(root.winfo_viewable()) and (win_sid != 0)
    except Exception:
        visible = False
    _emit(
        {
            "event": "ready",
            "windows_session_id": win_sid,
            "visible": visible,
            "excluded_from_capture": excluded,
            "noactivate": noactivate_applied,
        }
    )

root.after(20, _reveal_without_focus)
root.after(150, _poll_commands)
root.mainloop()
"""


class LocalDesktopResetHud:
    """Manages the local interactive floating HUD pill inside the MCP server session."""

    def __init__(
        self,
        *,
        on_request_reset: Callable[[], Awaitable[Any]],
        on_request_estop: Callable[[], Awaitable[Any]],
        on_request_revoke_auth: Callable[[], Awaitable[Any]] | None = None,
        enabled: bool = True,
    ) -> None:
        self._on_request_reset = on_request_reset
        self._on_request_estop = on_request_estop
        self._on_request_revoke_auth = on_request_revoke_auth
        self.enabled = enabled
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._visible: bool = False
        self._excluded_from_capture: bool = False
        self._noactivate: bool = False
        self._windows_session_id: int | None = get_current_windows_session_id()
        self._last_state: dict[str, Any] = {
            "emergency_stop": False,
            "pending_approvals": 0,
            "active_sessions": 0,
            "strict_mode": False,
            "auth_state": "not_granted",
            "auth_scope": "read_only",
            "auth_remaining_human": "未授权(只读)",
            "can_revoke": False,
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
            "noactivate": self._noactivate and self.running,
            "windows_session_id": self._windows_session_id,
            "window_title": HUD_WINDOW_TITLE,
            "auth_state": self._last_state.get("auth_state", "not_granted"),
            "auth_scope": self._last_state.get("auth_scope", "read_only"),
            "auth_remaining_human": self._last_state.get("auth_remaining_human", ""),
            "can_revoke": bool(self._last_state.get("can_revoke", False)),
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
            spawn_kwargs: dict[str, Any] = {
                "stdin": asyncio.subprocess.PIPE,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.PIPE,
            }
            if sys.platform == "win32":
                spawn_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            self._proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                _TK_HUD_SCRIPT,
                json.dumps(payload, ensure_ascii=False),
                **spawn_kwargs,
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
        strict_mode: bool = False,
        auth_state: str = "not_granted",
        auth_scope: str = "read_only",
        auth_remaining_human: str = "",
        can_revoke: bool = False,
    ) -> None:
        self._last_state = {
            "emergency_stop": bool(emergency_stop),
            "pending_approvals": int(pending_approvals),
            "active_sessions": int(active_sessions),
            "strict_mode": bool(strict_mode),
            "auth_state": str(auth_state),
            "auth_scope": str(auth_scope),
            "auth_remaining_human": str(auth_remaining_human),
            "can_revoke": bool(can_revoke),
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
                    self._noactivate = bool(ev.get("noactivate", False))
                    if ev.get("windows_session_id") is not None:
                        self._windows_session_id = ev.get("windows_session_id")
                    await self.update_state(**self._last_state)
                elif kind == "request_reset":
                    if not self._reset_in_flight:
                        self._reset_in_flight = True
                        asyncio.create_task(self._handle_reset())
                elif kind == "request_estop":
                    asyncio.create_task(self._handle_estop())
                elif kind == "request_revoke_auth":
                    asyncio.create_task(self._handle_revoke_auth())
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

    async def _handle_revoke_auth(self) -> None:
        if self._on_request_revoke_auth is None:
            return
        try:
            await self._on_request_revoke_auth()
        except Exception as exc:
            logger.warning("HUD local revoke_auth callback failed: %s", exc)

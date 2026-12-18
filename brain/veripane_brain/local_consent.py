"""Local desktop user confirmation dialog for Tier-1 session grants and local safety resets.

Runs an isolated topmost native `tkinter` modal window on the host desktop with a live
countdown timer. Defaults strictly to DENY on timeout, close, or error. The window title
is also hard-blacklisted in Tier-3 Gatekeeper so an AI client can NEVER click "Approve"
on its own consent dialog.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import os
import sys
import time
from dataclasses import dataclass
from typing import Awaitable, Callable

logger = logging.getLogger(__name__)

CONSENT_WINDOW_TITLE = "VeriPane 本地安全授权确认"


def get_current_windows_session_id() -> int | None:
    """Returns the current process's Windows Terminal Services session ID (0 = non-interactive service/SSH)."""
    if sys.platform != "win32":
        return None
    try:
        sid = ctypes.c_uint32(0)
        ok = ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid))
        return int(sid.value) if ok else None
    except Exception:
        return None


@dataclass(frozen=True)
class ConsentRequest:
    kind: str  # "session_open" | "safety_reset"
    title: str
    client_name: str
    summary_lines: list[str]
    timeout_sec: int = 30


@dataclass(frozen=True)
class ConsentResult:
    approved: bool
    status: str  # "approved" | "denied" | "timeout" | "error"
    reason: str = ""
    dialog_shown: bool = False
    windows_session_id: int | None = None
    elapsed_ms: float = 0.0


ConsentHandler = Callable[[ConsentRequest], Awaitable[ConsentResult]]


_TK_MODAL_SCRIPT = r"""
import ctypes
import json
import os
import sys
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

payload = json.loads(sys.argv[1])
timeout_sec = max(1, int(payload.get("timeout_sec", 30)))
win_sid = _get_session_id()
result = {
    "approved": False,
    "status": "denied",
    "reason": "User closed dialog",
    "dialog_shown": False,
    "windows_session_id": win_sid,
}

root = tk.Tk()
root.title(payload["window_title"])
root.resizable(False, False)
root.attributes("-topmost", True)
root.configure(bg="#141922")

w, h = 480, 310
sw = root.winfo_screenwidth()
sh = root.winfo_screenheight()
root.geometry(f"{w}x{h}+{(sw - w)//2}+{(sh - h)//2}")

header = tk.Label(
    root,
    text=payload["title"],
    fg="#FFB020",
    bg="#141922",
    font=("Segoe UI", 13, "bold"),
    anchor="w",
)
header.pack(fill="x", padx=20, pady=(18, 8))

body_text = "\n".join(payload.get("summary_lines", []))
body = tk.Label(
    root,
    text=body_text,
    fg="#E8EEF5",
    bg="#1C2330",
    font=("Segoe UI", 10),
    justify="left",
    anchor="nw",
    padx=14,
    pady=12,
    wraplength=420,
)
body.pack(fill="both", expand=True, padx=20, pady=6)

remaining = [timeout_sec]
cd_var = tk.StringVar(value=f"剩余 {remaining[0]} 秒，超时自动拒绝")
cd_lbl = tk.Label(root, textvariable=cd_var, fg="#FF8A65", bg="#141922", font=("Segoe UI", 9, "bold"))
cd_lbl.pack(pady=(4, 10))

btn_frame = tk.Frame(root, bg="#141922")
btn_frame.pack(fill="x", padx=20, pady=(0, 16))

def on_approve():
    result["approved"] = True
    result["status"] = "approved"
    result["reason"] = "Approved by local user"
    root.destroy()

def on_deny():
    result["approved"] = False
    result["status"] = "denied"
    result["reason"] = "Denied by local user"
    root.destroy()

deny_btn = tk.Button(
    btn_frame,
    text="拒绝 (默认)",
    command=on_deny,
    bg="#3A4252",
    fg="#FFFFFF",
    font=("Segoe UI", 10, "bold"),
    width=16,
    relief="flat",
    pady=6,
)
deny_btn.pack(side="left", padx=(0, 12))

approve_btn = tk.Button(
    btn_frame,
    text="同意授权",
    command=on_approve,
    bg="#1F883D",
    fg="#FFFFFF",
    font=("Segoe UI", 10, "bold"),
    width=16,
    relief="flat",
    pady=6,
)
approve_btn.pack(side="right")

root.protocol("WM_DELETE_WINDOW", on_deny)
root.bind("<Escape>", lambda _e: on_deny())

def mark_shown():
    try:
        root.update_idletasks()
        # Session 0 on Windows is non-interactive; dialog cannot be seen on user desktop.
        result["dialog_shown"] = bool(root.winfo_viewable()) and (win_sid != 0)
    except Exception:
        pass

def tick():
    remaining[0] -= 1
    if remaining[0] <= 0:
        result["approved"] = False
        result["status"] = "timeout"
        reason = f"Local confirmation timed out after {timeout_sec}s"
        if win_sid == 0:
            reason += " (non-interactive Windows Session 0: dialog was not visible on interactive desktop)"
        result["reason"] = reason
        root.destroy()
        return
    cd_var.set(f"剩余 {remaining[0]} 秒，超时自动拒绝")
    root.after(1000, tick)

root.after(80, mark_shown)
root.after(1000, tick)
root.lift()
root.focus_force()
root.mainloop()
print(json.dumps(result, ensure_ascii=False))
"""


async def prompt_local_desktop_consent(req: ConsentRequest) -> ConsentResult:
    """Shows a native local desktop confirmation dialog in a clean Python subprocess."""
    t0 = time.perf_counter()
    parent_sid = get_current_windows_session_id()
    payload = {
        "window_title": CONSENT_WINDOW_TITLE,
        "title": req.title,
        "summary_lines": req.summary_lines,
        "timeout_sec": max(1, min(300, int(req.timeout_sec))),
    }
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        _TK_MODAL_SCRIPT,
        json.dumps(payload, ensure_ascii=False),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=payload["timeout_sec"] + 5.0
        )
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:
            pass
        ms = round((time.perf_counter() - t0) * 1000, 1)
        reason = f"Local confirmation timed out after {payload['timeout_sec']}s"
        if parent_sid == 0:
            reason += " (non-interactive Windows Session 0: dialog not visible on user desktop)"
        return ConsentResult(
            approved=False,
            status="timeout",
            reason=reason,
            dialog_shown=False,
            windows_session_id=parent_sid,
            elapsed_ms=ms,
        )

    ms = round((time.perf_counter() - t0) * 1000, 1)
    out_text = (stdout or b"").decode("utf-8", errors="replace").strip()
    if out_text:
        try:
            last_line = out_text.splitlines()[-1]
            data = json.loads(last_line)
            return ConsentResult(
                approved=bool(data.get("approved", False)),
                status=str(data.get("status", "denied")),
                reason=str(data.get("reason", "")),
                dialog_shown=bool(data.get("dialog_shown", False)),
                windows_session_id=data.get("windows_session_id", parent_sid),
                elapsed_ms=ms,
            )
        except Exception as exc:
            logger.warning("Failed to parse consent dialog output: %s", exc)

    err_text = (stderr or b"").decode("utf-8", errors="replace").strip()
    return ConsentResult(
        approved=False,
        status="error",
        reason=f"Local consent dialog failed to render: {err_text[:160]}",
        dialog_shown=False,
        windows_session_id=parent_sid,
        elapsed_ms=ms,
    )


def build_session_consent_request(
    *,
    client_name: str,
    allowed_apps: list[str],
    allow_login: bool,
    ttl_sec: int,
    note: str = "",
    timeout_sec: int = 30,
) -> ConsentRequest:
    apps_str = ", ".join(allowed_apps) if allowed_apps else "(未指定)"
    lines = [
        f"调用方 AI：{client_name}",
        f"申请操作软件：{apps_str}",
        f"允许登录流程：{'是' if allow_login else '否'}",
        f"授权时长：{ttl_sec} 秒",
    ]
    if note:
        lines.append(f"用途说明：{note[:80]}")
    lines.append("")
    lines.append("注：验证码与支付密码仍永久禁止；发送/删除/付款/发布每次仍需确认。")
    return ConsentRequest(
        kind="session_open",
        title="外部 AI 申请 Tier-1 控屏会话授权",
        client_name=client_name,
        summary_lines=lines,
        timeout_sec=timeout_sec,
    )


def build_reset_consent_request(*, reason: str = "", timeout_sec: int = 20) -> ConsentRequest:
    lines = [
        "当前系统处于急停熔断状态 (EMERGENCY_STOP)。",
        "仅本机用户明确确认后才允许复位并恢复控屏能力。",
    ]
    if reason:
        lines.append(f"说明：{reason[:100]}")
    return ConsentRequest(
        kind="safety_reset",
        title="确认复位 VeriPane 急停状态？",
        client_name="local-user",
        summary_lines=lines,
        timeout_sec=timeout_sec,
    )

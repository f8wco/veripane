"""Local desktop user confirmation dialogs for One-Time Authorization, danger actions, and safety resets.

Runs an isolated topmost native `tkinter` modal window on the host desktop with a live
countdown timer. Defaults strictly to DENY on timeout, close, or error. The window title
`VeriPane 本地安全授权确认` is hard-blacklisted in Tier-3 Gatekeeper so an AI client can NEVER
click "Approve" on its own confirmation dialog.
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


@dataclass(frozen=True, slots=True)
class ConsentRequest:
    kind: str  # "one_time_auth" | "session_open" | "danger_action" | "safety_reset"
    title: str
    client_name: str
    summary_lines: list[str]
    timeout_sec: int = 30
    mode: str = "simple"  # "simple" | "one_time_auth" | "danger_action"
    default_scope: str = "all"  # "all" | "allowlist" | "read_only"
    default_duration: str = "session"  # "session" | "24h"
    default_allowlist: tuple[str, ...] = ()
    danger_category: str = ""


@dataclass(frozen=True, slots=True)
class ConsentResult:
    approved: bool
    status: str  # "approved" | "denied" | "timeout" | "error"
    reason: str = ""
    dialog_shown: bool = False
    windows_session_id: int | None = None
    elapsed_ms: float = 0.0
    selected_scope: str = ""  # "all" | "allowlist" | "read_only"
    selected_duration: str = ""  # "session" | "24h"
    selected_allowlist: tuple[str, ...] = ()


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
mode = payload.get("mode", "simple")
timeout_sec = max(1, int(payload.get("timeout_sec", 30)))
win_sid = _get_session_id()
result = {
    "approved": False,
    "status": "denied",
    "reason": "User closed dialog",
    "dialog_shown": False,
    "windows_session_id": win_sid,
    "selected_scope": payload.get("default_scope", "all"),
    "selected_duration": payload.get("default_duration", "session"),
    "selected_allowlist": list(payload.get("default_allowlist") or []),
}

root = tk.Tk()
root.title(payload["window_title"])
root.resizable(False, False)
root.attributes("-topmost", True)
root.configure(bg="#141922")

w = 540 if mode == "one_time_auth" else 490
h = 460 if mode == "one_time_auth" else 325
sw = root.winfo_screenwidth()
sh = root.winfo_screenheight()
root.geometry(f"{w}x{h}+{(sw - w)//2}+{(sh - h)//2}")

accent = "#F87171" if mode == "danger_action" else "#FFB020"
header = tk.Label(
    root,
    text=payload["title"],
    fg=accent,
    bg="#141922",
    font=("Segoe UI", 13, "bold"),
    anchor="w",
)
header.pack(fill="x", padx=20, pady=(16, 6))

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
    pady=10,
    wraplength=w - 60,
)
body.pack(fill="x", padx=20, pady=6)

scope_var = tk.StringVar(value=payload.get("default_scope", "all"))
dur_var = tk.StringVar(value=payload.get("default_duration", "session"))
allow_entry = None

if mode == "one_time_auth":
    opt_frame = tk.Frame(root, bg="#1C2330", padx=14, pady=10)
    opt_frame.pack(fill="x", padx=20, pady=(4, 6))

    tk.Label(
        opt_frame, text="授权范围：", fg="#93C5FD", bg="#1C2330", font=("Segoe UI", 10, "bold"), anchor="w"
    ).pack(fill="x")
    for val, lbl in (
        ("all", "全部操作（推荐：普通操作零弹窗，仅危险操作弹本机确认）"),
        ("allowlist", "指定应用白名单（逗号分隔进程名）"),
        ("read_only", "仅只读观察（禁止所有键鼠写入）"),
    ):
        tk.Radiobutton(
            opt_frame,
            text=lbl,
            variable=scope_var,
            value=val,
            fg="#E8EEF5",
            bg="#1C2330",
            selectcolor="#0F172A",
            activebackground="#1C2330",
            activeforeground="#FFFFFF",
            font=("Segoe UI", 9),
            anchor="w",
        ).pack(fill="x", pady=1)

    default_apps_txt = ", ".join(payload.get("default_allowlist") or ["notepad.exe", "msedge.exe", "CalculatorApp.exe"])
    allow_entry = tk.Entry(
        opt_frame,
        bg="#0F172A",
        fg="#E8EEF5",
        insertbackground="#FFFFFF",
        relief="flat",
        font=("Consolas", 9),
    )
    allow_entry.insert(0, default_apps_txt)
    allow_entry.pack(fill="x", padx=(18, 4), pady=(2, 8))

    tk.Label(
        opt_frame, text="授权有效期：", fg="#93C5FD", bg="#1C2330", font=("Segoe UI", 10, "bold"), anchor="w"
    ).pack(fill="x")
    dur_row = tk.Frame(opt_frame, bg="#1C2330")
    dur_row.pack(fill="x", pady=(2, 2))
    for val, lbl in (
        ("session", "本次会话（退出/撤销/闲置2h失效）"),
        ("24h", "24 小时（到期自动回只读）"),
    ):
        tk.Radiobutton(
            dur_row,
            text=lbl,
            variable=dur_var,
            value=val,
            fg="#E8EEF5",
            bg="#1C2330",
            selectcolor="#0F172A",
            activebackground="#1C2330",
            activeforeground="#FFFFFF",
            font=("Segoe UI", 9),
        ).pack(side="left", padx=(0, 14))

remaining = [timeout_sec]
cd_var = tk.StringVar(value=f"剩余 {remaining[0]} 秒，超时自动拒绝")
cd_lbl = tk.Label(root, textvariable=cd_var, fg="#FF8A65", bg="#141922", font=("Segoe UI", 9, "bold"))
cd_lbl.pack(pady=(6, 8))

btn_frame = tk.Frame(root, bg="#141922")
btn_frame.pack(fill="x", padx=20, pady=(0, 14))

def on_approve():
    result["approved"] = True
    result["status"] = "approved"
    result["reason"] = "Approved by local user"
    if mode == "one_time_auth":
        result["selected_scope"] = scope_var.get()
        result["selected_duration"] = dur_var.get()
        if allow_entry is not None:
            raw_apps = [a.strip() for a in allow_entry.get().replace(";", ",").split(",") if a.strip()]
            result["selected_allowlist"] = raw_apps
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
    width=18,
    relief="flat",
    pady=6,
)
deny_btn.pack(side="left", padx=(0, 12))

approve_label = "确认执行此危险操作" if mode == "danger_action" else ("确认一次授权" if mode == "one_time_auth" else "同意授权")
approve_bg = "#DC2626" if mode == "danger_action" else "#1F883D"
approve_btn = tk.Button(
    btn_frame,
    text=approve_label,
    command=on_approve,
    bg=approve_bg,
    fg="#FFFFFF",
    font=("Segoe UI", 10, "bold"),
    width=18,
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
        "mode": req.mode,
        "title": req.title,
        "summary_lines": req.summary_lines,
        "timeout_sec": max(1, min(300, int(req.timeout_sec))),
        "default_scope": req.default_scope,
        "default_duration": req.default_duration,
        "default_allowlist": list(req.default_allowlist),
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
                selected_scope=str(data.get("selected_scope", "") or ""),
                selected_duration=str(data.get("selected_duration", "") or ""),
                selected_allowlist=tuple(str(x) for x in (data.get("selected_allowlist") or [])),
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


def build_one_time_auth_consent_request(
    *,
    client_name: str,
    default_scope: str = "all",
    default_duration: str = "session",
    allowed_apps: list[str] | None = None,
    note: str = "",
    timeout_sec: int = 45,
) -> ConsentRequest:
    lines = [
        f"调用方 AI：{client_name}",
        "授权后，常规操作（点击、输入、滚动、拖拽、启停/切窗、复制粘贴、保存）全程零弹窗。",
        "仅五类高危操作（删文件/格式化、付款/下单、发送消息/邮件、改系统安全设置、装卸载软件）弹本机确认；密码与验证码永久硬拦。",
        "随时可通过悬浮条一键撤销，或双击 Esc / 喊停 / 动键鼠立即急停。",
    ]
    if note:
        lines.append(f"说明：{note[:80]}")
    return ConsentRequest(
        kind="one_time_auth",
        mode="one_time_auth",
        title="VeriPane 一次授权确认（仅本机真人可点）",
        client_name=client_name,
        summary_lines=lines,
        timeout_sec=timeout_sec,
        default_scope=default_scope if default_scope in ("all", "allowlist", "read_only") else "all",
        default_duration=default_duration if default_duration in ("session", "24h") else "session",
        default_allowlist=tuple(allowed_apps or ("notepad.exe", "msedge.exe", "CalculatorApp.exe")),
    )


def build_danger_action_consent_request(
    *,
    danger_category: str,
    danger_label: str,
    action_summary: str,
    foreground_app: str = "",
    reason: str = "",
    timeout_sec: int = 25,
) -> ConsentRequest:
    lines = [
        f"高危类别：{danger_label} ({danger_category})",
        f"前台应用：{foreground_app or '(未知)'}",
        f"待执行操作：{action_summary[:140]}",
    ]
    if reason:
        lines.append(f"拦截原因：{reason[:140]}")
    lines.append("")
    lines.append("本窗口受 Tier-3 保护，AI 无法点击；仅确认当前单次危险操作，超时自动拒绝。")
    return ConsentRequest(
        kind="danger_action",
        mode="danger_action",
        title=f"高危操作本机确认：{danger_label}",
        client_name="local-user",
        summary_lines=lines,
        timeout_sec=timeout_sec,
        danger_category=danger_category,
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
    lines.append("注：验证码与密码仍永久禁止；五类高危操作仍需本机确认。")
    return ConsentRequest(
        kind="session_open",
        mode="simple",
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
        mode="simple",
        title="确认复位 VeriPane 急停状态？",
        client_name="local-user",
        summary_lines=lines,
        timeout_sec=timeout_sec,
    )

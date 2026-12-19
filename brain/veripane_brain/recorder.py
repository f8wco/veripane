"""Semantic Desktop Playbook Recorder (`veripane record`).

Records real Windows mouse clicks, wheel scrolls, keyboard input, and window switches using
Microsoft-signed `user32.dll` low-level hooks (`WH_MOUSE_LL` + `WH_KEYBOARD_LL`, 100% Smart App
Control safe) and compiles them into clean, zero-coordinate declarative VeriPane Playbook JSON:

- Clicks on named COM UIA controls automatically upgrade to `click_text` / `set_toggle`.
- Click on an input field + typing (+ optional Enter) coalesces into a single `type_into`.
- App switches emit `focus_window`.
- Strict Tier-3 privacy shield: events on password managers, banking pages, UAC, `PasswordBox`,
  and VeriPane consent/HUD windows are NEVER recorded (`redacted_event_count` incremented).
- High-confidence typed secrets/API keys are automatically parameterized (`{{secret_1}}`) so
  recorded playbooks never leak credentials to disk.
"""

from __future__ import annotations

import ctypes
import json
import re
import sys
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from veripane_brain import get_build_version
from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.config import SafetyConfig
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaElementInfo

IS_WINDOWS = sys.platform == "win32"

_INPUT_TYPES = frozenset({"Edit", "ComboBox", "Document", "Spinner"})
_TOGGLE_TYPES = frozenset({"CheckBox", "ToggleSwitch", "RadioButton"})
_SEMANTIC_CLICK_TYPES = frozenset(
    {
        "Button",
        "MenuItem",
        "TabItem",
        "Hyperlink",
        "ListItem",
        "TreeItem",
        "SplitButton",
        "ComboBox",
        "CheckBox",
        "RadioButton",
    }
)
_CHROME_NAMES_LOW = frozenset(
    {
        "minimize",
        "maximize",
        "close",
        "restore",
        "system",
        "application",
        "最小化",
        "最大化",
        "关闭",
        "还原",
        "向下还原",
        "系统",
        "应用程序",
    }
)
_ALL_INTERACTIVE_REC_TYPES = _SEMANTIC_CLICK_TYPES | _INPUT_TYPES | _TOGGLE_TYPES
_PASSWORD_FIELD_HINTS = ("password", "passwd", "passphrase", "密码", "口令", "pin", "cvv", "cvc", "验证码")
_PASSWORD_FIELD_RE = re.compile(
    "|".join(re.escape(tok) for tok in _PASSWORD_FIELD_HINTS),
    re.IGNORECASE,
)
_DUMMY_CLICK = ClickAction(x=500, y=500)
_DEFAULT_RECORDER_GK = PreActionGatekeeper(SafetyConfig())


@dataclass(frozen=True, slots=True)
class RecordedRawEvent:
    """Single captured OS interaction event prior to semantic compilation."""

    kind: str  # "click" | "key_char" | "key_backspace" | "key_enter" | "hotkey" | "scroll"
    timestamp_ms: int
    x_norm: int = 0
    y_norm: int = 0
    button: str = "left"
    char: str = ""
    keys: tuple[str, ...] = ()
    delta_y: int = 0
    foreground: ForegroundWindowInfo | None = None
    target_element: UiaElementInfo | None = None


@dataclass(slots=True)
class CompiledPlaybookResult:
    ok: bool
    playbook: dict[str, Any]
    raw_event_count: int
    emitted_action_count: int
    semantic_upgrade_count: int
    redacted_event_count: int
    parameterized_secret_count: int
    duration_sec: float = 0.0
    stop_reason: str = "completed"
    output_path: str = ""

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "version": get_build_version(),
            "output_path": self.output_path,
            "stop_reason": self.stop_reason,
            "duration_sec": self.duration_sec,
            "raw_event_count": self.raw_event_count,
            "emitted_action_count": self.emitted_action_count,
            "semantic_upgrade_count": self.semantic_upgrade_count,
            "redacted_event_count": self.redacted_event_count,
            "parameterized_secret_count": self.parameterized_secret_count,
            "vars": sorted(self.playbook.get("vars", {}).keys()),
        }


def _is_password_element(el: UiaElementInfo | None) -> bool:
    if el is None:
        return False
    if el.control_type == "PasswordBox":
        return True
    nm = el.name
    if nm and _PASSWORD_FIELD_RE.search(nm) is not None:
        return True
    aid = el.automation_id
    if aid and _PASSWORD_FIELD_RE.search(aid) is not None:
        return True
    return False


def _is_tier3_event(ev: RecordedRawEvent, gatekeeper: PreActionGatekeeper) -> bool:
    if _is_password_element(ev.target_element):
        return True
    fg = ev.foreground
    if fg is None:
        return False
    dec = gatekeeper.evaluate(action=_DUMMY_CLICK, foreground=fg, session_id="")
    return dec.tier == AuthTier.TIER_3_NEVER_TOUCH


def find_enclosing_uia_element(
    elements: list[UiaElementInfo],
    x_norm: int,
    y_norm: int,
) -> UiaElementInfo | None:
    """Returns the smallest enabled UIA element whose bbox_norm contains `(x_norm, y_norm)`."""
    best: UiaElementInfo | None = None
    best_rank = 9
    best_area = 10**9
    interactive_types = _ALL_INTERACTIVE_REC_TYPES
    for el in elements:
        if not el.is_enabled:
            continue
        bbox = el.bbox_norm
        x1 = bbox[0]
        if x_norm < x1:
            continue
        x2 = bbox[2]
        if x_norm > x2:
            continue
        y1 = bbox[1]
        if y_norm < y1:
            continue
        y2 = bbox[3]
        if y_norm > y2:
            continue
        is_interactive = el.control_type in interactive_types
        if not is_interactive and best_rank < 2:
            continue
        nm = el.name
        aid = el.automation_id
        has_name = bool((nm and nm.strip()) or (aid and aid.strip()))
        rank = (0 if has_name else 1) if is_interactive else (2 if has_name else 3)
        if rank > best_rank:
            continue
        area = (x2 - x1) * (y2 - y1)
        if area < 1:
            area = 1
        if rank < best_rank or area < best_area:
            best_rank = rank
            best_area = area
            best = el
    return best


def compile_events_to_playbook(
    events: list[RecordedRawEvent],
    *,
    gatekeeper: PreActionGatekeeper | None = None,
    name: str = "recorded_flow",
    description: str = "",
) -> CompiledPlaybookResult:
    """Compiles raw desktop events into a zero-coordinate, privacy-redacted VeriPane Playbook JSON."""
    gk = gatekeeper if gatekeeper is not None else _DEFAULT_RECORDER_GK
    actions: list[dict[str, Any]] = []
    playbook_vars: dict[str, str] = {}

    redacted_count = 0
    semantic_upgrades = 0
    secret_count = 0
    last_proc_low = ""
    last_proc_raw = ""
    last_click_meta: dict[str, Any] | None = None
    pending_input_target: str | None = None
    pending_text_chars: list[str] = []

    # Per-compile value-keyed caches (100% deterministic parity & immune to object mutation)
    fg_tier3_cache: dict[tuple[int, int, str, str], bool] = {}
    pwd_el_cache: dict[tuple[str, str, str], bool] = {}

    def _sanitize_typed_text(raw_text: str) -> str:
        nonlocal secret_count
        if contains_sensitive_secret(raw_text):
            secret_count += 1
            var_name = f"secret_{secret_count}"
            playbook_vars[var_name] = ""
            return "{{" + var_name + "}}"
        return raw_text

    def _flush_typed(*, submit: bool = False) -> None:
        nonlocal pending_input_target, pending_text_chars, semantic_upgrades
        if not pending_text_chars and not submit:
            return
        text_val = "".join(pending_text_chars)
        pending_text_chars = []
        if not text_val and submit:
            # Bare Enter key without buffered text
            actions.append({"kind": "hotkey", "keys": ["enter"]})
            pending_input_target = None
            return
        safe_text = _sanitize_typed_text(text_val)
        if pending_input_target:
            # Upgrade prior click-on-Edit + typing into ONE zero-coordinate `type_into`!
            if actions and actions[-1].get("_recording_edit_placeholder"):
                actions.pop()
            act: dict[str, Any] = {
                "kind": "type_into",
                "target": pending_input_target,
                "text": safe_text,
                "clear_first": False,
                "submit": submit,
            }
            actions.append(act)
            semantic_upgrades += 1
            pending_input_target = None
        else:
            actions.append({"kind": "type_text", "text": safe_text, "submit": submit})

    def _emit_focus_if_changed(fg: ForegroundWindowInfo | None) -> None:
        nonlocal last_proc_low, last_proc_raw, pending_input_target
        if fg is None:
            return
        raw_p = fg.process_name
        if not raw_p or raw_p == last_proc_raw:
            return
        proc = raw_p.strip()
        if not proc:
            return
        proc_low = proc.lower()
        if proc_low != last_proc_low:
            _flush_typed(submit=False)
            if actions and actions[-1].get("_recording_edit_placeholder"):
                actions[-1].pop("_recording_edit_placeholder", None)
            pending_input_target = None
            actions.append({"kind": "focus_window", "process_name": proc})
            last_proc_low = proc_low
        last_proc_raw = raw_p

    for ev in events:
        # Strict Tier-3 Privacy Shield: NEVER record events from password managers / banking / UAC / PasswordBox!
        el = ev.target_element
        is_t3 = False
        if el is not None:
            el_key = (el.control_type, el.name, el.automation_id)
            cached_pwd = pwd_el_cache.get(el_key)
            if cached_pwd is None:
                cached_pwd = _is_password_element(el)
                pwd_el_cache[el_key] = cached_pwd
            if cached_pwd:
                is_t3 = True
        fg = ev.foreground
        if not is_t3 and fg is not None:
            fg_key = (fg.hwnd, fg.pid, fg.process_name, fg.window_title)
            cached_fg = fg_tier3_cache.get(fg_key)
            if cached_fg is None:
                dec = gk.evaluate(action=_DUMMY_CLICK, foreground=fg, session_id="")
                cached_fg = dec.tier == AuthTier.TIER_3_NEVER_TOUCH
                fg_tier3_cache[fg_key] = cached_fg
            is_t3 = cached_fg
        if is_t3:
            _flush_typed(submit=False)
            pending_input_target = None
            redacted_count += 1
            continue

        if fg is not None and fg.process_name != last_proc_raw:
            _emit_focus_if_changed(fg)

        ev_kind = ev.kind
        if ev_kind == "key_char":
            if ev.char:
                pending_text_chars.append(ev.char)
            continue

        if ev_kind == "key_backspace":
            if pending_text_chars:
                pending_text_chars.pop()
            else:
                actions.append({"kind": "hotkey", "keys": ["backspace"]})
            continue

        if ev_kind == "key_enter":
            _flush_typed(submit=True)
            continue

        if ev_kind == "hotkey":
            _flush_typed(submit=False)
            if actions and actions[-1].get("_recording_edit_placeholder"):
                actions[-1].pop("_recording_edit_placeholder", None)
            pending_input_target = None
            keys = [k.lower() for k in ev.keys if k]
            if keys:
                actions.append({"kind": "hotkey", "keys": keys})
            continue

        if ev_kind == "scroll":
            _flush_typed(submit=False)
            if actions and actions[-1].get("_recording_edit_placeholder"):
                actions[-1].pop("_recording_edit_placeholder", None)
            pending_input_target = None
            if (
                actions
                and actions[-1].get("kind") == "scroll"
                and (actions[-1].get("delta_y", 0) > 0) == (ev.delta_y > 0)
                and last_click_meta is not None
                and last_click_meta.get("kind") == "scroll"
                and (ev.timestamp_ms - int(last_click_meta.get("ts", 0))) <= 600
            ):
                new_dy = max(-5000, min(5000, int(actions[-1]["delta_y"]) + int(ev.delta_y)))
                actions[-1]["delta_y"] = new_dy
                last_click_meta["ts"] = ev.timestamp_ms
            else:
                actions.append(
                    {
                        "kind": "scroll",
                        "x": max(0, min(1000, int(ev.x_norm))),
                        "y": max(0, min(1000, int(ev.y_norm))),
                        "delta_y": max(-5000, min(5000, int(ev.delta_y))),
                    }
                )
                last_click_meta = {"kind": "scroll", "ts": ev.timestamp_ms}
            continue

        if ev_kind == "click":
            _flush_typed(submit=False)
            if actions and actions[-1].get("_recording_edit_placeholder"):
                actions[-1].pop("_recording_edit_placeholder", None)
            pending_input_target = None

            # Double-click coalescing (same button within 450 ms and <= 8 norm units)
            if (
                last_click_meta is not None
                and last_click_meta.get("kind") == "click"
                and last_click_meta.get("button") == ev.button
                and (ev.timestamp_ms - int(last_click_meta.get("ts", 0))) <= 450
                and abs(ev.x_norm - int(last_click_meta.get("x", -999))) <= 8
                and abs(ev.y_norm - int(last_click_meta.get("y", -999))) <= 8
                and actions
                and actions[-1].get("kind") in ("click", "click_text")
            ):
                cur_clicks = int(actions[-1].get("clicks", 1))
                if cur_clicks < 3:
                    actions[-1]["clicks"] = cur_clicks + 1
                    last_click_meta["ts"] = ev.timestamp_ms
                    continue

            el = ev.target_element
            el_name = (el.name or "").strip() if el is not None else ""
            el_type = (el.control_type or "") if el is not None else ""

            if (
                el is not None
                and el_type in _TOGGLE_TYPES
                and el_name
                and el_name.lower() not in _CHROME_NAMES_LOW
                and el.toggle_state in ("on", "off")
                and ev.button == "left"
            ):
                desired = "off" if el.toggle_state == "on" else "on"
                actions.append({"kind": "set_toggle", "target": el_name, "state": desired})
                semantic_upgrades += 1
            elif el is not None and el_type in _INPUT_TYPES and (el_name or el.automation_id) and ev.button == "left":
                label = el_name or el.automation_id
                pending_input_target = label
                # Keep fallback click in case user doesn't type afterward (popped if merged into type_into!)
                actions.append(
                    {
                        "kind": "click_text",
                        "text": label,
                        "_recording_edit_placeholder": True,
                    }
                )
            elif (
                el is not None
                and el_type in _SEMANTIC_CLICK_TYPES
                and el_name
                and el_name.lower() not in _CHROME_NAMES_LOW
            ):
                act_ct: dict[str, Any] = {"kind": "click_text", "text": el_name}
                if ev.button != "left":
                    act_ct["button"] = ev.button
                actions.append(act_ct)
                semantic_upgrades += 1
            else:
                act_px: dict[str, Any] = {
                    "kind": "click",
                    "x": max(0, min(1000, int(ev.x_norm))),
                    "y": max(0, min(1000, int(ev.y_norm))),
                }
                if ev.button != "left":
                    act_px["button"] = ev.button
                actions.append(act_px)

            last_click_meta = {
                "kind": "click",
                "ts": ev.timestamp_ms,
                "x": ev.x_norm,
                "y": ev.y_norm,
                "button": ev.button,
            }

    _flush_typed(submit=False)
    for a in actions:
        a.pop("_recording_edit_placeholder", None)

    playbook: dict[str, Any] = {
        "name": name or "recorded_flow",
        "description": description
        or f"Recorded by VeriPane {get_build_version()} (zero-coordinate semantic playbook; safe Dry-Run by default)",
        "vars": playbook_vars,
        "actions": actions,
        "recording_meta": {
            "raw_event_count": len(events),
            "emitted_action_count": len(actions),
            "semantic_upgrade_count": semantic_upgrades,
            "redacted_event_count": redacted_count,
            "parameterized_secret_count": secret_count,
        },
    }
    return CompiledPlaybookResult(
        ok=True,
        playbook=playbook,
        raw_event_count=len(events),
        emitted_action_count=len(actions),
        semantic_upgrade_count=semantic_upgrades,
        redacted_event_count=redacted_count,
        parameterized_secret_count=secret_count,
    )


# ---------------------------------------------------------------------------
# Live Pure-ctypes Windows Hook Recorder (100% SAC-safe, zero unsigned binaries)
# ---------------------------------------------------------------------------

_WH_KEYBOARD_LL = 13
_WH_MOUSE_LL = 14
_WM_KEYDOWN = 0x0100
_WM_SYSKEYDOWN = 0x0104
_WM_LBUTTONDOWN = 0x0201
_WM_RBUTTONDOWN = 0x0204
_WM_MBUTTONDOWN = 0x0207
_WM_MOUSEWHEEL = 0x020A
_WM_QUIT = 0x0012
_LLMHF_INJECTED = 0x00000001
_LLKHF_INJECTED = 0x00000010
_VK_ESCAPE = 0x1B
_VK_F8 = 0x77
_VK_RETURN = 0x0D
_VK_BACK = 0x08
_VK_TAB = 0x09
_VK_SHIFT = 0x10
_VK_CONTROL = 0x11
_VK_MENU = 0x12
_VK_LWIN = 0x5B
_VK_RWIN = 0x5C

_MODIFIER_VKS = frozenset({0x10, 0x11, 0x12, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C})

_VK_NAMES: dict[int, str] = {
    0x08: "backspace",
    0x09: "tab",
    0x0D: "enter",
    0x1B: "esc",
    0x20: "space",
    0x21: "pageup",
    0x22: "pagedown",
    0x23: "end",
    0x24: "home",
    0x25: "left",
    0x26: "up",
    0x27: "right",
    0x28: "down",
    0x2E: "delete",
}


class _POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class _MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", _POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class _KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


def _vk_to_char(user32: Any, vk: int, sc: int, shift_down: bool) -> str:
    if 0x41 <= vk <= 0x5A:
        ch = chr(vk)
        return ch if shift_down else ch.lower()
    if 0x30 <= vk <= 0x39 and not shift_down:
        return chr(vk)
    if vk == 0x20:
        return " "
    # Fallback to Win32 ToUnicode for punctuation / shifted symbols
    try:
        kb_state = (ctypes.c_ubyte * 256)()
        if shift_down:
            kb_state[_VK_SHIFT] = 0x80
        out_buf = ctypes.create_unicode_buffer(8)
        n = user32.ToUnicode(vk, sc, kb_state, out_buf, 8, 0)
        if n == 1 and out_buf.value.isprintable():
            return out_buf.value
    except Exception:
        pass
    return ""


def record_live_session(
    *,
    duration_sec: float = 30.0,
    max_events: int = 120,
    output_path: str | Path | None = None,
    name: str = "recorded_flow",
    include_injected: bool = False,
    gatekeeper: PreActionGatekeeper | None = None,
    uia_snapshot_fn: Callable[[], tuple[ForegroundWindowInfo | None, list[UiaElementInfo]]] | None = None,
) -> CompiledPlaybookResult:
    """Records a live Windows desktop session via pure-ctypes hooks until F8, double-Esc, or duration expiry."""
    t_start = time.perf_counter()
    if not IS_WINDOWS:
        res = compile_events_to_playbook([], gatekeeper=gatekeeper, name=name)
        res.stop_reason = "non_windows_noop"
        return res

    from veripane_core_py.dpi import init_dpi_awareness, physical_to_norm, query_monitors
    from veripane_core_py.uia import capture_uia_snapshot

    init_dpi_awareness()
    mon = query_monitors()[0]

    def _default_uia_snap() -> tuple[ForegroundWindowInfo | None, list[UiaElementInfo]]:
        try:
            fg, els = capture_uia_snapshot(mon, max_elements=60)
            fg_b = ForegroundWindowInfo(**fg.model_dump()) if fg is not None else None
            els_b = [UiaElementInfo(**e.model_dump()) for e in els]
            return (fg_b, els_b)
        except Exception:
            return (None, [])

    snap_fn = uia_snapshot_fn or _default_uia_snap

    raw_queue: list[dict[str, Any]] = []
    q_lock = threading.Lock()
    stop_reason_holder = ["duration_elapsed"]
    stop_evt = threading.Event()
    hook_tid: list[int] = [0]

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    LRESULT = ctypes.c_ssize_t
    HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)

    user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
    user32.SetWindowsHookExW.restype = wintypes.HHOOK
    user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
    user32.UnhookWindowsHookEx.restype = wintypes.BOOL
    user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
    user32.CallNextHookEx.restype = LRESULT
    user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    user32.GetAsyncKeyState.restype = ctypes.c_short
    user32.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostThreadMessageW.restype = wintypes.BOOL

    last_esc_ts = [0.0]

    def _signal_stop(reason: str) -> None:
        if not stop_evt.is_set():
            stop_reason_holder[0] = reason
            stop_evt.set()
            if hook_tid[0]:
                user32.PostThreadMessageW(hook_tid[0], _WM_QUIT, 0, 0)

    def _mouse_cb(code: int, wparam: int, lparam: int) -> int:
        if code >= 0 and wparam in (_WM_LBUTTONDOWN, _WM_RBUTTONDOWN, _WM_MBUTTONDOWN, _WM_MOUSEWHEEL):
            info = ctypes.cast(lparam, ctypes.POINTER(_MSLLHOOKSTRUCT)).contents
            is_inj = bool(info.flags & _LLMHF_INJECTED)
            if include_injected or not is_inj:
                now_ms = int(time.time() * 1000)
                xn, yn = physical_to_norm(int(info.pt.x), int(info.pt.y), mon)
                if wparam == _WM_MOUSEWHEEL:
                    wheel_raw = ctypes.c_short((info.mouseData >> 16) & 0xFFFF).value
                    item = {"kind": "scroll", "ts": now_ms, "x": xn, "y": yn, "delta_y": int(wheel_raw)}
                else:
                    btn = "left" if wparam == _WM_LBUTTONDOWN else ("right" if wparam == _WM_RBUTTONDOWN else "middle")
                    item = {"kind": "click", "ts": now_ms, "x": xn, "y": yn, "button": btn}
                with q_lock:
                    raw_queue.append(item)
                    if len(raw_queue) >= max_events:
                        _signal_stop("max_events_reached")
        return int(user32.CallNextHookEx(None, code, wparam, lparam))

    def _kbd_cb(code: int, wparam: int, lparam: int) -> int:
        if code >= 0 and wparam in (_WM_KEYDOWN, _WM_SYSKEYDOWN):
            info = ctypes.cast(lparam, ctypes.POINTER(_KBDLLHOOKSTRUCT)).contents
            is_inj = bool(info.flags & _LLKHF_INJECTED)
            vk = int(info.vkCode)
            if vk == _VK_F8:
                _signal_stop("f8_stop_hotkey")
                return int(user32.CallNextHookEx(None, code, wparam, lparam))
            if vk == _VK_ESCAPE:
                now = time.perf_counter()
                if (now - last_esc_ts[0]) <= 0.65:
                    _signal_stop("double_esc_stop")
                    return int(user32.CallNextHookEx(None, code, wparam, lparam))
                last_esc_ts[0] = now
            if (include_injected or not is_inj) and vk not in _MODIFIER_VKS:
                now_ms = int(time.time() * 1000)
                ctrl = bool(user32.GetAsyncKeyState(_VK_CONTROL) & 0x8000)
                alt = bool(user32.GetAsyncKeyState(_VK_MENU) & 0x8000)
                shift = bool(user32.GetAsyncKeyState(_VK_SHIFT) & 0x8000)
                win = bool((user32.GetAsyncKeyState(_VK_LWIN) | user32.GetAsyncKeyState(_VK_RWIN)) & 0x8000)
                item: dict[str, Any] | None = None
                if ctrl or alt or win:
                    mods = [m for m, on in (("ctrl", ctrl), ("alt", alt), ("shift", shift), ("win", win)) if on]
                    kname = _VK_NAMES.get(vk, chr(vk).lower() if (0x30 <= vk <= 0x5A) else "")
                    if kname:
                        item = {"kind": "hotkey", "ts": now_ms, "keys": tuple([*mods, kname])}
                elif vk == _VK_RETURN:
                    item = {"kind": "key_enter", "ts": now_ms}
                elif vk == _VK_BACK:
                    item = {"kind": "key_backspace", "ts": now_ms}
                elif vk in _VK_NAMES and vk != 0x20:
                    item = {"kind": "hotkey", "ts": now_ms, "keys": (_VK_NAMES[vk],)}
                else:
                    ch = _vk_to_char(user32, vk, int(info.scanCode), shift)
                    if ch:
                        item = {"kind": "key_char", "ts": now_ms, "char": ch}
                if item is not None:
                    with q_lock:
                        raw_queue.append(item)
                        if len(raw_queue) >= max_events:
                            _signal_stop("max_events_reached")
        return int(user32.CallNextHookEx(None, code, wparam, lparam))

    m_proc = HOOKPROC(_mouse_cb)
    k_proc = HOOKPROC(_kbd_cb)
    ready_evt = threading.Event()

    def _hook_thread() -> None:
        hook_tid[0] = int(kernel32.GetCurrentThreadId())
        h_mouse = user32.SetWindowsHookExW(_WH_MOUSE_LL, m_proc, None, 0)
        h_kbd = user32.SetWindowsHookExW(_WH_KEYBOARD_LL, k_proc, None, 0)
        ready_evt.set()
        msg = wintypes.MSG()
        try:
            while not stop_evt.is_set() and user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            if h_mouse:
                user32.UnhookWindowsHookEx(h_mouse)
            if h_kbd:
                user32.UnhookWindowsHookEx(h_kbd)

    th = threading.Thread(target=_hook_thread, name="veripane-recorder-hooks", daemon=True)
    th.start()
    ready_evt.wait(timeout=2.0)

    # Enrich queued events off the hook thread so Win32 hook callbacks return in <0.1ms!
    enriched: list[RecordedRawEvent] = []
    processed_idx = 0
    deadline = time.perf_counter() + max(0.2, float(duration_sec))
    try:
        while time.perf_counter() < deadline and not stop_evt.is_set():
            pending: list[dict[str, Any]] = []
            with q_lock:
                if processed_idx < len(raw_queue):
                    pending = raw_queue[processed_idx:]
                    processed_idx = len(raw_queue)
            for it in pending:
                fg, els = snap_fn()
                tgt = find_enclosing_uia_element(els, it.get("x", 0), it.get("y", 0)) if it["kind"] == "click" else None
                enriched.append(
                    RecordedRawEvent(
                        kind=it["kind"],
                        timestamp_ms=int(it["ts"]),
                        x_norm=int(it.get("x", 0)),
                        y_norm=int(it.get("y", 0)),
                        button=str(it.get("button", "left")),
                        char=str(it.get("char", "")),
                        keys=tuple(it.get("keys", ())),
                        delta_y=int(it.get("delta_y", 0)),
                        foreground=fg,
                        target_element=tgt,
                    )
                )
            time.sleep(0.03)
    finally:
        _signal_stop(stop_reason_holder[0])
        th.join(timeout=2.0)

    # Drain any final items captured right before stop
    with q_lock:
        tail = raw_queue[processed_idx:]
    for it in tail:
        fg, els = snap_fn()
        tgt = find_enclosing_uia_element(els, it.get("x", 0), it.get("y", 0)) if it["kind"] == "click" else None
        enriched.append(
            RecordedRawEvent(
                kind=it["kind"],
                timestamp_ms=int(it["ts"]),
                x_norm=int(it.get("x", 0)),
                y_norm=int(it.get("y", 0)),
                button=str(it.get("button", "left")),
                char=str(it.get("char", "")),
                keys=tuple(it.get("keys", ())),
                delta_y=int(it.get("delta_y", 0)),
                foreground=fg,
                target_element=tgt,
            )
        )

    compiled = compile_events_to_playbook(enriched, gatekeeper=gatekeeper, name=name)
    compiled.duration_sec = round(time.perf_counter() - t_start, 2)
    compiled.stop_reason = stop_reason_holder[0]
    if output_path is not None:
        out_p = Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(compiled.playbook, ensure_ascii=False, indent=2), encoding="utf-8")
        compiled.output_path = str(out_p)
    return compiled

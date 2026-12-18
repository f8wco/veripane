from __future__ import annotations

import ctypes
import logging
import threading
import time
from dataclasses import dataclass
from typing import Callable

from veripane_core_py.protocol import SafetyReason
from veripane_core_py.win32_types import (
    HOOKPROC,
    IS_WINDOWS,
    KBDLLHOOKSTRUCT,
    LLKHF_INJECTED,
    LLMHF_INJECTED,
    LLMHF_LOWER_IL_INJECTED,
    MSG,
    MSLLHOOKSTRUCT,
    THREAD_PRIORITY_HIGHEST,
    VK_ESCAPE,
    VK_F8,
    WH_KEYBOARD_LL,
    WH_MOUSE_LL,
    WM_KEYDOWN,
    WM_LBUTTONDOWN,
    WM_MBUTTONDOWN,
    WM_MOUSEMOVE,
    WM_QUIT,
    WM_RBUTTONDOWN,
    WM_SYSKEYDOWN,
    kernel32,
    user32,
)

logger = logging.getLogger(__name__)


def now_epoch_ms() -> int:
    return int(time.time() * 1000)


_MOUSE_INJECTED_MASK: int = LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED
_MSLL_FROM_ADDR = MSLLHOOKSTRUCT.from_address
_KBDLL_FROM_ADDR = KBDLLHOOKSTRUCT.from_address


@dataclass(frozen=True, slots=True)
class SafetySignal:
    emergency_stop: bool
    reason: SafetyReason
    timestamp_ms: int


_MODIFIER_ONLY_VKS: frozenset[int] = frozenset(
    {
        0x10,  # VK_SHIFT
        0x11,  # VK_CONTROL
        0x12,  # VK_MENU (Alt)
        0xA0,  # VK_LSHIFT
        0xA1,  # VK_RSHIFT
        0xA2,  # VK_LCONTROL
        0xA3,  # VK_RCONTROL
        0xA4,  # VK_LMENU
        0xA5,  # VK_RMENU
        0x5B,  # VK_LWIN
        0x5C,  # VK_RWIN
    }
)


class HumanOverrideDetector:
    """Pure deterministic detector distinguishing physical user input from AI-injected SendInput."""

    __slots__ = (
        "mouse_threshold_px",
        "_neg_mouse_threshold_px",
        "double_esc_window_ms",
        "_anchor_x",
        "_anchor_y",
        "_last_esc_down_ms",
        "_agent_active_until_ms",
        "injected_mouse_events",
        "injected_key_events",
        "physical_events",
    )

    def __init__(self, mouse_threshold_px: int = 14, double_esc_window_ms: int = 1000) -> None:
        thresh = max(1, mouse_threshold_px)
        self.mouse_threshold_px = thresh
        self._neg_mouse_threshold_px = -thresh
        self.double_esc_window_ms = max(100, double_esc_window_ms)
        self._anchor_x: int | None = None
        self._anchor_y: int = 0
        self._last_esc_down_ms: int | None = None
        self._agent_active_until_ms: int = 0
        self.injected_mouse_events: int = 0
        self.injected_key_events: int = 0
        self.physical_events: int = 0

    @property
    def _anchor_mouse(self) -> tuple[int, int] | None:
        ax = self._anchor_x
        return None if ax is None else (ax, self._anchor_y)

    @_anchor_mouse.setter
    def _anchor_mouse(self, val: tuple[int, int] | None) -> None:
        if val is None:
            self._anchor_x = None
        else:
            self._anchor_x = int(val[0])
            self._anchor_y = int(val[1])

    def reset(self) -> None:
        self._anchor_x = None
        self._last_esc_down_ms = None
        self._agent_active_until_ms = 0

    def mark_agent_active(self, window_ms: int = 1500, *, now_ms: int | None = None) -> None:
        """Marks an active AI input window during which any physical human keypress takes back control."""
        t = int(time.time() * 1000) if now_ms is None else int(now_ms)
        until = t + (100 if window_ms < 100 else int(window_ms))
        if until > self._agent_active_until_ms:
            self._agent_active_until_ms = until

    def is_agent_active(self, now_ms: int | None = None) -> bool:
        t = int(time.time() * 1000) if now_ms is None else int(now_ms)
        return t <= self._agent_active_until_ms

    def on_mouse_event(
        self,
        x: int,
        y: int,
        flags: int,
        is_move: bool,
        is_button_down: bool,
    ) -> SafetyReason | None:
        if flags & _MOUSE_INJECTED_MASK:
            self.injected_mouse_events += 1
            self._anchor_x = x
            self._anchor_y = y
            return None

        self.physical_events += 1
        if is_button_down:
            self._anchor_x = x
            self._anchor_y = y
            return "human_mouse_override"

        if is_move:
            ax = self._anchor_x
            if ax is None:
                self._anchor_x = x
                self._anchor_y = y
                return None
            t = self.mouse_threshold_px
            nt = self._neg_mouse_threshold_px
            if not (nt < x - ax < t and nt < y - self._anchor_y < t):
                self._anchor_x = x
                self._anchor_y = y
                return "human_mouse_override"
        return None

    def on_key_event(
        self,
        vk_code: int,
        flags: int,
        is_key_down: bool,
        now_ms: int,
        *,
        agent_active: bool | None = None,
    ) -> SafetyReason | None:
        if flags & LLKHF_INJECTED:
            self.injected_key_events += 1
            return None
        if not is_key_down:
            return None

        self.physical_events += 1
        if vk_code == VK_F8:
            self._last_esc_down_ms = None
            return "f8_hotkey"
        if vk_code == VK_ESCAPE:
            last = self._last_esc_down_ms
            if last is not None and (now_ms - last) <= self.double_esc_window_ms:
                self._last_esc_down_ms = None
                return "double_escape"
            self._last_esc_down_ms = now_ms
            return None
        active = (now_ms <= self._agent_active_until_ms) if agent_active is None else bool(agent_active)
        if active and vk_code not in _MODIFIER_ONLY_VKS:
            return "human_keyboard_override"
        return None


class SafetyController:
    """Thread-safe EMERGENCY_STOP flag + dedicated high-priority Win32 LL hook thread."""

    def __init__(self, mouse_threshold_px: int = 14, double_esc_window_ms: int = 1000) -> None:
        self.detector = HumanOverrideDetector(mouse_threshold_px, double_esc_window_ms)
        self._lock = threading.Lock()
        self._stopped_event = threading.Event()
        self._stopped_fast: bool = False
        self._listeners: list[Callable[[SafetySignal], None]] = []
        self._hook_thread: threading.Thread | None = None
        self._hook_thread_id: int | None = None
        self._hooks_ready = threading.Event()
        self.hooks_active: bool = False
        # Keep strong refs to ctypes callbacks for thread lifetime
        self._mouse_proc_ref = None
        self._kbd_proc_ref = None

    def add_listener(self, cb: Callable[[SafetySignal], None]) -> None:
        with self._lock:
            self._listeners.append(cb)

    def remove_listener(self, cb: Callable[[SafetySignal], None]) -> None:
        with self._lock:
            if cb in self._listeners:
                self._listeners.remove(cb)

    def is_stopped(self) -> bool:
        return self._stopped_fast

    def mark_agent_active(self, window_ms: int = 1500) -> None:
        self.detector.mark_agent_active(window_ms=window_ms)

    def trigger_stop(self, reason: SafetyReason) -> None:
        with self._lock:
            was_stopped = self._stopped_fast
            self._stopped_fast = True
            self._stopped_event.set()
            listeners = list(self._listeners)
        if not was_stopped or reason == "manual_stop":
            sig = SafetySignal(emergency_stop=True, reason=reason, timestamp_ms=now_epoch_ms())
            logger.warning("EMERGENCY_STOP triggered (%s)", reason)
            for cb in listeners:
                try:
                    cb(sig)
                except Exception:
                    pass

    def reset(self) -> None:
        with self._lock:
            self.detector.reset()
            self._stopped_fast = False
            self._stopped_event.clear()
            listeners = list(self._listeners)
        sig = SafetySignal(emergency_stop=False, reason="reset", timestamp_ms=now_epoch_ms())
        logger.info("EMERGENCY_STOP cleared and safety hooks re-armed")
        for cb in listeners:
            try:
                cb(sig)
            except Exception:
                pass

    def start_hooks(self, wait_timeout_sec: float = 2.0) -> bool:
        if not IS_WINDOWS or user32 is None or kernel32 is None:
            return False
        if self._hook_thread is not None and self._hook_thread.is_alive():
            return self.hooks_active

        self._hooks_ready.clear()
        self._hook_thread = threading.Thread(
            target=self._run_hook_loop, name="veripane-safety-hooks-py", daemon=True
        )
        self._hook_thread.start()
        self._hooks_ready.wait(timeout=wait_timeout_sec)
        return self.hooks_active

    def stop_hooks(self) -> None:
        if IS_WINDOWS and user32 is not None and self._hook_thread_id is not None:
            user32.PostThreadMessageW(self._hook_thread_id, WM_QUIT, 0, 0)
        if self._hook_thread is not None and self._hook_thread.is_alive():
            self._hook_thread.join(timeout=2.0)
        self._hook_thread = None
        self._hook_thread_id = None
        self.hooks_active = False

    def _run_hook_loop(self) -> None:
        assert user32 is not None and kernel32 is not None
        kernel32.SetThreadPriority(kernel32.GetCurrentThread(), THREAD_PRIORITY_HIGHEST)
        self._hook_thread_id = int(kernel32.GetCurrentThreadId())

        msll_from_addr = _MSLL_FROM_ADDR
        kbdll_from_addr = _KBDLL_FROM_ADDR
        on_mouse = self.detector.on_mouse_event
        on_key = self.detector.on_key_event
        trigger_stop = self.trigger_stop
        call_next = user32.CallNextHookEx
        time_fn = time.time

        @HOOKPROC
        def mouse_hook_proc(code, wparam, lparam):
            if code >= 0 and not self._stopped_fast:
                info = msll_from_addr(lparam)
                if wparam == WM_MOUSEMOVE:
                    reason = on_mouse(info.pt.x, info.pt.y, info.flags, True, False)
                else:
                    is_btn = (
                        wparam == WM_LBUTTONDOWN
                        or wparam == WM_RBUTTONDOWN
                        or wparam == WM_MBUTTONDOWN
                    )
                    reason = on_mouse(info.pt.x, info.pt.y, info.flags, False, is_btn)
                if reason is not None:
                    trigger_stop(reason)
            return call_next(None, code, wparam, lparam)

        @HOOKPROC
        def kbd_hook_proc(code, wparam, lparam):
            if code >= 0:
                info = kbdll_from_addr(lparam)
                is_down = wparam == WM_KEYDOWN or wparam == WM_SYSKEYDOWN
                if not is_down:
                    if info.flags & LLKHF_INJECTED:
                        self.detector.injected_key_events += 1
                else:
                    reason = on_key(
                        info.vkCode,
                        info.flags,
                        True,
                        0 if (info.flags & LLKHF_INJECTED) else int(time_fn() * 1000),
                    )
                    if reason is not None:
                        trigger_stop(reason)
            return call_next(None, code, wparam, lparam)

        self._mouse_proc_ref = mouse_hook_proc
        self._kbd_proc_ref = kbd_hook_proc

        h_mouse = user32.SetWindowsHookExW(WH_MOUSE_LL, mouse_hook_proc, None, 0)
        h_kbd = user32.SetWindowsHookExW(WH_KEYBOARD_LL, kbd_hook_proc, None, 0)
        self.hooks_active = bool(h_mouse and h_kbd)
        logger.info(
            "Low-level safety hooks thread started (tid=%s, mouse=%s, kbd=%s)",
            self._hook_thread_id,
            bool(h_mouse),
            bool(h_kbd),
        )
        self._hooks_ready.set()

        msg = MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        if h_mouse:
            user32.UnhookWindowsHookEx(h_mouse)
        if h_kbd:
            user32.UnhookWindowsHookEx(h_kbd)
        self.hooks_active = False

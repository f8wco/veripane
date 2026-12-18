from __future__ import annotations

import ctypes
import logging
import re
import time
from dataclasses import dataclass

from veripane_core_py.dpi import norm_to_physical, physical_to_virtual_absolute
from veripane_core_py.protocol import (
    Action,
    ClickAction,
    DragAction,
    HotkeyAction,
    KeyPressAction,
    MonitorInfo,
    MouseButton,
    MoveAction,
    ScrollAction,
    TypeTextAction,
    VirtualDesktopInfo,
    WaitAction,
)
from veripane_core_py.safety import SafetyController
from veripane_core_py.win32_types import (
    INPUT,
    INPUT_KEYBOARD,
    INPUT_MOUSE,
    IS_WINDOWS,
    KEYEVENTF_EXTENDEDKEY,
    KEYEVENTF_KEYUP,
    KEYEVENTF_SCANCODE,
    KEYEVENTF_UNICODE,
    MAPVK_VK_TO_VSC,
    MOUSEEVENTF_ABSOLUTE,
    MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_LEFTUP,
    MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE,
    MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL,
    user32,
)

logger = logging.getLogger(__name__)

# Request 1ms multimedia timer resolution on Windows so short SendInput holds don't quantize to 15.6ms ticks!
if IS_WINDOWS:
    try:
        ctypes.WinDLL("winmm").timeBeginPeriod(1)
    except Exception:
        pass


def _sleep_ms(ms: float) -> None:
    """Accurate sub-10ms sleep (avoids 15.6ms Windows tick inflation while staying CPU-polite)."""
    if ms <= 0:
        return
    target = time.perf_counter() + (ms / 1000.0)
    if ms > 2.5:
        time.sleep((ms - 1.5) / 1000.0)
    while time.perf_counter() < target:
        pass


@dataclass(frozen=True, slots=True)
class ExecutionOutcome:
    ok: bool
    dry_run: bool
    blocked_by_emergency_stop: bool
    message: str


_KEY_VK_MAP: dict[str, int] = {
    "ctrl": 0xA2,
    "control": 0xA2,
    "lctrl": 0xA2,
    "rctrl": 0xA3,
    "shift": 0xA0,
    "lshift": 0xA0,
    "rshift": 0xA1,
    "alt": 0xA4,
    "lalt": 0xA4,
    "menu": 0xA4,
    "ralt": 0xA5,
    "win": 0x5B,
    "lwin": 0x5B,
    "meta": 0x5B,
    "super": 0x5B,
    "rwin": 0x5C,
    "enter": 0x0D,
    "return": 0x0D,
    "tab": 0x09,
    "esc": 0x1B,
    "escape": 0x1B,
    "space": 0x20,
    "backspace": 0x08,
    "bs": 0x08,
    "delete": 0x2E,
    "del": 0x2E,
    "insert": 0x2D,
    "ins": 0x2D,
    "home": 0x24,
    "end": 0x23,
    "pageup": 0x21,
    "pgup": 0x21,
    "pagedown": 0x22,
    "pgdn": 0x22,
    "left": 0x25,
    "up": 0x26,
    "right": 0x27,
    "down": 0x28,
    "printscreen": 0x2C,
    "prtsc": 0x2C,
    "multiply": 0x6A,
    "add": 0x6B,
    "subtract": 0x6D,
    "decimal": 0x6E,
    "divide": 0x6F,
    "-": 0xBD,
    "=": 0xBB,
    "[": 0xDB,
    "]": 0xDD,
    ";": 0xBA,
    "'": 0xDE,
    ",": 0xBC,
    ".": 0xBE,
    "/": 0xBF,
    "\\": 0xDC,
    "`": 0xC0,
}
for _i in range(1, 13):
    _KEY_VK_MAP[f"f{_i}"] = 0x6F + _i
for _c in range(ord("a"), ord("z") + 1):
    _vk_c = _c - ord("a") + 0x41
    _KEY_VK_MAP[chr(_c)] = _vk_c
    _KEY_VK_MAP[chr(_c - 32)] = _vk_c
for _d in range(ord("0"), ord("9") + 1):
    _KEY_VK_MAP[chr(_d)] = _d
for _k, _v in list(_KEY_VK_MAP.items()):
    _uk = _k.upper()
    if _uk not in _KEY_VK_MAP:
        _KEY_VK_MAP[_uk] = _v

_CTRL_CHAR_RX = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_SIZEOF_INPUT = ctypes.sizeof(INPUT) if IS_WINDOWS else 0
_EXTENDED_VKS = frozenset({
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x2D, 0x2E, 0x5B, 0x5C, 0xA3, 0xA5,
})
_MODIFIER_VKS = (0xA2, 0xA3, 0xA0, 0xA1, 0xA4, 0xA5, 0x5B, 0x5C)

# Apps where Ctrl+V paste should stay on KEYEVENTF_UNICODE instead of clipboard paste
_NO_CLIPBOARD_PASTE_PROCS = frozenset({"calculatorapp.exe", "calc.exe", "cmd.exe", "conhost.exe"})
_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

_CLIP_U32 = ctypes.WinDLL("user32", use_last_error=True) if IS_WINDOWS else None
_CLIP_K32 = ctypes.WinDLL("kernel32", use_last_error=True) if IS_WINDOWS else None
if _CLIP_U32 is not None and _CLIP_K32 is not None:
    _CLIP_U32.OpenClipboard.argtypes = [ctypes.c_void_p]
    _CLIP_U32.OpenClipboard.restype = ctypes.c_int
    _CLIP_U32.CloseClipboard.restype = ctypes.c_int
    _CLIP_U32.EmptyClipboard.restype = ctypes.c_int
    _CLIP_U32.IsClipboardFormatAvailable.argtypes = [ctypes.c_uint]
    _CLIP_U32.IsClipboardFormatAvailable.restype = ctypes.c_int
    _CLIP_U32.GetClipboardData.argtypes = [ctypes.c_uint]
    _CLIP_U32.GetClipboardData.restype = ctypes.c_void_p
    _CLIP_U32.SetClipboardData.argtypes = [ctypes.c_uint, ctypes.c_void_p]
    _CLIP_U32.SetClipboardData.restype = ctypes.c_void_p
    _CLIP_U32.GetForegroundWindow.restype = ctypes.c_void_p
    _CLIP_U32.SendMessageTimeoutW.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint,
        ctypes.c_size_t,
        ctypes.c_ssize_t,
        ctypes.c_uint,
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _CLIP_U32.SendMessageTimeoutW.restype = ctypes.c_ssize_t
    _CLIP_U32.GetWindowThreadProcessId.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
    _CLIP_U32.GetWindowThreadProcessId.restype = ctypes.c_uint32
    _CLIP_K32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
    _CLIP_K32.GlobalAlloc.restype = ctypes.c_void_p
    _CLIP_K32.GlobalLock.argtypes = [ctypes.c_void_p]
    _CLIP_K32.GlobalLock.restype = ctypes.c_void_p
    _CLIP_K32.GlobalUnlock.argtypes = [ctypes.c_void_p]
    _CLIP_K32.GlobalUnlock.restype = ctypes.c_int
    _CLIP_K32.GlobalFree.argtypes = [ctypes.c_void_p]
    _CLIP_K32.GlobalFree.restype = ctypes.c_void_p
    _CLIP_K32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    _CLIP_K32.OpenProcess.restype = ctypes.c_void_p
    _CLIP_K32.CloseHandle.argtypes = [ctypes.c_void_p]
    _CLIP_K32.CloseHandle.restype = ctypes.c_int
    _CLIP_K32.QueryFullProcessImageNameW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)
    ]
    _CLIP_K32.QueryFullProcessImageNameW.restype = ctypes.c_int


def _get_foreground_proc_name_fast() -> str:
    if _CLIP_U32 is None or _CLIP_K32 is None:
        return ""
    try:
        hwnd = _CLIP_U32.GetForegroundWindow()
        if not hwnd:
            return ""
        pid = ctypes.c_uint32(0)
        _CLIP_U32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return ""
        hproc = _CLIP_K32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, 0, pid.value)
        if not hproc:
            return ""
        try:
            buf = ctypes.create_unicode_buffer(260)
            sz = ctypes.c_uint32(260)
            if _CLIP_K32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                full = buf.value
                sep = full.rfind("\\")
                return (full[sep + 1 :] if sep >= 0 else full).lower()
        finally:
            _CLIP_K32.CloseHandle(hproc)
    except Exception:
        pass
    return ""


def _clip_read_unicode() -> tuple[bool, str | None]:
    """Reads current CF_UNICODETEXT from Windows clipboard. Returns `(opened_ok, text_or_none)`."""
    if _CLIP_U32 is None or _CLIP_K32 is None:
        return (False, None)
    for _ in range(5):
        if _CLIP_U32.OpenClipboard(0):
            try:
                if not _CLIP_U32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                    return (True, None)
                h = _CLIP_U32.GetClipboardData(_CF_UNICODETEXT)
                if not h:
                    return (True, None)
                p = _CLIP_K32.GlobalLock(h)
                if not p:
                    return (True, None)
                try:
                    return (True, ctypes.wstring_at(p))
                finally:
                    _CLIP_K32.GlobalUnlock(h)
            finally:
                _CLIP_U32.CloseClipboard()
        _sleep_ms(2.0)
    return (False, None)


def _clip_write_unicode(text: str) -> bool:
    """Writes Unicode text into Windows clipboard via Microsoft-signed user32/kernel32."""
    if _CLIP_U32 is None or _CLIP_K32 is None:
        return False
    data = (text + "\x00").encode("utf-16-le")
    for _ in range(5):
        if _CLIP_U32.OpenClipboard(0):
            try:
                _CLIP_U32.EmptyClipboard()
                h = _CLIP_K32.GlobalAlloc(_GMEM_MOVEABLE, len(data))
                if not h:
                    return False
                p = _CLIP_K32.GlobalLock(h)
                if not p:
                    _CLIP_K32.GlobalFree(h)
                    return False
                ctypes.memmove(p, data, len(data))
                _CLIP_K32.GlobalUnlock(h)
                if not _CLIP_U32.SetClipboardData(_CF_UNICODETEXT, h):
                    _CLIP_K32.GlobalFree(h)
                    return False
                return True
            finally:
                _CLIP_U32.CloseClipboard()
        _sleep_ms(2.0)
    return False


def should_use_clipboard_paste(text: str, fg_process_name: str = "") -> bool:
    """Determines whether atomic clipboard paste-and-restore should accelerate `TypeTextAction`."""
    if not text:
        return False
    if fg_process_name:
        fp = fg_process_name
        if fp in _NO_CLIPBOARD_PASTE_PROCS or fp.strip().lower() in _NO_CLIPBOARD_PASTE_PROCS:
            return False
    if _CTRL_CHAR_RX.search(text) is not None:
        return False
    return len(text) >= 6 or (not text.isascii())


def map_key_name_to_vk(name: str) -> int | None:
    vk = _KEY_VK_MAP.get(name)
    if vk is not None:
        return vk
    return _KEY_VK_MAP.get(name.strip().lower())


def _mouse_button_flags(button: MouseButton) -> tuple[int, int]:
    if button == "right":
        return (MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP)
    if button == "middle":
        return (MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP)
    return (MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP)


def _send_one_input(inp: INPUT) -> int:
    assert user32 is not None
    return int(user32.SendInput(1, ctypes.byref(inp), _SIZEOF_INPUT))


def _send_inputs(items: list[INPUT]) -> int:
    assert user32 is not None
    n = len(items)
    if n == 1:
        return int(user32.SendInput(1, ctypes.byref(items[0]), _SIZEOF_INPUT))
    arr = (INPUT * n)(*items)
    return int(user32.SendInput(n, arr, _SIZEOF_INPUT))


def _send_mouse_abs(abs_x: int, abs_y: int, extra_flags: int = 0, mouse_data: int = 0) -> None:
    inp = INPUT(type=INPUT_MOUSE)
    inp.mi.dx = abs_x
    inp.mi.dy = abs_y
    inp.mi.mouseData = mouse_data & 0xFFFFFFFF
    inp.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK | extra_flags
    if _send_one_input(inp) != 1:
        raise RuntimeError(f"SendInput(mouse) failed (err={ctypes.get_last_error()})")


def _send_wheel(delta: int, horizontal: bool = False) -> None:
    inp = INPUT(type=INPUT_MOUSE)
    inp.mi.mouseData = delta & 0xFFFFFFFF
    inp.mi.dwFlags = MOUSEEVENTF_HWHEEL if horizontal else MOUSEEVENTF_WHEEL
    if _send_one_input(inp) != 1:
        raise RuntimeError(f"SendInput(wheel) failed (err={ctypes.get_last_error()})")


def _send_unicode_unit(utf16_unit: int) -> None:
    # Send key-down and key-up separately with small pacing so Windows 11 WinUI/TSF
    # RichEdit controls (e.g. Notepad) do not coalesce consecutive VK_PACKET scan codes.
    down = INPUT(type=INPUT_KEYBOARD)
    down.ki.wVk = 0
    down.ki.wScan = utf16_unit
    down.ki.dwFlags = KEYEVENTF_UNICODE
    if _send_one_input(down) != 1:
        raise RuntimeError(f"SendInput(unicode down) failed (err={ctypes.get_last_error()})")

    time.sleep(0.004)

    up = INPUT(type=INPUT_KEYBOARD)
    up.ki.wVk = 0
    up.ki.wScan = utf16_unit
    up.ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
    if _send_one_input(up) != 1:
        raise RuntimeError(f"SendInput(unicode up) failed (err={ctypes.get_last_error()})")


def _send_key_vk(vk: int, key_up: bool = False) -> None:
    assert user32 is not None
    scan = int(user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC))
    flags = 0
    if scan:
        flags |= KEYEVENTF_SCANCODE
    if vk in _EXTENDED_VKS:
        flags |= KEYEVENTF_EXTENDEDKEY
    if key_up:
        flags |= KEYEVENTF_KEYUP

    inp = INPUT(type=INPUT_KEYBOARD)
    inp.ki.wVk = vk
    inp.ki.wScan = scan
    inp.ki.dwFlags = flags
    if _send_one_input(inp) != 1:
        raise RuntimeError(f"SendInput(key vk={vk:#x}) failed (err={ctypes.get_last_error()})")


_MODIFIER_RELEASE_ARR: Any = None


def release_all_modifiers() -> None:
    """Atomically releases all 8 keyboard modifiers in ONE single Win32 `SendInput(8, ...)` syscall."""
    global _MODIFIER_RELEASE_ARR
    if not IS_WINDOWS or user32 is None:
        return
    try:
        if _MODIFIER_RELEASE_ARR is None:
            arr = (INPUT * len(_MODIFIER_VKS))()
            for idx, vk in enumerate(_MODIFIER_VKS):
                scan = int(user32.MapVirtualKeyW(vk, MAPVK_VK_TO_VSC))
                flags = KEYEVENTF_KEYUP
                if scan:
                    flags |= KEYEVENTF_SCANCODE
                if vk in _EXTENDED_VKS:
                    flags |= KEYEVENTF_EXTENDEDKEY
                arr[idx].type = INPUT_KEYBOARD
                arr[idx].ki.wVk = vk
                arr[idx].ki.wScan = scan
                arr[idx].ki.dwFlags = flags
            _MODIFIER_RELEASE_ARR = arr
        user32.SendInput(len(_MODIFIER_VKS), _MODIFIER_RELEASE_ARR, _SIZEOF_INPUT)
    except Exception:
        for vk in _MODIFIER_VKS:
            try:
                _send_key_vk(vk, key_up=True)
            except Exception:
                pass
    logger.warning("Released all keyboard modifiers following EMERGENCY_STOP")


class _EmergencyAbort(Exception):
    pass


class InputExecutor:
    """Win32 SendInput executor with mandatory EMERGENCY_STOP pre-checks and safe dry-run default."""

    def __init__(
        self,
        dry_run: bool,
        monitor: MonitorInfo,
        virtual_desktop: VirtualDesktopInfo,
        safety: SafetyController,
    ) -> None:
        self.dry_run = dry_run
        self.monitor = monitor
        self.virtual_desktop = virtual_desktop
        self.safety = safety

    def _check_stop(self) -> None:
        if self.safety.is_stopped():
            raise _EmergencyAbort()

    def execute(self, action: Action) -> ExecutionOutcome:
        if self.safety.is_stopped():
            if not self.dry_run:
                release_all_modifiers()
            return ExecutionOutcome(
                ok=False,
                dry_run=self.dry_run,
                blocked_by_emergency_stop=True,
                message="Blocked: EMERGENCY_STOP is active",
            )

        if self.dry_run or not IS_WINDOWS:
            return self._simulate_dry_run(action)

        try:
            msg = self._execute_win32(action)
            return ExecutionOutcome(
                ok=True,
                dry_run=False,
                blocked_by_emergency_stop=False,
                message=msg,
            )
        except _EmergencyAbort:
            release_all_modifiers()
            return ExecutionOutcome(
                ok=False,
                dry_run=False,
                blocked_by_emergency_stop=True,
                message="Aborted mid-action: EMERGENCY_STOP triggered (modifiers released)",
            )
        except Exception as exc:
            return ExecutionOutcome(
                ok=False,
                dry_run=False,
                blocked_by_emergency_stop=False,
                message=str(exc),
            )

    def _simulate_dry_run(self, action: Action) -> ExecutionOutcome:
        if isinstance(action, MoveAction):
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            ax, ay = physical_to_virtual_absolute(px, py, self.virtual_desktop)
            return ExecutionOutcome(True, True, False, f"[dry-run] move physical=({px},{py}) abs=({ax},{ay})")
        if isinstance(action, ClickAction):
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            ax, ay = physical_to_virtual_absolute(px, py, self.virtual_desktop)
            return ExecutionOutcome(
                True, True, False,
                f"[dry-run] click button={action.button} x{action.clicks} physical=({px},{py}) abs=({ax},{ay})",
            )
        if isinstance(action, DragAction):
            sx, sy = norm_to_physical(action.from_x, action.from_y, self.monitor)
            ex, ey = norm_to_physical(action.to_x, action.to_y, self.monitor)
            return ExecutionOutcome(
                True, True, False,
                f"[dry-run] drag {action.button} ({sx},{sy})->({ex},{ey}) over {action.duration_ms}ms",
            )
        if isinstance(action, ScrollAction):
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            return ExecutionOutcome(
                True, True, False,
                f"[dry-run] scroll at ({px},{py}) dx={action.delta_x} dy={action.delta_y}",
            )
        if isinstance(action, TypeTextAction):
            return ExecutionOutcome(
                True, True, False, f"[dry-run] type_text ({len(action.text)} chars via KEYEVENTF_UNICODE)"
            )
        if isinstance(action, HotkeyAction):
            for k in action.keys:
                if map_key_name_to_vk(k) is None:
                    return ExecutionOutcome(False, True, False, f"Unknown key in hotkey: '{k}'")
            return ExecutionOutcome(True, True, False, f"[dry-run] hotkey {action.keys}")
        if isinstance(action, KeyPressAction):
            if map_key_name_to_vk(action.key) is None:
                return ExecutionOutcome(False, True, False, f"Unknown key: '{action.key}'")
            return ExecutionOutcome(True, True, False, f"[dry-run] key_press '{action.key}'")
        if isinstance(action, WaitAction):
            return ExecutionOutcome(True, True, False, f"[dry-run] wait {action.ms}ms")
        return ExecutionOutcome(False, True, False, f"Unsupported action: {action}")

    def _execute_win32(self, action: Action) -> str:
        if isinstance(action, MoveAction):
            self._check_stop()
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            ax, ay = physical_to_virtual_absolute(px, py, self.virtual_desktop)
            _send_mouse_abs(ax, ay)
            return f"moved to physical ({px},{py})"

        if isinstance(action, ClickAction):
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            ax, ay = physical_to_virtual_absolute(px, py, self.virtual_desktop)
            down_f, up_f = _mouse_button_flags(action.button)
            for i in range(action.clicks):
                self._check_stop()
                _send_mouse_abs(ax, ay)
                _sleep_ms(1.0)
                self._check_stop()
                _send_mouse_abs(ax, ay, down_f)
                _sleep_ms(1.8)
                self._check_stop()
                _send_mouse_abs(ax, ay, up_f)
                if i + 1 < action.clicks:
                    _sleep_ms(30.0)
            return f"clicked {action.button} x{action.clicks} at physical ({px},{py})"

        if isinstance(action, DragAction):
            sx, sy = norm_to_physical(action.from_x, action.from_y, self.monitor)
            ex, ey = norm_to_physical(action.to_x, action.to_y, self.monitor)
            sax, say = physical_to_virtual_absolute(sx, sy, self.virtual_desktop)
            down_f, up_f = _mouse_button_flags(action.button)

            self._check_stop()
            _send_mouse_abs(sax, say)
            time.sleep(0.020)
            self._check_stop()
            _send_mouse_abs(sax, say, down_f)
            time.sleep(0.025)

            steps = max(6, min(60, action.duration_ms // 16))
            step_sleep = max(0.008, (action.duration_ms / 1000.0) / steps)

            for step in range(1, steps + 1):
                cx = int(round(sx + (ex - sx) * (step / steps)))
                cy = int(round(sy + (ey - sy) * (step / steps)))
                cax, cay = physical_to_virtual_absolute(cx, cy, self.virtual_desktop)
                if self.safety.is_stopped():
                    _send_mouse_abs(cax, cay, up_f)
                    raise _EmergencyAbort()
                _send_mouse_abs(cax, cay)
                time.sleep(step_sleep)

            eax, eay = physical_to_virtual_absolute(ex, ey, self.virtual_desktop)
            _send_mouse_abs(eax, eay, up_f)
            return f"dragged ({sx},{sy})->({ex},{ey})"

        if isinstance(action, ScrollAction):
            self._check_stop()
            px, py = norm_to_physical(action.x, action.y, self.monitor)
            ax, ay = physical_to_virtual_absolute(px, py, self.virtual_desktop)
            _send_mouse_abs(ax, ay)
            if action.delta_y:
                _send_wheel(action.delta_y, horizontal=False)
            if action.delta_x:
                _send_wheel(action.delta_x, horizontal=True)
            return f"scrolled at ({px},{py}) dx={action.delta_x} dy={action.delta_y}"

        if isinstance(action, TypeTextAction):
            if not action.text:
                return "typed 0 chars"
            fg_proc = _get_foreground_proc_name_fast()
            if should_use_clipboard_paste(action.text, fg_proc):
                self._check_stop()
                opened, prev_clip = _clip_read_unicode()
                if opened and _clip_write_unicode(action.text):
                    try:
                        self._check_stop()
                        # Send Ctrl+V via ScanCode
                        _send_key_vk(0xA2, key_up=False)
                        _sleep_ms(6.0)
                        _send_key_vk(0x56, key_up=False)
                        _sleep_ms(6.0)
                        _send_key_vk(0x56, key_up=True)
                        _sleep_ms(3.0)
                        _send_key_vk(0xA2, key_up=True)
                        # Synchronize with target window's UI thread via WM_NULL barrier so even busy
                        # Win32 apps (e.g. msinfo32 during WMI scan) consume WM_PASTE BEFORE clipboard restore!
                        _sleep_ms(18.0)
                        if prev_clip is not None and prev_clip != action.text and _CLIP_U32 is not None:
                            fg_h = _CLIP_U32.GetForegroundWindow()
                            if fg_h:
                                _sm_res = ctypes.c_size_t(0)
                                _CLIP_U32.SendMessageTimeoutW(
                                    fg_h, 0, 0, 0, 0x0002, 1500, ctypes.byref(_sm_res)
                                )
                                _sleep_ms(10.0)
                    finally:
                        if prev_clip is not None:
                            _clip_write_unicode(prev_clip)
                    return f"typed {len(action.text)} chars via atomic clipboard paste+restore"

            utf16_bytes = action.text.encode("utf-16-le")
            for idx in range(0, len(utf16_bytes), 2):
                self._check_stop()
                unit = int.from_bytes(utf16_bytes[idx : idx + 2], "little")
                _send_unicode_unit(unit)
                time.sleep(0.016)
            return f"typed {len(action.text)} chars via KEYEVENTF_UNICODE"

        if isinstance(action, HotkeyAction):
            vks: list[int] = []
            for k in action.keys:
                vk = map_key_name_to_vk(k)
                if vk is None:
                    raise ValueError(f"Unknown key: '{k}'")
                vks.append(vk)
            pressed: list[int] = []
            for vk in vks:
                if self.safety.is_stopped():
                    for p in reversed(pressed):
                        _send_key_vk(p, key_up=True)
                    raise _EmergencyAbort()
                _send_key_vk(vk, key_up=False)
                pressed.append(vk)
                _sleep_ms(6.0 if vk in _MODIFIER_VKS else 4.0)
            _sleep_ms(6.0)
            for vk in reversed(pressed):
                _send_key_vk(vk, key_up=True)
                _sleep_ms(3.0)
            return f"sent hotkey {action.keys}"

        if isinstance(action, KeyPressAction):
            self._check_stop()
            vk = map_key_name_to_vk(action.key)
            if vk is None:
                raise ValueError(f"Unknown key: '{action.key}'")
            _send_key_vk(vk, key_up=False)
            _sleep_ms(3.5)
            _send_key_vk(vk, key_up=True)
            return f"pressed key '{action.key}'"

        if isinstance(action, WaitAction):
            remaining = min(10_000, action.ms)
            while remaining > 0:
                self._check_stop()
                chunk = min(50, remaining)
                time.sleep(chunk / 1000.0)
                remaining -= chunk
            return f"waited {action.ms}ms"

        raise ValueError(f"Unsupported action: {action}")

from __future__ import annotations

import ctypes
from ctypes import wintypes

from skydive_core_py.dpi import physical_to_norm
from skydive_core_py.protocol import ForegroundWindowInfo, MonitorInfo, UiaElementInfo
from skydive_core_py.win32_types import (
    IS_WINDOWS,
    PROCESS_QUERY_LIMITED_INFORMATION,
    RECT,
    WNDENUMPROC,
    kernel32,
    user32,
)

_CLASS_CONTROL_TYPE_MAP = {
    "button": "Button",
    "edit": "Edit",
    "richedit": "Edit",
    "richeditd2dpt": "Edit",
    "scintilla": "Edit",
    "combobox": "ComboBox",
    "listbox": "List",
    "syslistview32": "List",
    "systreeview32": "Tree",
    "systabcontrol32": "Tab",
    "static": "Text",
    "scrollbar": "ScrollBar",
    "toolbarwindow32": "ToolBar",
}


def _infer_control_type(class_name: str) -> str:
    low = class_name.strip().lower()
    for prefix, ctype in _CLASS_CONTROL_TYPE_MAP.items():
        if low.startswith(prefix):
            return ctype
    if "edit" in low or "text" in low:
        return "Edit"
    if "button" in low:
        return "Button"
    return "Pane"


def _get_window_text(hwnd: int) -> str:
    assert user32 is not None
    length = user32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def _get_class_name(hwnd: int) -> str:
    assert user32 is not None
    buf = ctypes.create_unicode_buffer(256)
    copied = user32.GetClassNameW(hwnd, buf, 256)
    return buf.value[:copied] if copied > 0 else ""


def get_window_info(hwnd: int) -> ForegroundWindowInfo | None:
    if not IS_WINDOWS or user32 is None or kernel32 is None or not hwnd:
        return None
    title = _get_window_text(hwnd)
    pid = wintypes.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    proc_name = ""
    if pid.value:
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid.value)
        if handle:
            try:
                buf = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(1024)
                if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                    full = buf.value[: size.value]
                    proc_name = full.replace("/", "\\").rsplit("\\", 1)[-1]
            finally:
                kernel32.CloseHandle(handle)
    return ForegroundWindowInfo(
        hwnd=int(hwnd),
        pid=int(pid.value),
        process_name=proc_name,
        window_title=title,
    )


def get_foreground_window_info() -> ForegroundWindowInfo | None:
    if not IS_WINDOWS or user32 is None:
        return None
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return None
    return get_window_info(int(hwnd))


def get_window_rect(hwnd: int) -> tuple[int, int, int, int] | None:
    if not IS_WINDOWS or user32 is None or not hwnd:
        return None
    rc = RECT()
    if not user32.GetWindowRect(hwnd, ctypes.byref(rc)):
        return None
    return (int(rc.left), int(rc.top), int(rc.right), int(rc.bottom))


def capture_uia_snapshot(
    monitor: MonitorInfo, max_elements: int = 80
) -> tuple[ForegroundWindowInfo | None, list[UiaElementInfo]]:
    """Inspects the foreground window and visible child controls via Win32 ctypes."""
    fg = get_foreground_window_info()
    if fg is None or not IS_WINDOWS or user32 is None:
        return (fg, [])

    limit = max(1, min(200, max_elements))
    elements: list[UiaElementInfo] = []
    mon_right = monitor.left + monitor.width
    mon_bottom = monitor.top + monitor.height

    def _add_hwnd(hwnd: int, fallback_name: str = "") -> None:
        if len(elements) >= limit:
            return
        if not user32.IsWindowVisible(hwnd):
            return
        rc = RECT()
        if not user32.GetWindowRect(hwnd, ctypes.byref(rc)):
            return
        w = rc.right - rc.left
        h = rc.bottom - rc.top
        if (
            w < 4
            or h < 4
            or rc.right <= monitor.left
            or rc.left >= mon_right
            or rc.bottom <= monitor.top
            or rc.top >= mon_bottom
        ):
            return
        cls_name = _get_class_name(hwnd)
        text = _get_window_text(hwnd) or fallback_name
        enabled = bool(user32.IsWindowEnabled(hwnd))
        x1n, y1n = physical_to_norm(int(rc.left), int(rc.top), monitor)
        x2n, y2n = physical_to_norm(int(rc.right), int(rc.bottom), monitor)
        elements.append(
            UiaElementInfo(
                name=text[:120],
                control_type=_infer_control_type(cls_name),
                automation_id=cls_name[:80],
                bbox_norm=(x1n, y1n, x2n, y2n),
                bbox_px=(int(rc.left), int(rc.top), int(rc.right), int(rc.bottom)),
                is_enabled=enabled,
            )
        )

    @WNDENUMPROC
    def _child_cb(child_hwnd, _lparam):
        if len(elements) >= limit:
            return False
        _add_hwnd(int(child_hwnd))
        return True

    user32.EnumChildWindows(fg.hwnd, _child_cb, 0)
    # Include the top-level foreground window bounds if no child controls were exposed (e.g. modern WinUI/Edge)
    if not elements:
        _add_hwnd(fg.hwnd, fallback_name=fg.window_title)

    return (fg, elements)

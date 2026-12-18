from __future__ import annotations

import ctypes
from ctypes import wintypes

from veripane_core_py.protocol import MonitorInfo, VirtualDesktopInfo
from veripane_core_py.win32_types import (
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    IS_WINDOWS,
    MDT_EFFECTIVE_DPI,
    MONITORENUMPROC,
    MONITORINFO,
    MONITORINFOF_PRIMARY,
    SM_CXVIRTUALSCREEN,
    SM_CYVIRTUALSCREEN,
    SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
    shcore,
    user32,
)

NORM_MAX = 1000.0
WIN32_ABS_MAX = 65535.0


def init_dpi_awareness() -> bool:
    """Enables Per-Monitor DPI Aware v2 for the current process.

    Must be invoked before any Win32 geometry, capture, UIA, or SendInput call.
    """
    if not IS_WINDOWS or user32 is None:
        return True
    ok = bool(user32.SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2))
    if ok:
        return True
    # ERROR_ACCESS_DENIED (5) means DPI awareness was already locked in for this process.
    err = ctypes.get_last_error()
    return err in (0, 5)


def query_virtual_desktop() -> VirtualDesktopInfo:
    if not IS_WINDOWS or user32 is None:
        return VirtualDesktopInfo(left=0, top=0, width=1920, height=1080)
    left = int(user32.GetSystemMetrics(SM_XVIRTUALSCREEN))
    top = int(user32.GetSystemMetrics(SM_YVIRTUALSCREEN))
    width = max(1, int(user32.GetSystemMetrics(SM_CXVIRTUALSCREEN)))
    height = max(1, int(user32.GetSystemMetrics(SM_CYVIRTUALSCREEN)))
    return VirtualDesktopInfo(left=left, top=top, width=width, height=height)


def query_monitors() -> list[MonitorInfo]:
    if not IS_WINDOWS or user32 is None:
        return [
            MonitorInfo(
                index=0, left=0, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=True
            )
        ]

    collected: list[MonitorInfo] = []

    @MONITORENUMPROC
    def _enum_cb(hmonitor, _hdc, _rect, _lparam):
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            dpi_x = wintypes.UINT(96)
            dpi_y = wintypes.UINT(96)
            if shcore is not None:
                shcore.GetDpiForMonitor(
                    hmonitor, MDT_EFFECTIVE_DPI, ctypes.byref(dpi_x), ctypes.byref(dpi_y)
                )
            rc = info.rcMonitor
            collected.append(
                MonitorInfo(
                    index=len(collected),
                    left=int(rc.left),
                    top=int(rc.top),
                    width=max(1, int(rc.right - rc.left)),
                    height=max(1, int(rc.bottom - rc.top)),
                    dpi_x=int(dpi_x.value) or 96,
                    dpi_y=int(dpi_y.value) or 96,
                    is_primary=bool(info.dwFlags & MONITORINFOF_PRIMARY),
                )
            )
        return True

    user32.EnumDisplayMonitors(None, None, _enum_cb, 0)
    collected.sort(key=lambda m: (not m.is_primary, m.left, m.top))
    for i, m in enumerate(collected):
        m.index = i

    if not collected:
        vd = query_virtual_desktop()
        collected.append(
            MonitorInfo(
                index=0,
                left=vd.left,
                top=vd.top,
                width=vd.width,
                height=vd.height,
                dpi_x=96,
                dpi_y=96,
                is_primary=True,
            )
        )
    return collected


def query_monitors_detailed() -> list[dict]:
    """Returns all connected monitors including taskbar-free `work_area` (`rcWork`), physical bounds & DPI."""
    if not IS_WINDOWS or user32 is None:
        return [
            {
                "index": 0,
                "left": 0,
                "top": 0,
                "width": 1920,
                "height": 1080,
                "work_area": [0, 0, 1920, 1040],
                "dpi_x": 96,
                "dpi_y": 96,
                "is_primary": True,
            }
        ]

    collected: list[dict] = []

    @MONITORENUMPROC
    def _enum_cb(hmonitor, _hdc, _rect, _lparam):
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if user32.GetMonitorInfoW(hmonitor, ctypes.byref(info)):
            dpi_x = wintypes.UINT(96)
            dpi_y = wintypes.UINT(96)
            if shcore is not None:
                shcore.GetDpiForMonitor(
                    hmonitor, MDT_EFFECTIVE_DPI, ctypes.byref(dpi_x), ctypes.byref(dpi_y)
                )
            rc = info.rcMonitor
            wk = info.rcWork
            collected.append(
                {
                    "index": len(collected),
                    "left": int(rc.left),
                    "top": int(rc.top),
                    "width": max(1, int(rc.right - rc.left)),
                    "height": max(1, int(rc.bottom - rc.top)),
                    "work_area": [
                        int(wk.left),
                        int(wk.top),
                        max(1, int(wk.right - wk.left)),
                        max(1, int(wk.bottom - wk.top)),
                    ],
                    "dpi_x": int(dpi_x.value) or 96,
                    "dpi_y": int(dpi_y.value) or 96,
                    "is_primary": bool(info.dwFlags & MONITORINFOF_PRIMARY),
                }
            )
        return True

    user32.EnumDisplayMonitors(None, None, _enum_cb, 0)
    collected.sort(key=lambda m: (not m["is_primary"], m["left"], m["top"]))
    for i, m in enumerate(collected):
        m["index"] = i

    if not collected:
        vd = query_virtual_desktop()
        collected.append(
            {
                "index": 0,
                "left": vd.left,
                "top": vd.top,
                "width": vd.width,
                "height": vd.height,
                "work_area": [vd.left, vd.top, vd.width, vd.height],
                "dpi_x": 96,
                "dpi_y": 96,
                "is_primary": True,
            }
        )
    return collected


def norm_to_physical(x_norm: int, y_norm: int, monitor: MonitorInfo) -> tuple[int, int]:
    xn = 0 if x_norm < 0 else (1000 if x_norm > 1000 else x_norm)
    yn = 0 if y_norm < 0 else (1000 if y_norm > 1000 else y_norm)
    mw = monitor.width - 1
    mh = monitor.height - 1
    px_x = monitor.left + (round((xn / 1000.0) * mw) if mw > 0 else 0)
    px_y = monitor.top + (round((yn / 1000.0) * mh) if mh > 0 else 0)
    return (px_x, px_y)


def physical_to_norm(px_x: int, px_y: int, monitor: MonitorInfo) -> tuple[int, int]:
    mw = monitor.width - 1
    mh = monitor.height - 1
    if mw > 0:
        rx = px_x - monitor.left
        if rx <= 0:
            xn = 0
        elif rx >= mw:
            xn = 1000
        else:
            xn = round((rx / mw) * 1000.0)
            if xn < 0:
                xn = 0
            elif xn > 1000:
                xn = 1000
    else:
        xn = 0
    if mh > 0:
        ry = px_y - monitor.top
        if ry <= 0:
            yn = 0
        elif ry >= mh:
            yn = 1000
        else:
            yn = round((ry / mh) * 1000.0)
            if yn < 0:
                yn = 0
            elif yn > 1000:
                yn = 1000
    else:
        yn = 0
    return (xn, yn)


def physical_to_virtual_absolute(
    px_x: int, px_y: int, vdesk: VirtualDesktopInfo
) -> tuple[int, int]:
    vw = vdesk.width - 1
    vh = vdesk.height - 1
    if vw > 0:
        rx = px_x - vdesk.left
        if rx <= 0:
            abs_x = 0
        elif rx >= vw:
            abs_x = 65535
        else:
            abs_x = round((rx * 65535.0) / vw)
            if abs_x < 0:
                abs_x = 0
            elif abs_x > 65535:
                abs_x = 65535
    else:
        abs_x = 0
    if vh > 0:
        ry = px_y - vdesk.top
        if ry <= 0:
            abs_y = 0
        elif ry >= vh:
            abs_y = 65535
        else:
            abs_y = round((ry * 65535.0) / vh)
            if abs_y < 0:
                abs_y = 0
            elif abs_y > 65535:
                abs_y = 65535
    else:
        abs_y = 0
    return (abs_x, abs_y)


def norm_box_to_monitor_local_px(
    box_norm: tuple[int, int, int, int], monitor: MonitorInfo
) -> tuple[int, int, int, int]:
    bx0, by0, bx1, by1 = box_norm
    if bx0 <= bx1:
        x1_n, x2_n = bx0, bx1
    else:
        x1_n, x2_n = bx1, bx0
    if by0 <= by1:
        y1_n, y2_n = by0, by1
    else:
        y1_n, y2_n = by1, by0

    if x1_n < 0:
        x1_n = 0
    elif x1_n > 1000:
        x1_n = 1000
    if y1_n < 0:
        y1_n = 0
    elif y1_n > 1000:
        y1_n = 1000
    if x2_n < 0:
        x2_n = 0
    elif x2_n > 1000:
        x2_n = 1000
    if y2_n < 0:
        y2_n = 0
    elif y2_n > 1000:
        y2_n = 1000

    w = monitor.width if monitor.width > 1 else 1
    h = monitor.height if monitor.height > 1 else 1

    x1 = int((x1_n / 1000.0) * w)
    if x1 >= w:
        x1 = w - 1
    y1 = int((y1_n / 1000.0) * h)
    if y1 >= h:
        y1 = h - 1
    x2 = int((x2_n / 1000.0) * w + 0.999999)
    if x2 > w:
        x2 = w
    if x2 <= x1:
        x2 = x1 + 1
    y2 = int((y2_n / 1000.0) * h + 0.999999)
    if y2 > h:
        y2 = h
    if y2 <= y1:
        y2 = y1 + 1
    return (x1, y1, x2, y2)

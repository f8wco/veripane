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
    xn = max(0, min(1000, x_norm)) / NORM_MAX
    yn = max(0, min(1000, y_norm)) / NORM_MAX
    px_x = monitor.left + int(round(xn * max(0, monitor.width - 1)))
    px_y = monitor.top + int(round(yn * max(0, monitor.height - 1)))
    return (px_x, px_y)


def physical_to_norm(px_x: int, px_y: int, monitor: MonitorInfo) -> tuple[int, int]:
    rel_x = max(0, min(max(0, monitor.width - 1), px_x - monitor.left))
    rel_y = max(0, min(max(0, monitor.height - 1), px_y - monitor.top))
    denom_x = max(1, monitor.width - 1)
    denom_y = max(1, monitor.height - 1)
    xn = max(0, min(1000, int(round((rel_x / denom_x) * NORM_MAX))))
    yn = max(0, min(1000, int(round((rel_y / denom_y) * NORM_MAX))))
    return (xn, yn)


def physical_to_virtual_absolute(
    px_x: int, px_y: int, vdesk: VirtualDesktopInfo
) -> tuple[int, int]:
    rel_x = max(0, min(max(0, vdesk.width - 1), px_x - vdesk.left))
    rel_y = max(0, min(max(0, vdesk.height - 1), px_y - vdesk.top))
    denom_x = max(1, vdesk.width - 1)
    denom_y = max(1, vdesk.height - 1)
    abs_x = max(0, min(65535, int(round((rel_x * WIN32_ABS_MAX) / denom_x))))
    abs_y = max(0, min(65535, int(round((rel_y * WIN32_ABS_MAX) / denom_y))))
    return (abs_x, abs_y)


def norm_box_to_monitor_local_px(
    box_norm: tuple[int, int, int, int], monitor: MonitorInfo
) -> tuple[int, int, int, int]:
    x1_n = min(box_norm[0], box_norm[2])
    y1_n = min(box_norm[1], box_norm[3])
    x2_n = max(box_norm[0], box_norm[2])
    y2_n = max(box_norm[1], box_norm[3])
    x1_n, y1_n = max(0, min(1000, x1_n)), max(0, min(1000, y1_n))
    x2_n, y2_n = max(0, min(1000, x2_n)), max(0, min(1000, y2_n))

    w = max(1, monitor.width)
    h = max(1, monitor.height)

    x1 = min(w - 1, int((x1_n / NORM_MAX) * w))
    y1 = min(h - 1, int((y1_n / NORM_MAX) * h))
    x2 = max(x1 + 1, min(w, int((x2_n / NORM_MAX) * w + 0.999999)))
    y2 = max(y1 + 1, min(h, int((y2_n / NORM_MAX) * h + 0.999999)))
    return (x1, y1, x2, y2)

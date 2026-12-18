from __future__ import annotations

import ctypes
import logging
import threading

import numpy as np

try:
    from PIL import Image, ImageDraw  # type: ignore

    _HAS_PIL = True
except Exception:
    Image = None  # type: ignore
    ImageDraw = None  # type: ignore
    _HAS_PIL = False

from veripane_core_py.protocol import MonitorInfo, OverlayState
from veripane_core_py.win32_types import (
    AC_SRC_ALPHA,
    AC_SRC_OVER,
    BI_RGB,
    BITMAPINFO,
    BLENDFUNCTION,
    DIB_RGB_COLORS,
    IS_WINDOWS,
    MSG,
    POINT,
    SIZE,
    SW_HIDE,
    SW_SHOWNOACTIVATE,
    ULW_ALPHA,
    WDA_EXCLUDEFROMCAPTURE,
    WM_APP,
    WM_CLOSE,
    WM_DESTROY,
    WNDCLASSW,
    WNDPROC,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST,
    WS_EX_TRANSPARENT,
    WS_POPUP,
    gdi32,
    kernel32,
    user32,
)

logger = logging.getLogger(__name__)
WM_APP_REDRAW = WM_APP + 101


def parse_hex_color(hex_str: str) -> tuple[int, int, int]:
    s = hex_str.strip().lstrip("#")
    if len(s) == 6:
        try:
            return (int(s[0:2], 16), int(s[2:4], 16), int(s[4:6], 16))
        except ValueError:
            pass
    return (0, 212, 255)


def _np_fill_rect(
    rgba: np.ndarray, x1: int, y1: int, x2: int, y2: int, color: tuple[int, int, int, int]
) -> None:
    h, w, _ = rgba.shape
    lx = max(0, min(w, int(min(x1, x2))))
    rx = max(0, min(w, int(max(x1, x2))))
    ty = max(0, min(h, int(min(y1, y2))))
    by = max(0, min(h, int(max(y1, y2))))
    if rx > lx and by > ty:
        rgba[ty:by, lx:rx] = color


def _np_outline_rect(
    rgba: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, int, int, int],
    width: int = 3,
) -> None:
    t = max(1, int(width))
    _np_fill_rect(rgba, x1, y1, x2, y1 + t, color)
    _np_fill_rect(rgba, x1, max(y1, y2 - t), x2, y2, color)
    _np_fill_rect(rgba, x1, y1, x1 + t, y2, color)
    _np_fill_rect(rgba, max(x1, x2 - t), y1, x2, y2, color)


def _np_ellipse(
    rgba: np.ndarray,
    cx: int,
    cy: int,
    rad: int,
    color: tuple[int, int, int, int],
    *,
    fill: bool = False,
    width: int = 3,
) -> None:
    h, w, _ = rgba.shape
    r = max(1, int(rad))
    lx, rx = max(0, cx - r - 1), min(w, cx + r + 2)
    ty, by = max(0, cy - r - 1), min(h, cy + r + 2)
    if rx <= lx or by <= ty:
        return
    yy, xx = np.ogrid[ty:by, lx:rx]
    dist2 = (xx - cx) ** 2 + (yy - cy) ** 2
    if fill:
        mask = dist2 <= r * r
    else:
        inner = max(0, r - max(1, width))
        mask = (dist2 <= r * r) & (dist2 >= inner * inner)
    rgba[ty:by, lx:rx][mask] = color


def render_overlay_premultiplied_bgra(state: OverlayState, width: int, height: int) -> bytes:
    """Renders transparent VeriPane annotations into a premultiplied BGRA byte buffer."""
    w = max(1, width)
    h = max(1, height)
    if not state.visible:
        return bytes(w * h * 4)

    mode_colors = {
        "control": (0, 212, 255),
        "guide": (52, 199, 89),
        "confirm": (255, 159, 10),
        "paused": (255, 59, 48),
    }
    border_rgb = mode_colors.get(state.mode, (0, 212, 255))

    if _HAS_PIL:
        img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        draw = ImageDraw.Draw(img, "RGBA")

        # 1. Subtle screen-edge status glow
        draw.rectangle([0, 0, w - 1, h - 1], outline=(*border_rgb, 210), width=4)
        if w > 12 and h > 12:
            draw.rectangle([4, 4, w - 5, h - 5], outline=(*border_rgb, 75), width=3)

        # 2. Target annotations (box / circle / target reticle)
        for ann in state.annotations:
            rgb = parse_hex_color(ann.color)
            x1 = int((max(0, min(1000, ann.box_norm[0])) / 1000.0) * w)
            y1 = int((max(0, min(1000, ann.box_norm[1])) / 1000.0) * h)
            x2 = int((max(0, min(1000, ann.box_norm[2])) / 1000.0) * w)
            y2 = int((max(0, min(1000, ann.box_norm[3])) / 1000.0) * h)
            lx, rx = min(x1, x2), max(x1, x2, min(x1, x2) + 8)
            ty, by = min(y1, y2), max(y1, y2, min(y1, y2) + 8)

            if ann.kind == "box":
                draw.rectangle([lx, ty, rx, by], fill=(*rgb, 36), outline=(*rgb, 235), width=3)
            elif ann.kind == "circle":
                cx, cy = (lx + rx) // 2, (ty + by) // 2
                rad = max(16, max(rx - lx, by - ty) // 2)
                draw.ellipse([cx - rad, cy - rad, cx + rad, cy + rad], outline=(*rgb, 235), width=4)
            else:
                cx, cy = (lx + rx) // 2, (ty + by) // 2
                draw.ellipse([cx - 18, cy - 18, cx + 18, cy + 18], outline=(*rgb, 240), width=3)
                draw.ellipse([cx - 5, cy - 5, cx + 5, cy + 5], fill=(*rgb, 255))

            if ann.label:
                tag_y = max(4, ty - 22)
                tag_w = min(w - lx, max(60, len(ann.label) * 9 + 14))
                draw.rounded_rectangle(
                    [lx, tag_y, lx + tag_w, tag_y + 20], radius=6, fill=(18, 22, 28, 215)
                )
                draw.text((lx + 7, tag_y + 4), ann.label[:40], fill=(245, 248, 252, 255))

        # 3. Top-center VeriPane floating status pill
        if state.status_text:
            pill_w = min(w - 20, max(280, min(560, w // 3)))
            pill_h = min(h, 42)
            px1 = (w - pill_w) // 2
            py1 = 16
            draw.rounded_rectangle(
                [px1, py1, px1 + pill_w, py1 + pill_h],
                radius=18,
                fill=(18, 22, 28, 220),
                outline=(*border_rgb, 225),
                width=2,
            )
            draw.ellipse(
                [px1 + 14, py1 + pill_h // 2 - 6, px1 + 26, py1 + pill_h // 2 + 6],
                fill=(*border_rgb, 255),
            )
            draw.text((px1 + 36, py1 + 14), state.status_text[:72], fill=(245, 248, 252, 255))

        # 4. Bottom-center high-risk confirmation countdown bar
        if state.countdown is not None:
            cd = state.countdown
            bar_w = min(w - 20, max(360, min(680, w // 2)))
            bar_h = min(h, 70)
            bx1 = (w - bar_w) // 2
            by1 = max(0, h - bar_h - 48)
            draw.rounded_rectangle(
                [bx1, by1, bx1 + bar_w, by1 + bar_h],
                radius=12,
                fill=(26, 18, 18, 232),
                outline=(255, 159, 10, 245),
                width=2,
            )
            draw.text((bx1 + 14, by1 + 10), cd.title[:60], fill=(255, 200, 120, 255))
            draw.text((bx1 + 14, by1 + 28), cd.detail[:80], fill=(235, 235, 240, 245))
            ratio = max(0.0, min(1.0, cd.remaining_ms / cd.total_ms)) if cd.total_ms > 0 else 0.0
            prog_w = int((bar_w - 20) * ratio)
            if prog_w > 0:
                draw.rounded_rectangle(
                    [bx1 + 10, by1 + bar_h - 16, bx1 + 10 + prog_w, by1 + bar_h - 6],
                    radius=4,
                    fill=(255, 159, 10, 245),
                )

        rgba = np.asarray(img, dtype=np.uint16)
    else:
        # Pure-numpy SAC-safe fallback renderer (zero Pillow dependency)
        rgba_u8 = np.zeros((h, w, 4), dtype=np.uint8)
        _np_outline_rect(rgba_u8, 0, 0, w, h, (*border_rgb, 210), width=4)
        if w > 12 and h > 12:
            _np_outline_rect(rgba_u8, 4, 4, w - 4, h - 4, (*border_rgb, 75), width=3)

        for ann in state.annotations:
            rgb = parse_hex_color(ann.color)
            x1 = int((max(0, min(1000, ann.box_norm[0])) / 1000.0) * w)
            y1 = int((max(0, min(1000, ann.box_norm[1])) / 1000.0) * h)
            x2 = int((max(0, min(1000, ann.box_norm[2])) / 1000.0) * w)
            y2 = int((max(0, min(1000, ann.box_norm[3])) / 1000.0) * h)
            lx, rx = min(x1, x2), max(x1, x2, min(x1, x2) + 8)
            ty, by = min(y1, y2), max(y1, y2, min(y1, y2) + 8)
            if ann.kind == "box":
                _np_fill_rect(rgba_u8, lx, ty, rx, by, (*rgb, 36))
                _np_outline_rect(rgba_u8, lx, ty, rx, by, (*rgb, 235), width=3)
            elif ann.kind == "circle":
                cx, cy = (lx + rx) // 2, (ty + by) // 2
                rad = max(16, max(rx - lx, by - ty) // 2)
                _np_ellipse(rgba_u8, cx, cy, rad, (*rgb, 235), fill=False, width=4)
            else:
                cx, cy = (lx + rx) // 2, (ty + by) // 2
                _np_ellipse(rgba_u8, cx, cy, 18, (*rgb, 240), fill=False, width=3)
                _np_ellipse(rgba_u8, cx, cy, 5, (*rgb, 255), fill=True)

        if state.status_text:
            pill_w = min(w - 20, max(280, min(560, w // 3)))
            pill_h = min(h, 42)
            px1 = (w - pill_w) // 2
            py1 = 16
            _np_fill_rect(rgba_u8, px1, py1, px1 + pill_w, py1 + pill_h, (18, 22, 28, 220))
            _np_outline_rect(rgba_u8, px1, py1, px1 + pill_w, py1 + pill_h, (*border_rgb, 225), width=2)
            _np_ellipse(rgba_u8, px1 + 20, py1 + pill_h // 2, 6, (*border_rgb, 255), fill=True)

        if state.countdown is not None:
            cd = state.countdown
            bar_w = min(w - 20, max(360, min(680, w // 2)))
            bar_h = min(h, 70)
            bx1 = (w - bar_w) // 2
            by1 = max(0, h - bar_h - 48)
            _np_fill_rect(rgba_u8, bx1, by1, bx1 + bar_w, by1 + bar_h, (26, 18, 18, 232))
            _np_outline_rect(rgba_u8, bx1, by1, bx1 + bar_w, by1 + bar_h, (255, 159, 10, 245), width=2)
            ratio = max(0.0, min(1.0, cd.remaining_ms / cd.total_ms)) if cd.total_ms > 0 else 0.0
            prog_w = int((bar_w - 20) * ratio)
            if prog_w > 0:
                _np_fill_rect(
                    rgba_u8, bx1 + 10, by1 + bar_h - 16, bx1 + 10 + prog_w, by1 + bar_h - 6, (255, 159, 10, 245)
                )

        rgba = rgba_u8.astype(np.uint16)

    # Convert RGBA -> premultiplied BGRA via fast numpy ops for UpdateLayeredWindow(ULW_ALPHA)
    alpha = rgba[:, :, 3:4]
    premul_rgb = (rgba[:, :, :3] * alpha) // 255
    bgra = np.empty((h, w, 4), dtype=np.uint8)
    bgra[:, :, 0] = premul_rgb[:, :, 2]  # B
    bgra[:, :, 1] = premul_rgb[:, :, 1]  # G
    bgra[:, :, 2] = premul_rgb[:, :, 0]  # R
    bgra[:, :, 3] = rgba[:, :, 3]        # A
    return bgra.tobytes()


class OverlayManager:
    """Click-through transparent topmost Win32 Overlay with WDA_EXCLUDEFROMCAPTURE."""

    def __init__(self, monitor: MonitorInfo | None = None) -> None:
        self._monitor = monitor
        self._lock = threading.Lock()
        self._state = OverlayState()
        self._hwnd: int | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self.exclude_from_capture_ok: bool = False
        self._wndproc_ref = None

    def start(self, wait_timeout_sec: float = 2.0) -> bool:
        if not IS_WINDOWS or self._monitor is None or user32 is None or kernel32 is None:
            return False
        if self._thread is not None and self._thread.is_alive():
            return self._hwnd is not None
        self._ready.clear()
        self._thread = threading.Thread(
            target=self._run_overlay_loop, name="veripane-overlay-py", daemon=True
        )
        self._thread.start()
        self._ready.wait(timeout=wait_timeout_sec)
        return self._hwnd is not None

    def update(self, new_state: OverlayState) -> None:
        with self._lock:
            self._state = new_state
            hwnd = self._hwnd
        if IS_WINDOWS and user32 is not None and hwnd:
            user32.PostMessageW(hwnd, WM_APP_REDRAW, 0, 0)

    def clear(self) -> None:
        self.update(OverlayState(visible=False))

    def current_state(self) -> OverlayState:
        with self._lock:
            return self._state.model_copy(deep=True)

    def shutdown(self) -> None:
        with self._lock:
            hwnd = self._hwnd
        if IS_WINDOWS and user32 is not None and hwnd:
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None
        self._hwnd = None

    def _run_overlay_loop(self) -> None:
        assert user32 is not None and kernel32 is not None and gdi32 is not None
        assert self._monitor is not None
        mon = self._monitor

        @WNDPROC
        def wnd_proc(hwnd, msg, wparam, lparam):
            if msg == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc_ref = wnd_proc
        hinstance = kernel32.GetModuleHandleW(None)
        class_name = f"VeriPanePyOverlay_{threading.get_ident()}"

        wc = WNDCLASSW()
        wc.lpfnWndProc = wnd_proc
        wc.hInstance = hinstance
        wc.lpszClassName = class_name
        user32.RegisterClassW(ctypes.byref(wc))

        ex_style = (
            WS_EX_LAYERED
            | WS_EX_TRANSPARENT
            | WS_EX_TOPMOST
            | WS_EX_NOACTIVATE
            | WS_EX_TOOLWINDOW
        )
        hwnd = user32.CreateWindowExW(
            ex_style,
            class_name,
            "VeriPane Overlay",
            WS_POPUP,
            mon.left,
            mon.top,
            mon.width,
            mon.height,
            None,
            None,
            hinstance,
            None,
        )
        if not hwnd:
            logger.warning("CreateWindowExW failed for overlay (err=%s)", ctypes.get_last_error())
            self._ready.set()
            return

        # Anti-self-loop protection: exclude overlay from capture streams!
        self.exclude_from_capture_ok = bool(
            user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
        )
        logger.info(
            "Overlay window ready (hwnd=%#x, WDA_EXCLUDEFROMCAPTURE=%s)",
            hwnd,
            self.exclude_from_capture_ok,
        )
        with self._lock:
            self._hwnd = int(hwnd)
        self._ready.set()

        msg = MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            if msg.message == WM_APP_REDRAW:
                self._commit_surface(hwnd, mon, self.current_state())
            else:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))

        with self._lock:
            self._hwnd = None

    def _commit_surface(self, hwnd: int, mon: MonitorInfo, state: OverlayState) -> None:
        assert user32 is not None and gdi32 is not None
        if not state.visible:
            user32.ShowWindow(hwnd, SW_HIDE)
            return

        w = max(1, mon.width)
        h = max(1, mon.height)
        bgra_bytes = render_overlay_premultiplied_bgra(state, w, h)

        hdc_screen = user32.GetDC(None)
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(bmi.bmiHeader)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = -h  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        bits_ptr = ctypes.c_void_p()
        hbm = gdi32.CreateDIBSection(
            hdc_screen, ctypes.byref(bmi), DIB_RGB_COLORS, ctypes.byref(bits_ptr), None, 0
        )
        if not hbm:
            gdi32.DeleteDC(hdc_mem)
            user32.ReleaseDC(None, hdc_screen)
            return

        try:
            if bits_ptr.value:
                ctypes.memmove(bits_ptr.value, bgra_bytes, len(bgra_bytes))
            old = gdi32.SelectObject(hdc_mem, hbm)
            try:
                pt_dst = POINT(mon.left, mon.top)
                sz = SIZE(w, h)
                pt_src = POINT(0, 0)
                blend = BLENDFUNCTION(AC_SRC_OVER, 0, 255, AC_SRC_ALPHA)
                user32.ShowWindow(hwnd, SW_SHOWNOACTIVATE)
                user32.UpdateLayeredWindow(
                    hwnd,
                    hdc_screen,
                    ctypes.byref(pt_dst),
                    ctypes.byref(sz),
                    hdc_mem,
                    ctypes.byref(pt_src),
                    0,
                    ctypes.byref(blend),
                    ULW_ALPHA,
                )
            finally:
                gdi32.SelectObject(hdc_mem, old)
        finally:
            gdi32.DeleteObject(hbm)
            gdi32.DeleteDC(hdc_mem)
            user32.ReleaseDC(None, hdc_screen)

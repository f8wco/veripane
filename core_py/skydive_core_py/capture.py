from __future__ import annotations

import base64
import ctypes
import threading
import time
from dataclasses import dataclass
from typing import Any

import numpy as np

from skydive_core_py.dpi import norm_box_to_monitor_local_px
from skydive_core_py.image_codec import (
    as_rgb_array,
    encode_jpeg_rgb,
    encode_png_rgb,
    resize_rgb,
)
from skydive_core_py.protocol import MonitorInfo
from skydive_core_py.safety import now_epoch_ms
from skydive_core_py.win32_types import (
    BI_RGB,
    BITMAPINFO,
    DIB_RGB_COLORS,
    IS_WINDOWS,
    SRCCOPY,
    gdi32,
    user32,
)


@dataclass(frozen=True)
class CachedFrame:
    frame_id: int
    timestamp_ms: int
    backend: str
    image: Any  # Full-resolution RGB np.ndarray (HxWx3 uint8) or PIL Image


@dataclass(frozen=True)
class CapturedFramePacket:
    frame_id: int
    timestamp_ms: int
    backend: str
    physical_width: int
    physical_height: int
    encoded_width: int
    encoded_height: int
    mime_type: str
    dirty_rect_count: int
    dirty_ratio: float
    capture_latency_ms: float
    image_base64: str


def compute_sampled_diff_ratio(
    prev_rgb: np.ndarray, curr_rgb: np.ndarray, stride: int = 8, channel_tol: int = 6
) -> float:
    """Fast vectorized numpy pixel-change ratio for static-screen silence."""
    if prev_rgb.shape != curr_rgb.shape or curr_rgb.size == 0:
        return 1.0
    p = prev_rgb[::stride, ::stride, :].astype(np.int16)
    c = curr_rgb[::stride, ::stride, :].astype(np.int16)
    diff = np.abs(p - c)
    changed = np.any(diff > channel_tol, axis=2)
    return float(np.mean(changed))


def encode_stream_jpeg(img: Any, scale_width: int, quality: int) -> tuple[int, int, str]:
    arr = as_rgb_array(img)
    h, w, _ = arr.shape
    if scale_width > 0 and w > scale_width:
        new_h = max(1, int(round(h * (scale_width / w))))
        target = resize_rgb(arr, scale_width, new_h)
    else:
        target = arr
    eh, ew, _ = target.shape
    jpg = encode_jpeg_rgb(target, quality=max(10, min(100, quality)))
    return (ew, eh, base64.b64encode(jpg).decode("ascii"))


def encode_highres_crop_png(
    cached: CachedFrame,
    monitor: MonitorInfo,
    box_norm: tuple[int, int, int, int],
) -> tuple[tuple[int, int, int, int], str]:
    arr = as_rgb_array(cached.image)
    ih, iw, _ = arr.shape
    x1, y1, x2, y2 = norm_box_to_monitor_local_px(box_norm, monitor)
    sx1 = min(x1, max(0, iw - 1))
    sy1 = min(y1, max(0, ih - 1))
    sx2 = max(sx1 + 1, min(x2, iw))
    sy2 = max(sy1 + 1, min(y2, ih))
    cropped = arr[sy1:sy2, sx1:sx2, :]
    png = encode_png_rgb(cropped)
    phys_box = (monitor.left + sx1, monitor.top + sy1, monitor.left + sx2, monitor.top + sy2)
    return (phys_box, base64.b64encode(png).decode("ascii"))


def capture_monitor_gdi(monitor: MonitorInfo) -> np.ndarray:
    """Captures physical monitor pixels directly via Win32 BitBlt + GetDIBits (pure ctypes + numpy)."""
    w = max(1, monitor.width)
    h = max(1, monitor.height)
    if not IS_WINDOWS or user32 is None or gdi32 is None:
        out = np.empty((h, w, 3), dtype=np.uint8)
        out[:] = (18, 22, 28)
        return out

    hdc_screen = user32.GetDC(None)
    if not hdc_screen:
        raise RuntimeError("GetDC(None) failed")

    hdc_mem = None
    hbm = None
    old_obj = None
    try:
        hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
        hbm = gdi32.CreateCompatibleBitmap(hdc_screen, w, h)
        old_obj = gdi32.SelectObject(hdc_mem, hbm)

        if not gdi32.BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, monitor.left, monitor.top, SRCCOPY):
            raise RuntimeError(f"BitBlt failed (err={ctypes.get_last_error()})")

        bmi = BITMAPINFO()
        bmi.bmiHeader.biSize = ctypes.sizeof(bmi.bmiHeader)
        bmi.bmiHeader.biWidth = w
        bmi.bmiHeader.biHeight = -h  # top-down DIB
        bmi.bmiHeader.biPlanes = 1
        bmi.bmiHeader.biBitCount = 32
        bmi.bmiHeader.biCompression = BI_RGB

        raw = ctypes.create_string_buffer(w * h * 4)
        lines = gdi32.GetDIBits(hdc_mem, hbm, 0, h, raw, ctypes.byref(bmi), DIB_RGB_COLORS)
        if lines == 0:
            raise RuntimeError(f"GetDIBits failed (err={ctypes.get_last_error()})")

        # Convert BGRA buffer -> RGB uint8 numpy array directly (zero Pillow dependency!)
        bgra = np.frombuffer(raw.raw, dtype=np.uint8).reshape((h, w, 4))
        return np.ascontiguousarray(bgra[:, :, [2, 1, 0]])
    finally:
        if hdc_mem and old_obj:
            gdi32.SelectObject(hdc_mem, old_obj)
        if hbm:
            gdi32.DeleteObject(hbm)
        if hdc_mem:
            gdi32.DeleteDC(hdc_mem)
        user32.ReleaseDC(None, hdc_screen)


class FrameStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._latest: CachedFrame | None = None

    def update(self, frame: CachedFrame) -> None:
        with self._lock:
            self._latest = frame

    def latest(self) -> CachedFrame | None:
        with self._lock:
            return self._latest


class ScreenCapturer:
    """Incremental screen capturer with static-screen silence and full-res ROI cache."""

    def __init__(
        self,
        monitor: MonitorInfo,
        scale_width: int = 1280,
        jpeg_quality: int = 78,
        min_dirty_ratio: float = 0.002,
        store: FrameStore | None = None,
    ) -> None:
        self.monitor = monitor
        self.scale_width = scale_width
        self.jpeg_quality = jpeg_quality
        self.min_dirty_ratio = min_dirty_ratio
        self.store = store or FrameStore()
        self._frame_seq = 0
        self._prev_rgb: np.ndarray | None = None

    @property
    def backend_name(self) -> str:
        return "win32_gdi_ctypes" if IS_WINDOWS else "mock"

    def capture_next(self, force: bool = False) -> CapturedFramePacket | None:
        t0 = time.perf_counter()
        img = capture_monitor_gdi(self.monitor)
        curr_np = np.asarray(img)

        if self._prev_rgb is None:
            dirty_ratio = 1.0
        else:
            dirty_ratio = compute_sampled_diff_ratio(self._prev_rgb, curr_np)

        if not force and dirty_ratio < self.min_dirty_ratio:
            return None

        self._prev_rgb = curr_np
        self._frame_seq += 1
        ew, eh, b64 = encode_stream_jpeg(img, self.scale_width, self.jpeg_quality)
        ts = now_epoch_ms()
        latency_ms = (time.perf_counter() - t0) * 1000.0

        self.store.update(
            CachedFrame(
                frame_id=self._frame_seq,
                timestamp_ms=ts,
                backend=self.backend_name,
                image=img,
            )
        )

        return CapturedFramePacket(
            frame_id=self._frame_seq,
            timestamp_ms=ts,
            backend=self.backend_name,
            physical_width=int(curr_np.shape[1]),
            physical_height=int(curr_np.shape[0]),
            encoded_width=ew,
            encoded_height=eh,
            mime_type="image/jpeg",
            dirty_rect_count=1 if dirty_ratio > 0 else 0,
            dirty_ratio=dirty_ratio,
            capture_latency_ms=round(latency_ms, 2),
            image_base64=b64,
        )

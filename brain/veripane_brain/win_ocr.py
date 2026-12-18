"""Smart-App-Control-safe offline Windows OCR (`Windows.Media.Ocr` WinRT).

Provides zero-API-key, zero-download, zero-unsigned-binary Chinese + English text grounding
with exact bounding boxes for zero-UIA surfaces (Canvas, WebGL, Games, Microsoft Store, PDFs,
Remote Desktop) via a lazy persistent Microsoft-signed `powershell.exe` WinRT worker running
100% in-memory (`InMemoryRandomAccessStream`, zero temporary files).
"""

from __future__ import annotations

import atexit
import base64
import ctypes
from ctypes import wintypes
import json
import logging
import re
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import numpy as np

from veripane_brain.image_codec import decode_image_base64_rgb, encode_png_rgb
from veripane_brain.protocol import MonitorInfo, UiaElementInfo

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == "win32"

# Collapse spaces inserted by WinRT zh-Hans-CN OCR between adjacent CJK ideographs
_CJK_SPACE_RX = re.compile(r"(?<=[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef])\s+(?=[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef])")
_MULTI_SPACE_RX = re.compile(r"\s+")

_WINRT_OCR_WORKER_PS = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function AwaitWinRT($op, $resultType) {
    $t = $asTaskGeneric.MakeGenericMethod($resultType).Invoke($null, @($op))
    $t.Wait()
    return $t.Result
}
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Globalization.Language, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.DataWriter, Windows.Foundation, ContentType = WindowsRuntime]

$langs = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag })
$eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $eng -and $langs.Count -gt 0) {
    $eng = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage([Windows.Globalization.Language]::new($langs[0]))
}
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
if ($null -eq $eng) {
    Write-Output (ConvertTo-Json -Compress @{ready=$false; langs=$langs; active_lang=''; error='No Windows.Media.Ocr language pack installed'})
    exit 0
}
Write-Output (ConvertTo-Json -Compress @{ready=$true; langs=$langs; active_lang=$eng.RecognizerLanguage.LanguageTag})

while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) { break }
    if ($line -eq '__EXIT__') { break }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $req = ConvertFrom-Json $line
        $bytes = [Convert]::FromBase64String($req.b64)
        $stream = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
        $writer = [Windows.Storage.Streams.DataWriter]::new($stream.GetOutputStreamAt(0))
        $writer.WriteBytes($bytes)
        $null = AwaitWinRT ($writer.StoreAsync()) ([uint32])
        $null = AwaitWinRT ($writer.FlushAsync()) ([bool])
        $writer.DetachStream() | Out-Null
        $writer.Dispose()
        $stream.Seek(0)

        $dec = AwaitWinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        $bmp = AwaitWinRT ($dec.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
        $ocr = AwaitWinRT ($eng.RecognizeAsync($bmp)) ([Windows.Media.Ocr.OcrResult])

        $linesOut = @()
        foreach ($ln in $ocr.Lines) {
            $wordsOut = @()
            foreach ($w in $ln.Words) {
                $r = $w.BoundingRect
                $wordsOut += @{
                    t = $w.Text
                    x = [int][math]::Round($r.X)
                    y = [int][math]::Round($r.Y)
                    w = [int][math]::Round($r.Width)
                    h = [int][math]::Round($r.Height)
                }
            }
            $linesOut += @{line = $ln.Text; words = $wordsOut}
        }
        $pw = [int]$dec.PixelWidth
        $ph = [int]$dec.PixelHeight
        $bmp.Dispose()
        $stream.Dispose()
        $sw.Stop()
        Write-Output (ConvertTo-Json -Compress -Depth 5 @{
            ok = $true
            width = $pw
            height = $ph
            ocr_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            lines = $linesOut
        })
    } catch {
        $sw.Stop()
        Write-Output (ConvertTo-Json -Compress @{
            ok = $false
            ocr_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 2)
            error = $_.Exception.Message
        })
    }
}
"""


@dataclass(frozen=True)
class OcrBox:
    text: str
    raw_text: str
    bbox_norm: tuple[int, int, int, int]
    bbox_px: tuple[int, int, int, int]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class OcrResult:
    ok: bool
    boxes: list[OcrBox] = field(default_factory=list)
    elapsed_ms: float = 0.0
    width: int = 0
    height: int = 0
    active_language: str = ""
    available_languages: list[str] = field(default_factory=list)
    error: str = ""


def normalize_ocr_text(text: str) -> str:
    """Normalizes WinRT OCR spacing (collapses inter-CJK gaps, preserves Latin word spaces)."""
    s = _MULTI_SPACE_RX.sub(" ", (text or "").strip())
    # Run twice for consecutive CJK pairs separated by single spaces
    s = _CJK_SPACE_RX.sub("", s)
    s = _CJK_SPACE_RX.sub("", s)
    return s.strip()


def cluster_ocr_lines_to_boxes(
    lines: list[dict[str, Any]],
    img_w: int,
    img_h: int,
    *,
    max_boxes: int = 80,
    region_offset_px: tuple[int, int] = (0, 0),
    norm_space_px: tuple[int, int] | None = None,
) -> list[OcrBox]:
    """Splits horizontal OCR lines at large inter-button gaps into clickable normalized `OcrBox`es.

    When OCR runs on a native-resolution foreground window crop, pass `region_offset_px=(dx, dy)`
    (relative to monitor origin) and `norm_space_px=(mon_w, mon_h)` so bounding boxes remap
    exactly into full-monitor `[0, 1000]` coordinates!
    """
    if img_w <= 0 or img_h <= 0 or not lines:
        return []

    off_x, off_y = region_offset_px
    norm_w, norm_h = norm_space_px if norm_space_px else (img_w, img_h)
    if norm_w <= 0 or norm_h <= 0:
        return []

    boxes: list[OcrBox] = []
    for ln in lines:
        words = ln.get("words") or []
        if not words:
            continue
        # Ensure left-to-right order
        words_sorted = sorted(words, key=lambda w: int(w.get("x", 0)))
        clusters: list[list[dict[str, Any]]] = [[words_sorted[0]]]
        for w in words_sorted[1:]:
            prev = clusters[-1][-1]
            prev_r = int(prev.get("x", 0)) + max(1, int(prev.get("w", 1)))
            cur_x = int(w.get("x", 0))
            avg_h = max(10.0, (int(prev.get("h", 12)) + int(w.get("h", 12))) / 2.0)
            gap = cur_x - prev_r
            # Separate adjacent buttons/columns when horizontal gap is wide (> 1.8x glyph height)
            if gap > max(22.0, avg_h * 1.8):
                clusters.append([w])
            else:
                clusters[-1].append(w)

        for grp in clusters:
            raw_joined = " ".join(str(w.get("t", "")).strip() for w in grp if str(w.get("t", "")).strip())
            clean_text = normalize_ocr_text(raw_joined)
            if not clean_text:
                continue
            x1 = min(int(w.get("x", 0)) for w in grp)
            y1 = min(int(w.get("y", 0)) for w in grp)
            x2 = max(int(w.get("x", 0)) + max(1, int(w.get("w", 1))) for w in grp)
            y2 = max(int(w.get("y", 0)) + max(1, int(w.get("h", 1))) for w in grp)
            if (x2 - x1) < 4 or (y2 - y1) < 6:
                continue
            px1, py1, px2, py2 = off_x + x1, off_y + y1, off_x + x2, off_y + y2
            nx1 = max(0, min(1000, int(round(px1 * 1000.0 / norm_w))))
            ny1 = max(0, min(1000, int(round(py1 * 1000.0 / norm_h))))
            nx2 = max(nx1 + 1, min(1000, int(round(px2 * 1000.0 / norm_w))))
            ny2 = max(ny1 + 1, min(1000, int(round(py2 * 1000.0 / norm_h))))
            boxes.append(
                OcrBox(
                    text=clean_text,
                    raw_text=raw_joined,
                    bbox_norm=(nx1, ny1, nx2, ny2),
                    bbox_px=(px1, py1, px2, py2),
                )
            )
            if len(boxes) >= max_boxes:
                return boxes
    return boxes


class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wintypes.DWORD),
        ("biWidth", ctypes.c_long),
        ("biHeight", ctypes.c_long),
        ("biPlanes", wintypes.WORD),
        ("biBitCount", wintypes.WORD),
        ("biCompression", wintypes.DWORD),
        ("biSizeImage", wintypes.DWORD),
        ("biXPelsPerMeter", ctypes.c_long),
        ("biYPelsPerMeter", ctypes.c_long),
        ("biClrUsed", wintypes.DWORD),
        ("biClrImportant", wintypes.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", _BITMAPINFOHEADER), ("bmiColors", wintypes.DWORD * 3)]


_CAP_LOCK = threading.Lock()
_CAP_USER32: Any = None
_CAP_GDI32: Any = None


def _ensure_cap_dlls() -> tuple[Any, Any] | None:
    global _CAP_USER32, _CAP_GDI32
    if not IS_WINDOWS:
        return None
    if _CAP_USER32 is not None and _CAP_GDI32 is not None:
        return (_CAP_USER32, _CAP_GDI32)
    with _CAP_LOCK:
        if _CAP_USER32 is not None and _CAP_GDI32 is not None:
            return (_CAP_USER32, _CAP_GDI32)
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        g32 = ctypes.WinDLL("gdi32", use_last_error=True)
        u32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        u32.GetWindowRect.restype = wintypes.BOOL
        u32.GetDC.argtypes = [wintypes.HWND]
        u32.GetDC.restype = wintypes.HDC
        u32.ReleaseDC.argtypes = [wintypes.HWND, wintypes.HDC]
        u32.ReleaseDC.restype = ctypes.c_int

        g32.CreateCompatibleDC.argtypes = [wintypes.HDC]
        g32.CreateCompatibleDC.restype = wintypes.HDC
        g32.CreateCompatibleBitmap.argtypes = [wintypes.HDC, ctypes.c_int, ctypes.c_int]
        g32.CreateCompatibleBitmap.restype = wintypes.HBITMAP
        g32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        g32.SelectObject.restype = wintypes.HGDIOBJ
        g32.BitBlt.argtypes = [
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HDC,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.DWORD,
        ]
        g32.BitBlt.restype = wintypes.BOOL
        g32.GetDIBits.argtypes = [
            wintypes.HDC,
            wintypes.HBITMAP,
            wintypes.UINT,
            wintypes.UINT,
            ctypes.c_void_p,
            ctypes.POINTER(_BITMAPINFO),
            wintypes.UINT,
        ]
        g32.GetDIBits.restype = ctypes.c_int
        g32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        g32.DeleteObject.restype = wintypes.BOOL
        g32.DeleteDC.argtypes = [wintypes.HDC]
        g32.DeleteDC.restype = wintypes.BOOL

        _CAP_USER32 = u32
        _CAP_GDI32 = g32
        return (_CAP_USER32, _CAP_GDI32)


def extract_light_on_dark_cta_rgb(rgb: np.ndarray) -> np.ndarray | None:
    """Extracts bright text rendered on colored/dark CTA buttons into crisp black-on-white RGB.

    `Windows.Media.Ocr` chooses a single global polarity per page, so white text inside blue/red/dark
    buttons on a light-mode window is often missed. This pure-numpy pass isolates white ink
    surrounded by dark/saturated button backgrounds so Pass 2 reads colored CTA buttons cleanly.
    Returns `None` if no significant dark/colored UI regions exist (zero wasted OCR pass!).
    """
    if rgb.ndim != 3 or rgb.shape[2] < 3 or rgb.shape[0] < 24 or rgb.shape[1] < 24:
        return None
    r = rgb[:, :, 0].astype(np.int32)
    g = rgb[:, :, 1].astype(np.int32)
    b = rgb[:, :, 2].astype(np.int32)
    lum = (r * 77 + g * 150 + b * 29) >> 8
    sat = np.maximum(np.maximum(r, g), b) - np.minimum(np.minimum(r, g), b)

    is_dark_or_sat = (lum < 165) | (sat > 50)
    # Skip Pass 2 completely if <0.4% of window pixels are dark/saturated (pure plain document)
    if int(np.count_nonzero(is_dark_or_sat)) < max(200, int(is_dark_or_sat.size * 0.004)):
        return None

    is_bright = (r > 205) & (g > 205) & (b > 205)
    h, w = is_dark_or_sat.shape
    near_dark = np.zeros_like(is_dark_or_sat)
    for dy in (-10, 0, 10):
        for dx in (-10, 0, 10):
            y0s, y1s = max(0, dy), min(h, h + dy)
            x0s, x1s = max(0, dx), min(w, w + dx)
            y0d, y1d = max(0, -dy), min(h, h - dy)
            x0d, x1d = max(0, -dx), min(w, w - dx)
            near_dark[y0d:y1d, x0d:x1d] |= is_dark_or_sat[y0s:y1s, x0s:x1s]

    ink = is_bright & near_dark
    if int(np.count_nonzero(ink)) < 30:
        return None
    out = np.full((h, w, 3), 255, dtype=np.uint8)
    out[ink] = (0, 0, 0)
    return out


def _box_is_on_dark_or_colored_bg(rgb: np.ndarray, local_box: tuple[int, int, int, int]) -> bool:
    """Confirms a Pass-2 OCR box sits on an actual dark/colored button (rejects light-page halos)."""
    h, w, _ = rgb.shape
    x1 = max(0, min(w - 1, local_box[0]))
    y1 = max(0, min(h - 1, local_box[1]))
    x2 = max(x1 + 1, min(w, local_box[2]))
    y2 = max(y1 + 1, min(h, local_box[3]))
    patch = rgb[y1:y2, x1:x2]
    if patch.size == 0:
        return False
    r = patch[:, :, 0].astype(np.int32)
    g = patch[:, :, 1].astype(np.int32)
    b = patch[:, :, 2].astype(np.int32)
    lum = (r * 77 + g * 150 + b * 29) >> 8
    sat = np.maximum(np.maximum(r, g), b) - np.minimum(np.minimum(r, g), b)
    dark_or_sat_ratio = float(np.mean((lum < 170) | (sat > 45)))
    return dark_or_sat_ratio >= 0.35


def _merge_ocr_passes(
    primary: list[OcrBox],
    secondary: list[OcrBox],
    rgb: np.ndarray,
    offset_px: tuple[int, int],
    *,
    max_boxes: int = 80,
) -> list[OcrBox]:
    """Merges Pass-1 (normal) and Pass-2 (light-on-dark CTA) OCR boxes without duplicates or halos."""
    merged = list(primary)
    ox, oy = offset_px
    for b in secondary:
        if len(merged) >= max_boxes:
            break
        cx = (b.bbox_norm[0] + b.bbox_norm[2]) // 2
        cy = (b.bbox_norm[1] + b.bbox_norm[3]) // 2
        overlaps = any(
            (m.bbox_norm[0] - 4) <= cx <= (m.bbox_norm[2] + 4)
            and (m.bbox_norm[1] - 4) <= cy <= (m.bbox_norm[3] + 4)
            for m in merged
        )
        if overlaps:
            continue
        local_px = (b.bbox_px[0] - ox, b.bbox_px[1] - oy, b.bbox_px[2] - ox, b.bbox_px[3] - oy)
        if not _box_is_on_dark_or_colored_bg(rgb, local_px):
            continue
        merged.append(b)
    return merged


def capture_hwnd_native_rgb(
    hwnd: int, monitor: MonitorInfo | None
) -> tuple[np.ndarray, tuple[int, int], tuple[int, int]] | None:
    """Captures a foreground window at 100% native physical resolution as contiguous HxWx3 RGB."""
    if not IS_WINDOWS or not hwnd or monitor is None:
        return None
    dlls = _ensure_cap_dlls()
    if dlls is None:
        return None
    user32, gdi32 = dlls
    try:
        rc = wintypes.RECT()
        if not user32.GetWindowRect(wintypes.HWND(hwnd), ctypes.byref(rc)):
            return None
        ml, mt = int(monitor.left), int(monitor.top)
        mr, mb = ml + int(monitor.width), mt + int(monitor.height)
        cl = max(ml, int(rc.left))
        ct = max(mt, int(rc.top))
        cr = min(mr, int(rc.right))
        cb = min(mb, int(rc.bottom))
        w, h = cr - cl, cb - ct
        if w < 32 or h < 32 or w > 4096 or h > 2560:
            return None

        hdc_screen = user32.GetDC(None)
        if not hdc_screen:
            return None
        hdc_mem = None
        hbm = None
        old_obj = None
        try:
            hdc_mem = gdi32.CreateCompatibleDC(hdc_screen)
            hbm = gdi32.CreateCompatibleBitmap(hdc_screen, w, h)
            old_obj = gdi32.SelectObject(hdc_mem, hbm)
            if not gdi32.BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, cl, ct, 0x00CC0020):
                return None
            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = w
            bmi.bmiHeader.biHeight = -h
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0  # BI_RGB
            raw = ctypes.create_string_buffer(w * h * 4)
            if gdi32.GetDIBits(hdc_mem, hbm, 0, h, raw, ctypes.byref(bmi), 0) == 0:
                return None
            bgra = np.frombuffer(raw.raw, dtype=np.uint8).reshape((h, w, 4))
            rgb = np.ascontiguousarray(bgra[:, :, 2::-1])
            return (rgb, (cl - ml, ct - mt), (int(monitor.width), int(monitor.height)))
        finally:
            if hdc_mem and old_obj:
                gdi32.SelectObject(hdc_mem, old_obj)
            if hbm:
                gdi32.DeleteObject(hbm)
            if hdc_mem:
                gdi32.DeleteDC(hdc_mem)
            user32.ReleaseDC(None, hdc_screen)
    except Exception:
        return None


def capture_hwnd_native_png_base64(
    hwnd: int, monitor: MonitorInfo | None
) -> tuple[str, tuple[int, int], tuple[int, int]] | None:
    """Captures a foreground window at 100% native physical resolution (crisp text on 4K/Ultrawide).

    Returns `(png_b64, (offset_x_in_mon, offset_y_in_mon), (mon_w, mon_h))` or `None` if unavailable.
    """
    cap = capture_hwnd_native_rgb(hwnd, monitor)
    if cap is None:
        return None
    rgb, off, msz = cap
    return (base64.b64encode(encode_png_rgb(rgb)).decode("ascii"), off, msz)


def ocr_boxes_to_uia_elements(boxes: list[OcrBox]) -> list[UiaElementInfo]:
    """Converts OCR boxes into `UiaElementInfo` records for unified hybrid UIA+OCR SoM grounding."""
    return [
        UiaElementInfo(
            name=b.text,
            control_type="OcrText",
            automation_id="win_ocr",
            bbox_norm=b.bbox_norm,
            bbox_px=b.bbox_px,
            is_enabled=True,
        )
        for b in boxes
    ]


def is_windows_ocr_dll_present() -> bool:
    """Fast (<0.1ms) check whether Windows.Media.Ocr.dll exists on this Windows host."""
    if not IS_WINDOWS:
        return False
    return Path(r"C:\Windows\System32\Windows.Media.Ocr.dll").exists()


class WinOcrEngine:
    """Lazy persistent Microsoft-signed WinRT `Windows.Media.Ocr` worker (zero temp files, SAC-safe)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._ready = False
        self._active_lang = ""
        self._available_langs: list[str] = []
        self._init_error = ""
        atexit.register(self.close)

    def _ensure_worker_locked(self) -> bool:
        if not IS_WINDOWS:
            self._init_error = "Windows.Media.Ocr is only available on Windows 10/11"
            return False
        if self._proc is not None and self._proc.poll() is None and self._ready:
            return True
        self._close_locked()
        try:
            creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            self._proc = subprocess.Popen(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    _WINRT_OCR_WORKER_PS,
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
            )
            assert self._proc.stdout is not None
            ready_line = self._proc.stdout.readline()
            if not ready_line:
                self._init_error = "WinRT OCR worker exited before signaling readiness"
                self._close_locked()
                return False
            meta = json.loads(ready_line)
            self._ready = bool(meta.get("ready"))
            self._active_lang = str(meta.get("active_lang") or "")
            self._available_langs = list(meta.get("langs") or [])
            if not self._ready:
                self._init_error = str(meta.get("error") or "Windows.Media.Ocr not ready")
                self._close_locked()
                return False
            self._init_error = ""
            return True
        except Exception as exc:
            self._init_error = str(exc)
            self._close_locked()
            return False

    def recognize_base64(
        self,
        image_base64: str,
        *,
        max_boxes: int = 80,
        region_offset_px: tuple[int, int] = (0, 0),
        norm_space_px: tuple[int, int] | None = None,
    ) -> OcrResult:
        """Runs offline WinRT OCR directly on a base64 JPEG/PNG screenshot in memory."""
        t0 = time.perf_counter()
        if not image_base64:
            return OcrResult(ok=False, error="Empty image_base64")
        with self._lock:
            if not self._ensure_worker_locked():
                return OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=self._init_error or "Windows OCR unavailable",
                )
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            try:
                self._proc.stdin.write(json.dumps({"b64": image_base64}) + "\n")
                self._proc.stdin.flush()
                raw_resp = self._proc.stdout.readline()
                if not raw_resp:
                    self._close_locked()
                    return OcrResult(
                        ok=False,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        error="WinRT OCR worker closed unexpectedly",
                    )
                data = json.loads(raw_resp)
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                if not data.get("ok"):
                    return OcrResult(
                        ok=False,
                        elapsed_ms=elapsed,
                        active_language=self._active_lang,
                        available_languages=list(self._available_langs),
                        error=str(data.get("error") or "WinRT OCR failed"),
                    )
                w = int(data.get("width", 0))
                h = int(data.get("height", 0))
                boxes = cluster_ocr_lines_to_boxes(
                    data.get("lines") or [],
                    w,
                    h,
                    max_boxes=max_boxes,
                    region_offset_px=region_offset_px,
                    norm_space_px=norm_space_px,
                )
                return OcrResult(
                    ok=True,
                    boxes=boxes,
                    elapsed_ms=elapsed,
                    width=w,
                    height=h,
                    active_language=self._active_lang,
                    available_languages=list(self._available_langs),
                )
            except Exception as exc:
                self._close_locked()
                return OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=str(exc),
                )

    def recognize_window_or_frame(
        self,
        image_base64: str,
        *,
        hwnd: int = 0,
        monitor: MonitorInfo | None = None,
        max_boxes: int = 80,
        dual_polarity: bool = True,
    ) -> OcrResult:
        """Prefers 100% native-resolution foreground window crop + dual-polarity CTA pass.

        Pass 1 reads standard dark-on-light text; Pass 2 isolates light-on-dark/colored CTA
        buttons (e.g. white text on blue/red/dark surfaces) and merges verified non-overlapping boxes.
        """
        t0 = time.perf_counter()
        if hwnd and monitor is not None:
            cap = capture_hwnd_native_rgb(hwnd, monitor)
            if cap is not None:
                rgb, offset_px, mon_size = cap
                png_b64 = base64.b64encode(encode_png_rgb(rgb)).decode("ascii")
                r1 = self.recognize_base64(
                    png_b64,
                    max_boxes=max_boxes,
                    region_offset_px=offset_px,
                    norm_space_px=mon_size,
                )
                if not r1.ok or not dual_polarity:
                    return r1
                cta_rgb = extract_light_on_dark_cta_rgb(rgb)
                if cta_rgb is not None:
                    cta_b64 = base64.b64encode(encode_png_rgb(cta_rgb)).decode("ascii")
                    r2 = self.recognize_base64(
                        cta_b64,
                        max_boxes=max_boxes,
                        region_offset_px=offset_px,
                        norm_space_px=mon_size,
                    )
                    if r2.ok and r2.boxes:
                        r1.boxes = _merge_ocr_passes(
                            r1.boxes, r2.boxes, rgb, offset_px, max_boxes=max_boxes
                        )
                        r1.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return r1
        return self.recognize_base64(image_base64, max_boxes=max_boxes)

    def _close_locked(self) -> None:
        self._ready = False
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                if proc.stdin:
                    try:
                        proc.stdin.write("__EXIT__\n")
                        proc.stdin.flush()
                        proc.stdin.close()
                    except Exception:
                        pass
                try:
                    proc.wait(timeout=1.0)
                except Exception:
                    proc.terminate()
        except Exception:
            pass

    def close(self) -> None:
        with self._lock:
            self._close_locked()

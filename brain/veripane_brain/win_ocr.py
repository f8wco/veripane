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
import hashlib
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

from veripane_brain.image_codec import decode_image_base64_rgb, encode_jpeg_bgra, encode_png_rgb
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
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Globalization.Language, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Foundation, ContentType = WindowsRuntime]
$null = [Windows.Storage.Streams.DataWriter, Windows.Foundation, ContentType = WindowsRuntime]

# Pre-bind generic AsTask MethodInfo delegates ONCE at startup (eliminates per-frame reflection!)
$mTaskDec = $asTaskGeneric.MakeGenericMethod([Windows.Graphics.Imaging.BitmapDecoder])
$mTaskBmp = $asTaskGeneric.MakeGenericMethod([Windows.Graphics.Imaging.SoftwareBitmap])
$mTaskOcr = $asTaskGeneric.MakeGenericMethod([Windows.Media.Ocr.OcrResult])
$mTaskU32 = $asTaskGeneric.MakeGenericMethod([uint32])
$mTaskBool = $asTaskGeneric.MakeGenericMethod([bool])

# Check synchronous MemoryStream -> IRandomAccessStream bridge (avoids DataWriter StoreAsync/FlushAsync!)
$asRasMethod = [System.IO.WindowsRuntimeStreamExtensions].GetMethod('AsRandomAccessStream', [Type[]]@([System.IO.Stream]))
$escChars = [char[]]@('"', '\', "`r", "`n", "`t")

$langs = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag })
$eng0 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
$eng1 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
$eng2 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $eng0 -and $langs.Count -gt 0) {
    $langObj = [Windows.Globalization.Language]::new($langs[0])
    $eng0 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langObj)
    $eng1 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langObj)
    $eng2 = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langObj)
}
$engines = @($eng0, $eng1, $eng2)
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
if ($null -eq $eng0) {
    [Console]::Out.WriteLine((ConvertTo-Json -Compress @{ready=$false; langs=$langs; active_lang=''; error='No Windows.Media.Ocr language pack installed'}))
    exit 0
}
[Console]::Out.WriteLine((ConvertTo-Json -Compress @{ready=$true; langs=$langs; active_lang=$eng0.RecognizerLanguage.LanguageTag}))

$sb = [System.Text.StringBuilder]::new(16384)
while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line -or $line -eq '__EXIT__') { break }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $disposables = [System.Collections.Generic.List[object]]::new()
    try {
        if ($line.StartsWith('{')) {
            $req = ConvertFrom-Json $line
            $b64List = @([string]$req.b64)
            $isBatch = $false
        } else {
            $b64List = $line.Split('|')
            $isBatch = ($b64List.Count -gt 1)
        }
        $n = $b64List.Count
        $tasks = New-Object 'System.Threading.Tasks.Task[]' $n
        $widths = New-Object 'int[]' $n
        $heights = New-Object 'int[]' $n
        for ($i = 0; $i -lt $n; $i++) {
            $bytes = [Convert]::FromBase64String($b64List[$i])
            if ($null -ne $asRasMethod) {
                $ms = [System.IO.MemoryStream]::new($bytes, $false)
                $ras = $asRasMethod.Invoke($null, @($ms))
                $disposables.Add($ras)
                $disposables.Add($ms)
            } else {
                $ras = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
                $writer = [Windows.Storage.Streams.DataWriter]::new($ras.GetOutputStreamAt(0))
                $writer.WriteBytes($bytes)
                $t1 = $mTaskU32.Invoke($null, @($writer.StoreAsync())); $t1.Wait()
                $t2 = $mTaskBool.Invoke($null, @($writer.FlushAsync())); $t2.Wait()
                $null = $writer.DetachStream()
                $writer.Dispose()
                $ras.Seek(0)
                $disposables.Add($ras)
            }
            $tDec = $mTaskDec.Invoke($null, @([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($ras)))
            $tDec.Wait()
            $dec = $tDec.Result
            $tBmp = $mTaskBmp.Invoke($null, @($dec.GetSoftwareBitmapAsync()))
            $tBmp.Wait()
            $bmp = $tBmp.Result
            $disposables.Add($bmp)
            $eng = $engines[$i % $engines.Count]
            $tasks[$i] = $mTaskOcr.Invoke($null, @($eng.RecognizeAsync($bmp)))
            $widths[$i] = [int]$dec.PixelWidth
            $heights[$i] = [int]$dec.PixelHeight
        }
        [System.Threading.Tasks.Task]::WaitAll($tasks)

        $null = $sb.Clear()
        $sw.Stop()
        $msVal = [math]::Round($sw.Elapsed.TotalMilliseconds, 2).ToString([System.Globalization.CultureInfo]::InvariantCulture)
        if ($isBatch) {
            $null = $sb.Append('{"ok":true,"ocr_ms":').Append($msVal).Append(',"batch":[')
        } else {
            $null = $sb.Append('{"ok":true,"width":').Append($widths[0]).Append(',"height":').Append($heights[0]).Append(',"ocr_ms":').Append($msVal).Append(',"lines":')
        }
        for ($i = 0; $i -lt $n; $i++) {
            if ($isBatch) {
                if ($i -gt 0) { $null = $sb.Append(',') }
                $null = $sb.Append('{"width":').Append($widths[$i]).Append(',"height":').Append($heights[$i]).Append(',"lines":')
            }
            $null = $sb.Append('[')
            $firstLn = $true
            foreach ($ln in $tasks[$i].Result.Lines) {
                if (-not $firstLn) { $null = $sb.Append(',') }
                $firstLn = $false
                $lt = $ln.Text
                if ($lt.IndexOfAny($escChars) -ge 0) {
                    $lt = $lt.Replace('\','\\').Replace('"','\"').Replace("`r",'\r').Replace("`n",'\n').Replace("`t",'\t')
                }
                $null = $sb.Append('{"line":"').Append($lt).Append('","words":[')
                $firstW = $true
                foreach ($w in $ln.Words) {
                    if (-not $firstW) { $null = $sb.Append(',') }
                    $firstW = $false
                    $wt = $w.Text
                    if ($wt.IndexOfAny($escChars) -ge 0) {
                        $wt = $wt.Replace('\','\\').Replace('"','\"').Replace("`r",'\r').Replace("`n",'\n').Replace("`t",'\t')
                    }
                    $r = $w.BoundingRect
                    $null = $sb.Append('{"t":"').Append($wt).Append('","x":').Append([int][math]::Round($r.X)).Append(',"y":').Append([int][math]::Round($r.Y)).Append(',"w":').Append([int][math]::Round($r.Width)).Append(',"h":').Append([int][math]::Round($r.Height)).Append('}')
                }
                $null = $sb.Append(']}')
            }
            $null = $sb.Append(']')
            if ($isBatch) { $null = $sb.Append('}') }
        }
        if ($isBatch) { $null = $sb.Append(']}') } else { $null = $sb.Append('}') }
        [Console]::Out.WriteLine($sb.ToString())
    } catch {
        $sw.Stop()
        $null = $sb.Clear()
        $msVal = [math]::Round($sw.Elapsed.TotalMilliseconds, 2).ToString([System.Globalization.CultureInfo]::InvariantCulture)
        $em = $_.Exception.Message.Replace('\','\\').Replace('"','\"').Replace("`r",' ').Replace("`n",' ')
        $null = $sb.Append('{"ok":false,"ocr_ms":').Append($msVal).Append(',"error":"').Append($em).Append('"}')
        [Console]::Out.WriteLine($sb.ToString())
    } finally {
        foreach ($d in $disposables) { try { $d.Dispose() } catch {} }
    }
}
"""


@dataclass(frozen=True, slots=True)
class OcrBox:
    text: str
    raw_text: str
    bbox_norm: tuple[int, int, int, int]
    bbox_px: tuple[int, int, int, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "raw_text": self.raw_text,
            "bbox_norm": self.bbox_norm,
            "bbox_px": self.bbox_px,
        }


@dataclass(slots=True)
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
    if not text:
        return ""
    s = text.strip() if (text[0] <= " " or text[-1] <= " " or text[0] == "\u3000" or text[-1] == "\u3000") else text
    if not s:
        return ""
    if " " not in s and "\t" not in s and "\n" not in s and "\r" not in s and "\u3000" not in s:
        return s
    if s.isascii():
        return " ".join(s.split()) if ("  " in s or "\t" in s or "\n" in s or "\r" in s) else s
    parts = s.split()
    n = len(parts)
    if n <= 1:
        return parts[0] if n else ""
    res = parts[0]
    prev_c = res[-1]
    prev_cjk = ("\u4e00" <= prev_c <= "\u9fff") or ("\u3000" <= prev_c <= "\u303f") or ("\uff00" <= prev_c <= "\uffef")
    for tok in parts[1:]:
        c0 = tok[0]
        cur_cjk = ("\u4e00" <= c0 <= "\u9fff") or ("\u3000" <= c0 <= "\u303f") or ("\uff00" <= c0 <= "\uffef")
        if prev_cjk and cur_cjk:
            res += tok
        else:
            res += " " + tok
        if len(tok) == 1:
            prev_cjk = cur_cjk
        else:
            c1 = tok[-1]
            prev_cjk = ("\u4e00" <= c1 <= "\u9fff") or ("\u3000" <= c1 <= "\u303f") or ("\uff00" <= c1 <= "\uffef")
    return res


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

    scale_x = 1000.0 / norm_w
    scale_y = 1000.0 / norm_h
    boxes: list[OcrBox] = []
    boxes_append = boxes.append
    box_cls = OcrBox
    norm_fn = normalize_ocr_text
    round_fn = round

    def _emit_cluster(gx1: int, gy1: int, gx2: int, gy2: int, parts: list[str]) -> bool:
        if not parts or (gx2 - gx1) < 4 or (gy2 - gy1) < 6:
            return False
        n_parts = len(parts)
        if n_parts == 1:
            raw_joined = parts[0]
            clean_text = (
                raw_joined
                if (" " not in raw_joined and "\t" not in raw_joined and "\n" not in raw_joined and "\r" not in raw_joined and "\u3000" not in raw_joined)
                else norm_fn(raw_joined)
            )
        else:
            raw_joined = " ".join(parts)
            if raw_joined.isascii():
                clean_text = raw_joined if ("  " not in raw_joined and "\t" not in raw_joined and "\n" not in raw_joined and "\r" not in raw_joined) else " ".join(raw_joined.split())
            else:
                res_t = parts[0]
                has_inner_ws = (" " in res_t or "\t" in res_t or "\n" in res_t or "\u3000" in res_t)
                if not has_inner_ws:
                    pc = res_t[-1]
                    p_cjk = ("\u4e00" <= pc <= "\u9fff") or ("\u3000" <= pc <= "\u303f") or ("\uff00" <= pc <= "\uffef")
                    for tk in parts[1:]:
                        if " " in tk or "\t" in tk or "\n" in tk or "\u3000" in tk:
                            has_inner_ws = True
                            break
                        c0 = tk[0]
                        c_cjk = ("\u4e00" <= c0 <= "\u9fff") or ("\u3000" <= c0 <= "\u303f") or ("\uff00" <= c0 <= "\uffef")
                        if p_cjk and c_cjk:
                            res_t += tk
                        else:
                            res_t += " " + tk
                        if len(tk) == 1:
                            p_cjk = c_cjk
                        else:
                            c1 = tk[-1]
                            p_cjk = ("\u4e00" <= c1 <= "\u9fff") or ("\u3000" <= c1 <= "\u303f") or ("\uff00" <= c1 <= "\uffef")
                clean_text = norm_fn(raw_joined) if has_inner_ws else res_t
        if not clean_text:
            return False
        px1 = int(off_x + gx1)
        py1 = int(off_y + gy1)
        px2 = int(off_x + gx2)
        py2 = int(off_y + gy2)
        nx1 = round_fn(px1 * scale_x)
        if nx1 < 0:
            nx1 = 0
        elif nx1 > 1000:
            nx1 = 1000
        ny1 = round_fn(py1 * scale_y)
        if ny1 < 0:
            ny1 = 0
        elif ny1 > 1000:
            ny1 = 1000
        nx2 = round_fn(px2 * scale_x)
        if nx2 < nx1 + 1:
            nx2 = nx1 + 1
        if nx2 > 1000:
            nx2 = 1000
        ny2 = round_fn(py2 * scale_y)
        if ny2 < ny1 + 1:
            ny2 = ny1 + 1
        if ny2 > 1000:
            ny2 = 1000
        boxes_append(box_cls(clean_text, raw_joined, (nx1, ny1, nx2, ny2), (px1, py1, px2, py2)))
        return len(boxes) >= max_boxes

    for ln in lines:
        words = ln.get("words")
        if not words:
            continue
        # Single-pass streaming on already-sorted WinRT words; re-runs sorted only if an out-of-order x appears
        for _pass in range(2):
            boxes_mark = len(boxes)
            out_of_order = False
            try:
                w0 = words[0]
                gx1 = w0["x"]
                gy1 = w0["y"]
                ww0 = w0["w"]
                wh0 = w0["h"]
                t0 = w0["t"]
                if t0 and (t0[0] <= " " or t0[-1] <= " "):
                    t0 = t0.strip()
                gx2 = gx1 + (ww0 if ww0 > 1 else 1)
                gy2 = gy1 + (wh0 if wh0 > 1 else 1)
                prev_x = gx1
                prev_r = gx2
                prev_h = wh0
                parts: list[str] = [t0] if t0 else []

                for w in words[1:]:
                    wx = w["x"]
                    if wx < prev_x:
                        out_of_order = True
                        break
                    prev_x = wx
                    wy = w["y"]
                    ww = w["w"]
                    wh = w["h"]
                    wt = w["t"]
                    if wt and (wt[0] <= " " or wt[-1] <= " "):
                        wt = wt.strip()
                    wx2 = wx + (ww if ww > 1 else 1)
                    wy2 = wy + (wh if wh > 1 else 1)

                    thresh = (prev_h + wh) * 0.9
                    if thresh < 22.0:
                        thresh = 22.0
                    if (wx - prev_r) > thresh:
                        if _emit_cluster(gx1, gy1, gx2, gy2, parts):
                            return boxes
                        gx1, gy1, gx2, gy2 = wx, wy, wx2, wy2
                        parts = [wt] if wt else []
                    else:
                        if wx < gx1:
                            gx1 = wx
                        if wy < gy1:
                            gy1 = wy
                        if wx2 > gx2:
                            gx2 = wx2
                        if wy2 > gy2:
                            gy2 = wy2
                        if wt:
                            parts.append(wt)
                    prev_r = wx2
                    prev_h = wh
            except (KeyError, TypeError, AttributeError):
                # Fallback for partial/non-int synthetic dicts
                del boxes[boxes_mark:]
                sorted_w = sorted(words, key=lambda item: int(item.get("x", 0)))
                w0 = sorted_w[0]
                gx1 = int(w0.get("x", 0))
                gy1 = int(w0.get("y", 0))
                ww0 = int(w0.get("w", 1))
                wh0 = int(w0.get("h", 12))
                t0 = str(w0.get("t", "")).strip()
                gx2 = gx1 + (ww0 if ww0 > 1 else 1)
                gy2 = gy1 + (wh0 if wh0 > 1 else 1)
                prev_r = gx2
                prev_h = wh0
                parts = [t0] if t0 else []
                for w in sorted_w[1:]:
                    wx = int(w.get("x", 0))
                    wy = int(w.get("y", 0))
                    ww = int(w.get("w", 1))
                    wh = int(w.get("h", 12))
                    wt = str(w.get("t", "")).strip()
                    wx2 = wx + (ww if ww > 1 else 1)
                    wy2 = wy + (wh if wh > 1 else 1)
                    thresh = (prev_h + wh) * 0.9
                    if thresh < 22.0:
                        thresh = 22.0
                    if (wx - prev_r) > thresh:
                        if _emit_cluster(gx1, gy1, gx2, gy2, parts):
                            return boxes
                        gx1, gy1, gx2, gy2 = wx, wy, wx2, wy2
                        parts = [wt] if wt else []
                    else:
                        if wx < gx1:
                            gx1 = wx
                        if wy < gy1:
                            gy1 = wy
                        if wx2 > gx2:
                            gx2 = wx2
                        if wy2 > gy2:
                            gy2 = wy2
                        if wt:
                            parts.append(wt)
                    prev_r = wx2
                    prev_h = wh
                out_of_order = False

            if out_of_order and _pass == 0:
                del boxes[boxes_mark:]
                words = sorted(words, key=lambda item: int(item.get("x", 0)))
                continue
            if _emit_cluster(gx1, gy1, gx2, gy2, parts):
                return boxes
            break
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
        g32.CreateDIBSection.argtypes = [
            wintypes.HDC,
            ctypes.POINTER(_BITMAPINFO),
            wintypes.UINT,
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.HANDLE,
            wintypes.DWORD,
        ]
        g32.CreateDIBSection.restype = wintypes.HBITMAP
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


def _expand_2x_bool(mask_2x: np.ndarray, h: int, w: int) -> np.ndarray:
    """Expands a 2x-downsampled bool mask back to `(h, w)` in 4 strided copies (avoids double np.repeat)."""
    out = np.empty((h, w), dtype=np.bool_)
    h0 = (h + 1) // 2
    w0 = (w + 1) // 2
    h1 = h // 2
    w1 = w // 2
    out[0::2, 0::2] = mask_2x[:h0, :w0]
    if w1:
        out[0::2, 1::2] = mask_2x[:h0, :w1]
    if h1:
        out[1::2, 0::2] = mask_2x[:h1, :w0]
        if w1:
            out[1::2, 1::2] = mask_2x[:h1, :w1]
    return out


def _extract_cta_ink_mask(
    r: np.ndarray,
    g: np.ndarray,
    b: np.ndarray,
    *,
    bgra_u32: np.ndarray | None = None,
) -> np.ndarray | None:
    """Fast uint8 2x-downsampled separable dilation isolating white ink inside dark/colored buttons."""
    h, w = r.shape
    if h < 24 or w < 24:
        return None
    # Subsample [::2, ::2] FIRST before luminance/chroma math (4x fewer pixels, 100% bit-exact!)
    rs = r[::2, ::2]
    gs = g[::2, ::2]
    bs = b[::2, ::2]
    # Pure uint8 approx luminance: max 63+127+31+31 = 252 (zero int32 widening!)
    lum = (rs >> 2) + (gs >> 1) + (gs >> 3) + (bs >> 3)
    mx = np.maximum(np.maximum(rs, gs), bs)
    mn = np.minimum(np.minimum(rs, gs), bs)
    is_dark_s = (lum < 165) | ((mx - mn) > 50)
    if int(np.count_nonzero(is_dark_s)) < max(50, int(is_dark_s.size * 0.004)):
        return None

    dh, dw = is_dark_s.shape
    nd = is_dark_s.copy()
    if dh > 5:
        nd[: dh - 5, :] |= is_dark_s[5:, :]
        nd[5:, :] |= is_dark_s[: dh - 5, :]
    nd2 = nd.copy()
    if dw > 5:
        nd2[:, : dw - 5] |= nd[:, 5:]
        nd2[:, 5:] |= nd[:, : dw - 5]
    near_full = _expand_2x_bool(nd2, h, w)

    if bgra_u32 is not None:
        # Bit-exact 32-bit SIMD coarse bright prefilter: v > 205 implies (v & 0xC0) == 0xC0 (>= 192)!
        cand = near_full & ((bgra_u32 & np.uint32(0x00C0C0C0)) == np.uint32(0x00C0C0C0))
        cand_cnt = int(np.count_nonzero(cand))
        if cand_cnt < 30:
            return None
        if cand_cnt < (h * w // 3):
            ok_sub = (r[cand] > 205) & (g[cand] > 205) & (b[cand] > 205)
            if int(np.count_nonzero(ok_sub)) < 30:
                return None
            ink = np.zeros((h, w), dtype=np.bool_)
            ink[cand] = ok_sub
            return ink

    ink = near_full & (r > 205) & (g > 205) & (b > 205)
    if int(np.count_nonzero(ink)) < 30:
        return None
    return ink


def extract_light_on_dark_cta_rgb(rgb: np.ndarray) -> np.ndarray | None:
    """Extracts bright text rendered on colored/dark CTA buttons into crisp black-on-white RGB."""
    if rgb.ndim != 3 or rgb.shape[2] < 3:
        return None
    ink = _extract_cta_ink_mask(rgb[:, :, 0], rgb[:, :, 1], rgb[:, :, 2])
    if ink is None:
        return None
    out = np.full((rgb.shape[0], rgb.shape[1], 3), 255, dtype=np.uint8)
    out[ink] = (0, 0, 0)
    return out


def _find_quiet_horizontal_seam(bgra: np.ndarray) -> int | None:
    """Finds a uniform low-contrast horizontal gap row near `h // 2` for safe 2-strip parallel OCR.

    Returns row index `seam` when a clean inter-line gap exists (`h >= 420`, `w >= 480`, row ptp <= 25),
    otherwise `None` so tall graphics/fonts are never sliced mid-character.
    """
    if bgra.ndim != 3:
        return None
    h, w, _ = bgra.shape
    if h < 420 or w < 480:
        return None
    mid = h // 2
    half_win = min(32, h // 8)
    y0 = max(64, mid - half_win)
    y1 = min(h - 64, mid + half_win)
    if y1 <= y0:
        return None
    # Sample green channel every 4 px across candidate rows (~0.05 ms!)
    band = bgra[y0:y1, ::4, 1]
    row_ptp = np.ptp(band, axis=1)
    best_rel = int(np.argmin(row_ptp))
    if int(row_ptp[best_rel]) > 25:
        return None
    return y0 + best_rel


def extract_light_on_dark_cta_bgra(bgra: np.ndarray) -> np.ndarray | None:
    """Zero-swizzle BGRA counterpart of `extract_light_on_dark_cta_rgb` for direct GDI+ JPEG encode."""
    if bgra.ndim != 3 or bgra.shape[2] < 4:
        return None
    h, w, _ = bgra.shape
    bgra_u32 = (
        bgra.view(np.uint32).reshape((h, w))
        if bgra.shape[2] == 4 and bgra.flags.c_contiguous
        else None
    )
    ink = _extract_cta_ink_mask(bgra[:, :, 2], bgra[:, :, 1], bgra[:, :, 0], bgra_u32=bgra_u32)
    if ink is None:
        return None
    out_u32 = np.full((h, w), np.uint32(0xFFFFFFFF), dtype=np.uint32)
    out_u32[ink] = np.uint32(0xFF000000)
    return out_u32.view(np.uint8).reshape((h, w, 4))


def _box_is_on_dark_or_colored_bg(img: np.ndarray, local_box: tuple[int, int, int, int], *, is_bgra: bool = False) -> bool:
    """Confirms a Pass-2 OCR box sits on an actual dark/colored button (rejects light-page halos)."""
    h, w, _ = img.shape
    x1 = max(0, min(w - 1, local_box[0]))
    y1 = max(0, min(h - 1, local_box[1]))
    x2 = max(x1 + 1, min(w, local_box[2]))
    y2 = max(y1 + 1, min(h, local_box[3]))
    patch = img[y1:y2, x1:x2]
    if patch.size == 0:
        return False
    if is_bgra:
        b = patch[:, :, 0]
        g = patch[:, :, 1]
        r = patch[:, :, 2]
    else:
        r = patch[:, :, 0]
        g = patch[:, :, 1]
        b = patch[:, :, 2]
    lum = (r >> 2) + (g >> 1) + (g >> 3) + (b >> 3)
    sat = np.maximum(np.maximum(r, g), b) - np.minimum(np.minimum(r, g), b)
    dark_or_sat_ratio = float(np.mean((lum < 170) | (sat > 45)))
    return dark_or_sat_ratio >= 0.35


def _merge_ocr_passes(
    primary: list[OcrBox],
    secondary: list[OcrBox],
    img: np.ndarray,
    offset_px: tuple[int, int],
    *,
    max_boxes: int = 80,
    is_bgra: bool = False,
) -> list[OcrBox]:
    """Merges Pass-1 (normal) and Pass-2 (light-on-dark CTA) OCR boxes without duplicates or halos."""
    merged = list(primary)
    if not secondary or len(merged) >= max_boxes:
        return merged
    ox, oy = offset_px
    # O(1) vertical-band spatial index (32-unit bands covering y1-4..y2+4) replaces O(N*M) scan!
    bands: dict[int, list[tuple[int, int, int, int]]] = {}

    def _index_box(bn: tuple[int, int, int, int]) -> None:
        bx1, by1, bx2, by2 = bn[0] - 4, bn[1] - 4, bn[2] + 4, bn[3] + 4
        entry = (bx1, by1, bx2, by2)
        for band in range(by1 >> 5, (by2 >> 5) + 1):
            lst = bands.get(band)
            if lst is None:
                bands[band] = [entry]
            else:
                lst.append(entry)

    for m in merged:
        _index_box(m.bbox_norm)

    for b in secondary:
        if len(merged) >= max_boxes:
            break
        bn = b.bbox_norm
        cx = (bn[0] + bn[2]) >> 1
        cy = (bn[1] + bn[3]) >> 1
        overlaps = False
        cand_list = bands.get(cy >> 5)
        if cand_list is not None:
            for bx1, by1, bx2, by2 in cand_list:
                if bx1 <= cx <= bx2 and by1 <= cy <= by2:
                    overlaps = True
                    break
        if overlaps:
            continue
        bp = b.bbox_px
        local_px = (bp[0] - ox, bp[1] - oy, bp[2] - ox, bp[3] - oy)
        if not _box_is_on_dark_or_colored_bg(img, local_px, is_bgra=is_bgra):
            continue
        merged.append(b)
        _index_box(bn)
    return merged


def capture_hwnd_native_bgra(
    hwnd: int, monitor: MonitorInfo | None
) -> tuple[np.ndarray, tuple[int, int], tuple[int, int]] | None:
    """Captures a foreground window at 100% native physical resolution directly into BGRA via CreateDIBSection."""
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
            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = w
            bmi.bmiHeader.biHeight = -h
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0  # BI_RGB
            bits_ptr = ctypes.c_void_p()
            hbm = gdi32.CreateDIBSection(hdc_mem, ctypes.byref(bmi), 0, ctypes.byref(bits_ptr), None, 0)
            if not hbm or not bits_ptr.value:
                return None
            old_obj = gdi32.SelectObject(hdc_mem, hbm)
            if not gdi32.BitBlt(hdc_mem, 0, 0, w, h, hdc_screen, cl, ct, 0x00CC0020):
                return None
            buf = (ctypes.c_uint8 * (w * h * 4)).from_address(bits_ptr.value)
            bgra = np.array(np.ctypeslib.as_array(buf).reshape((h, w, 4)), copy=True)
            bgra[:, :, 3] = 255
            return (bgra, (cl - ml, ct - mt), (int(monitor.width), int(monitor.height)))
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


def capture_hwnd_native_rgb(
    hwnd: int, monitor: MonitorInfo | None
) -> tuple[np.ndarray, tuple[int, int], tuple[int, int]] | None:
    """Captures a foreground window at 100% native physical resolution as contiguous HxWx3 RGB."""
    cap = capture_hwnd_native_bgra(hwnd, monitor)
    if cap is None:
        return None
    bgra, off, msz = cap
    return (np.ascontiguousarray(bgra[:, :, 2::-1]), off, msz)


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
    cls = UiaElementInfo
    return [
        cls(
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
        # Bounded exact-content BLAKE2b cache (eliminates redundant WinRT OCR on unchanged frames
        # across consecutive `drag_text` from->to or `wait_until` -> `assert_screen`/`click_text` steps)
        self._result_cache: dict[tuple[Any, ...], OcrResult] = {}
        atexit.register(self.close)

    def _cache_get(self, key: tuple[Any, ...], t0: float) -> OcrResult | None:
        hit = self._result_cache.get(key)
        if hit is None:
            return None
        return OcrResult(
            ok=hit.ok,
            boxes=list(hit.boxes),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            width=hit.width,
            height=hit.height,
            active_language=hit.active_language,
            available_languages=list(hit.available_languages),
            error=hit.error,
        )

    def _cache_put(self, key: tuple[Any, ...], res: OcrResult) -> None:
        if not res.ok:
            return
        if len(self._result_cache) >= 4:
            self._result_cache.pop(next(iter(self._result_cache)))
        self._result_cache[key] = OcrResult(
            ok=res.ok,
            boxes=list(res.boxes),
            elapsed_ms=res.elapsed_ms,
            width=res.width,
            height=res.height,
            active_language=res.active_language,
            available_languages=list(res.available_languages),
            error=res.error,
        )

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
        use_cache: bool = True,
    ) -> OcrResult:
        """Runs offline WinRT OCR directly on a base64 JPEG/PNG screenshot in memory."""
        t0 = time.perf_counter()
        if not image_base64:
            return OcrResult(ok=False, error="Empty image_base64")
        cache_key: tuple[Any, ...] | None = None
        if use_cache:
            digest = hashlib.blake2b(image_base64.encode("ascii", errors="ignore"), digest_size=16).digest()
            cache_key = ("b64", digest, max_boxes, region_offset_px, norm_space_px)
        with self._lock:
            if cache_key is not None:
                cached = self._cache_get(cache_key, t0)
                if cached is not None:
                    return cached
            if not self._ensure_worker_locked():
                return OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=self._init_error or "Windows OCR unavailable",
                )
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            try:
                self._proc.stdin.write(image_base64 + "\n")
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
                res_ok = OcrResult(
                    ok=True,
                    boxes=boxes,
                    elapsed_ms=elapsed,
                    width=w,
                    height=h,
                    active_language=self._active_lang,
                    available_languages=list(self._available_langs),
                )
                if cache_key is not None:
                    self._cache_put(cache_key, res_ok)
                return res_ok
            except Exception as exc:
                self._close_locked()
                return OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=str(exc),
                )

    def _recognize_batch_base64(
        self,
        images_b64: list[str],
        *,
        max_boxes: int = 80,
        region_offset_px: tuple[int, int] = (0, 0),
        region_offsets_px: list[tuple[int, int]] | None = None,
        norm_space_px: tuple[int, int] | None = None,
    ) -> list[OcrResult]:
        """Runs 1..N OCR passes concurrently via WinRT `Task.WaitAll` in a single pipe round-trip."""
        if len(images_b64) == 1:
            off0 = region_offsets_px[0] if region_offsets_px else region_offset_px
            return [
                self.recognize_base64(
                    images_b64[0],
                    max_boxes=max_boxes,
                    region_offset_px=off0,
                    norm_space_px=norm_space_px,
                    use_cache=False,
                )
            ]
        t0 = time.perf_counter()
        with self._lock:
            if not self._ensure_worker_locked():
                err = OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=self._init_error or "Windows OCR unavailable",
                )
                return [err for _ in images_b64]
            assert self._proc is not None and self._proc.stdin is not None and self._proc.stdout is not None
            try:
                self._proc.stdin.write("|".join(images_b64) + "\n")
                self._proc.stdin.flush()
                raw_resp = self._proc.stdout.readline()
                if not raw_resp:
                    self._close_locked()
                    err = OcrResult(
                        ok=False,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        error="WinRT OCR worker closed unexpectedly",
                    )
                    return [err for _ in images_b64]
                data = json.loads(raw_resp)
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                if not data.get("ok"):
                    err = OcrResult(
                        ok=False,
                        elapsed_ms=elapsed,
                        active_language=self._active_lang,
                        available_languages=list(self._available_langs),
                        error=str(data.get("error") or "WinRT batch OCR failed"),
                    )
                    return [err for _ in images_b64]
                out_list: list[OcrResult] = []
                for idx_b, item in enumerate(data.get("batch") or []):
                    w = int(item.get("width", 0))
                    h = int(item.get("height", 0))
                    off_i = (
                        region_offsets_px[idx_b]
                        if (region_offsets_px is not None and idx_b < len(region_offsets_px))
                        else region_offset_px
                    )
                    boxes = cluster_ocr_lines_to_boxes(
                        item.get("lines") or [],
                        w,
                        h,
                        max_boxes=max_boxes,
                        region_offset_px=off_i,
                        norm_space_px=norm_space_px,
                    )
                    out_list.append(
                        OcrResult(
                            ok=True,
                            boxes=boxes,
                            elapsed_ms=elapsed,
                            width=w,
                            height=h,
                            active_language=self._active_lang,
                            available_languages=list(self._available_langs),
                        )
                    )
                return out_list
            except Exception as exc:
                self._close_locked()
                err = OcrResult(
                    ok=False,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    error=str(exc),
                )
                return [err for _ in images_b64]

    def recognize_bgra(
        self,
        bgra: np.ndarray,
        *,
        offset_px: tuple[int, int] = (0, 0),
        norm_space_px: tuple[int, int] | None = None,
        max_boxes: int = 80,
        dual_polarity: bool = True,
        parallel_strip: bool = True,
        use_cache: bool = True,
    ) -> OcrResult:
        """Runs parallel quiet-seam 2-strip + optional 3rd-engine Dual-Polarity CTA OCR on a BGRA buffer."""
        t0 = time.perf_counter()
        h, w, _ = bgra.shape
        mon_size = norm_space_px or (w, h)
        win_key: tuple[Any, ...] | None = None
        if use_cache:
            win_digest = hashlib.blake2b(memoryview(bgra), digest_size=16).digest()
            win_key = ("win_bgra", win_digest, offset_px, mon_size, max_boxes, dual_polarity, parallel_strip)
            with self._lock:
                cached_w = self._cache_get(win_key, t0)
                if cached_w is not None:
                    return cached_w

        seam = _find_quiet_horizontal_seam(bgra) if parallel_strip else None
        imgs: list[str] = []
        offsets: list[tuple[int, int]] = []
        if seam is not None:
            imgs.append(base64.b64encode(encode_jpeg_bgra(bgra[:seam], quality=92)).decode("ascii"))
            offsets.append(offset_px)
            imgs.append(base64.b64encode(encode_jpeg_bgra(bgra[seam:], quality=92)).decode("ascii"))
            offsets.append((offset_px[0], offset_px[1] + seam))
        else:
            imgs.append(base64.b64encode(encode_jpeg_bgra(bgra, quality=92)).decode("ascii"))
            offsets.append(offset_px)

        has_cta = False
        if dual_polarity:
            cta_bgra = extract_light_on_dark_cta_bgra(bgra)
            if cta_bgra is not None:
                imgs.append(base64.b64encode(encode_jpeg_bgra(cta_bgra, quality=90)).decode("ascii"))
                offsets.append(offset_px)
                has_cta = True

        batch_res = self._recognize_batch_base64(
            imgs,
            max_boxes=max_boxes,
            region_offset_px=offset_px,
            region_offsets_px=offsets,
            norm_space_px=mon_size,
        )
        if seam is not None and len(batch_res) >= 2:
            r_top, r_bot = batch_res[0], batch_res[1]
            if r_top.ok and r_bot.ok:
                merged_boxes = (r_top.boxes + r_bot.boxes)[:max_boxes]
                r1 = OcrResult(
                    ok=True,
                    boxes=merged_boxes,
                    elapsed_ms=r_top.elapsed_ms,
                    width=w,
                    height=h,
                    active_language=r_top.active_language,
                    available_languages=list(r_top.available_languages),
                )
            else:
                r1 = r_top if not r_top.ok else r_bot
            cta_res = batch_res[2] if (has_cta and len(batch_res) >= 3) else None
        else:
            r1 = batch_res[0]
            cta_res = batch_res[1] if (has_cta and len(batch_res) >= 2) else None

        if cta_res is not None and r1.ok and cta_res.ok and cta_res.boxes:
            r1.boxes = _merge_ocr_passes(
                r1.boxes, cta_res.boxes, bgra, offset_px, max_boxes=max_boxes, is_bgra=True
            )
        r1.elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if win_key is not None and r1.ok:
            with self._lock:
                self._cache_put(win_key, r1)
        return r1

    def recognize_window_or_frame(
        self,
        image_base64: str,
        *,
        hwnd: int = 0,
        monitor: MonitorInfo | None = None,
        max_boxes: int = 80,
        dual_polarity: bool = True,
        use_cache: bool = True,
    ) -> OcrResult:
        """Prefers 100% native-resolution foreground window BGRA crop + 3-way parallel quiet-seam/CTA OCR."""
        if hwnd and monitor is not None:
            cap = capture_hwnd_native_bgra(hwnd, monitor)
            if cap is not None:
                bgra, offset_px, mon_size = cap
                return self.recognize_bgra(
                    bgra,
                    offset_px=offset_px,
                    norm_space_px=mon_size,
                    max_boxes=max_boxes,
                    dual_polarity=dual_polarity,
                    parallel_strip=True,
                    use_cache=use_cache,
                )
        return self.recognize_base64(image_base64, max_boxes=max_boxes, use_cache=use_cache)

    def _close_locked(self) -> None:
        self._ready = False
        self._result_cache.clear()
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

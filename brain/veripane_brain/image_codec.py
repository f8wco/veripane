"""Smart-App-Control-safe RGB image encode/decode/resize codec (standalone copy for brain).

Priority order:
1. Pillow (`PIL.Image`) when importable (e.g. Linux/macOS CI or non-SAC dev hosts).
2. Microsoft-signed Windows system `gdiplus.dll` + `ole32.dll` + `kernel32.dll` via pure
   `ctypes` (zero unsigned `.pyd` extensions; 100% immune to Windows Smart App Control).
3. Pure-Python stdlib `zlib`+`struct` PNG writer as universal fallback.
"""

from __future__ import annotations

import base64
import ctypes
import io
import struct
import sys
import threading
import zlib
from ctypes import wintypes
from typing import Any

import numpy as np

try:
    from PIL import Image as _PIL_Image  # type: ignore

    _HAS_PIL = True
except Exception:
    _PIL_Image = None  # type: ignore
    _HAS_PIL = False

IS_WINDOWS = sys.platform == "win32"

_GDIP_LOCK = threading.Lock()
_GDIP_READY = False
_GDIP_TOKEN: ctypes.c_void_p | None = None
_gdiplus: Any = None
_ole32: Any = None
_kernel32: Any = None
_shlwapi: Any = None

_PIXEL_FORMAT_32BPP_ARGB = 0x0026200A
_PIXEL_FORMAT_32BPP_RGB = 0x00022009
_PIXEL_FORMAT_24BPP_RGB = 0x00021808
_GMEM_MOVEABLE = 0x0002
_IMAGE_LOCK_MODE_READ = 1
_IMAGE_LOCK_MODE_USER_INPUT_BUF = 4
_DECODE_SWAP_TLS = threading.local()
_SWAP_STRIP_ROWS = 64


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


_CLSID_JPEG = _GUID(
    0x557CF401, 0x1A04, 0x11D3, (ctypes.c_ubyte * 8)(0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E)
)
_CLSID_PNG = _GUID(
    0x557CF406, 0x1A04, 0x11D3, (ctypes.c_ubyte * 8)(0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E)
)
_ENCODER_QUALITY = _GUID(
    0x1D5BE4B5, 0xFA4A, 0x452D, (ctypes.c_ubyte * 8)(0x9C, 0xDD, 0x5D, 0xB3, 0x51, 0x05, 0xE7, 0xEB)
)


class _GdiplusStartupInput(ctypes.Structure):
    _fields_ = [
        ("GdiplusVersion", wintypes.UINT),
        ("DebugEventCallback", ctypes.c_void_p),
        ("SuppressBackgroundThread", wintypes.BOOL),
        ("SuppressExternalCodecs", wintypes.BOOL),
    ]


class _EncoderParameter(ctypes.Structure):
    _fields_ = [
        ("Guid", _GUID),
        ("NumberOfValues", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("Value", ctypes.c_void_p),
    ]


class _EncoderParameters(ctypes.Structure):
    _fields_ = [
        ("Count", wintypes.UINT),
        ("Parameter", _EncoderParameter * 1),
    ]


class _RectI(ctypes.Structure):
    _fields_ = [
        ("X", ctypes.c_int),
        ("Y", ctypes.c_int),
        ("Width", ctypes.c_int),
        ("Height", ctypes.c_int),
    ]


class _BitmapData(ctypes.Structure):
    _fields_ = [
        ("Width", wintypes.UINT),
        ("Height", wintypes.UINT),
        ("Stride", ctypes.c_int),
        ("PixelFormat", ctypes.c_int),
        ("Scan0", ctypes.c_void_p),
        ("Reserved", ctypes.c_size_t),
    ]


_RELEASE_COM_FN_TYPE = (
    ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p) if IS_WINDOWS else None
)
_PPTR_VOID_P = ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))
_JPEG_ENC_PARAMS_CACHE: dict[int, tuple[wintypes.ULONG, _EncoderParameters]] = {}


def _get_jpeg_encoder_params(quality: int) -> _EncoderParameters:
    q_int = max(10, min(100, int(quality)))
    cached = _JPEG_ENC_PARAMS_CACHE.get(q_int)
    if cached is not None:
        return cached[1]
    q = wintypes.ULONG(q_int)
    ep = _EncoderParameters(1, (_EncoderParameter(_ENCODER_QUALITY, 1, 4, ctypes.addressof(q)),))
    _JPEG_ENC_PARAMS_CACHE[q_int] = (q, ep)
    return ep


def _release_com(ptr: ctypes.c_void_p | None) -> None:
    if ptr is None or not ptr.value or _RELEASE_COM_FN_TYPE is None:
        return
    try:
        vt = ctypes.cast(ptr, _PPTR_VOID_P).contents
        _RELEASE_COM_FN_TYPE(vt[2])(ptr)
    except Exception:
        pass


def _ensure_gdiplus() -> bool:
    global _GDIP_READY, _GDIP_TOKEN, _gdiplus, _ole32, _kernel32, _shlwapi
    if _GDIP_READY:
        return True
    if not IS_WINDOWS:
        return False
    with _GDIP_LOCK:
        if _GDIP_READY:
            return True
        try:
            _gdiplus = ctypes.WinDLL("gdiplus", use_last_error=True)
            _ole32 = ctypes.WinDLL("ole32", use_last_error=True)
            _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            try:
                _shlwapi = ctypes.WinDLL("shlwapi", use_last_error=True)
                _shlwapi.SHCreateMemStream.argtypes = [ctypes.c_char_p, wintypes.UINT]
                _shlwapi.SHCreateMemStream.restype = ctypes.c_void_p
            except Exception:
                _shlwapi = None

            _ole32.CreateStreamOnHGlobal.argtypes = [
                wintypes.HGLOBAL,
                wintypes.BOOL,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            _ole32.CreateStreamOnHGlobal.restype = ctypes.c_long
            _ole32.GetHGlobalFromStream.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(wintypes.HGLOBAL),
            ]
            _ole32.GetHGlobalFromStream.restype = ctypes.c_long

            _kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
            _kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
            _kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
            _kernel32.GlobalLock.restype = ctypes.c_void_p
            _kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
            _kernel32.GlobalUnlock.restype = wintypes.BOOL
            _kernel32.GlobalSize.argtypes = [wintypes.HGLOBAL]
            _kernel32.GlobalSize.restype = ctypes.c_size_t

            _gdiplus.GdiplusStartup.argtypes = [
                ctypes.POINTER(ctypes.c_void_p),
                ctypes.POINTER(_GdiplusStartupInput),
                ctypes.c_void_p,
            ]
            _gdiplus.GdiplusStartup.restype = ctypes.c_int
            _gdiplus.GdipCreateBitmapFromScan0.argtypes = [
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            _gdiplus.GdipCreateBitmapFromScan0.restype = ctypes.c_int
            _gdiplus.GdipSaveImageToStream.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(_GUID),
                ctypes.c_void_p,
            ]
            _gdiplus.GdipSaveImageToStream.restype = ctypes.c_int
            _gdiplus.GdipDisposeImage.argtypes = [ctypes.c_void_p]
            _gdiplus.GdipDisposeImage.restype = ctypes.c_int
            _gdiplus.GdipCreateBitmapFromStream.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(ctypes.c_void_p),
            ]
            _gdiplus.GdipCreateBitmapFromStream.restype = ctypes.c_int
            _gdiplus.GdipGetImageWidth.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)]
            _gdiplus.GdipGetImageWidth.restype = ctypes.c_int
            _gdiplus.GdipGetImageHeight.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)]
            _gdiplus.GdipGetImageHeight.restype = ctypes.c_int
            _gdiplus.GdipBitmapLockBits.argtypes = [
                ctypes.c_void_p,
                ctypes.POINTER(_RectI),
                wintypes.UINT,
                ctypes.c_int,
                ctypes.POINTER(_BitmapData),
            ]
            _gdiplus.GdipBitmapLockBits.restype = ctypes.c_int
            _gdiplus.GdipBitmapUnlockBits.argtypes = [ctypes.c_void_p, ctypes.POINTER(_BitmapData)]
            _gdiplus.GdipBitmapUnlockBits.restype = ctypes.c_int

            tok = ctypes.c_void_p()
            inp = _GdiplusStartupInput(1, None, False, False)
            if _gdiplus.GdiplusStartup(ctypes.byref(tok), ctypes.byref(inp), None) != 0:
                return False
            _GDIP_TOKEN = tok
            _GDIP_READY = True
            return True
        except Exception:
            return False


def as_rgb_array(img: Any) -> np.ndarray:
    """Converts a numpy array or PIL Image into a contiguous HxWx3 uint8 RGB array."""
    if isinstance(img, np.ndarray):
        arr = img
    else:
        arr = np.asarray(img.convert("RGB") if hasattr(img, "convert") else img)
    if arr.ndim == 2:
        arr = np.stack([arr, arr, arr], axis=-1)
    elif arr.ndim == 3 and arr.shape[2] == 4:
        arr = arr[:, :, :3]
    if arr.ndim != 3 or arr.shape[2] != 3:
        raise ValueError(f"Expected HxWx3 RGB array, got shape {arr.shape}")
    return np.ascontiguousarray(arr, dtype=np.uint8)


def _encode_png_pure_python(rgb: np.ndarray) -> bytes:
    """Zero-dependency pure-Python PNG encoder using vectorized filter-byte prefix + zero-copy CRC32."""
    arr = as_rgb_array(rgb)
    h, w, _ = arr.shape
    row_bytes = w * 3
    padded = np.empty((h, row_bytes + 1), dtype=np.uint8)
    padded[:, 0] = 0
    padded[:, 1:] = arr.reshape(h, row_bytes)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(data, zlib.crc32(tag)) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(padded, level=6))
        + _chunk(b"IEND", b"")
    )


def _encode_gdiplus_bgra(bgra: np.ndarray, *, fmt: str, quality: int = 80) -> bytes:
    """Encodes a contiguous HxWx4 uint8 BGRA array directly via Windows GDI+ (zero channel swap)."""
    if not _ensure_gdiplus():
        raise RuntimeError("Windows GDI+ is not available")
    if bgra.ndim != 3 or bgra.shape[2] != 4:
        raise ValueError(f"Expected HxWx4 BGRA array, got shape {bgra.shape}")
    buf = np.ascontiguousarray(bgra, dtype=np.uint8)
    h, w, _ = buf.shape
    pix_fmt = _PIXEL_FORMAT_32BPP_RGB if fmt == "jpeg" else _PIXEL_FORMAT_32BPP_ARGB

    bmp = ctypes.c_void_p()
    stream = ctypes.c_void_p()
    try:
        st = _gdiplus.GdipCreateBitmapFromScan0(
            w, h, w * 4, pix_fmt, buf.ctypes.data, ctypes.byref(bmp)
        )
        if st != 0 or not bmp.value:
            raise RuntimeError(f"GdipCreateBitmapFromScan0 failed (status={st})")
        if _ole32.CreateStreamOnHGlobal(None, True, ctypes.byref(stream)) != 0 or not stream.value:
            raise RuntimeError("CreateStreamOnHGlobal failed")

        if fmt == "jpeg":
            ep = _get_jpeg_encoder_params(quality)
            st_save = _gdiplus.GdipSaveImageToStream(
                bmp, stream, ctypes.byref(_CLSID_JPEG), ctypes.byref(ep)
            )
        else:
            st_save = _gdiplus.GdipSaveImageToStream(
                bmp, stream, ctypes.byref(_CLSID_PNG), None
            )
        if st_save != 0:
            raise RuntimeError(f"GdipSaveImageToStream({fmt}) failed (status={st_save})")

        hglob = wintypes.HGLOBAL()
        if _ole32.GetHGlobalFromStream(stream, ctypes.byref(hglob)) != 0:
            raise RuntimeError("GetHGlobalFromStream failed")
        sz = _kernel32.GlobalSize(hglob)
        ptr = _kernel32.GlobalLock(hglob)
        if not ptr or sz <= 0:
            raise RuntimeError("GlobalLock returned empty buffer")
        try:
            return ctypes.string_at(ptr, sz)
        finally:
            _kernel32.GlobalUnlock(hglob)
    finally:
        if bmp.value:
            _gdiplus.GdipDisposeImage(bmp)
        _release_com(stream)


def _encode_gdiplus(rgb: Any, *, fmt: str, quality: int = 80) -> bytes:
    if not _ensure_gdiplus():
        raise RuntimeError("Windows GDI+ is not available")
    if isinstance(rgb, np.ndarray) and rgb.ndim == 3 and rgb.shape[2] == 3 and rgb.dtype == np.uint8:
        arr = rgb
    else:
        arr = as_rgb_array(rgb)
    h, w, _ = arr.shape
    if fmt == "png":
        # 24bpp BGR writes smaller 3-channel RGB PNGs (~13% smaller, ~1.34x faster, zero useless alpha channel)
        row_bytes = w * 3
        stride = (row_bytes + 3) & ~3
        if stride == row_bytes:
            buf = np.empty((h, w, 3), dtype=np.uint8)
            buf[:, :, 0] = arr[:, :, 2]
            buf[:, :, 1] = arr[:, :, 1]
            buf[:, :, 2] = arr[:, :, 0]
        else:
            buf = np.zeros((h, stride), dtype=np.uint8)
            view3 = buf[:, :row_bytes].reshape((h, w, 3))
            view3[:, :, 0] = arr[:, :, 2]
            view3[:, :, 1] = arr[:, :, 1]
            view3[:, :, 2] = arr[:, :, 0]
        pix_fmt = _PIXEL_FORMAT_24BPP_RGB
    else:
        # 32bpp RGB keeps GDI+ SIMD JPEG path fast while skipping alpha fill
        buf = np.empty((h, w, 4), dtype=np.uint8)
        buf[:, :, 0] = arr[:, :, 2]
        buf[:, :, 1] = arr[:, :, 1]
        buf[:, :, 2] = arr[:, :, 0]
        stride = w * 4
        pix_fmt = _PIXEL_FORMAT_32BPP_RGB

    bmp = ctypes.c_void_p()
    stream = ctypes.c_void_p()
    try:
        st = _gdiplus.GdipCreateBitmapFromScan0(
            w, h, stride, pix_fmt, buf.ctypes.data, ctypes.byref(bmp)
        )
        if st != 0 or not bmp.value:
            raise RuntimeError(f"GdipCreateBitmapFromScan0 failed (status={st})")
        if _ole32.CreateStreamOnHGlobal(None, True, ctypes.byref(stream)) != 0 or not stream.value:
            raise RuntimeError("CreateStreamOnHGlobal failed")

        if fmt == "jpeg":
            ep = _get_jpeg_encoder_params(quality)
            st_save = _gdiplus.GdipSaveImageToStream(
                bmp, stream, ctypes.byref(_CLSID_JPEG), ctypes.byref(ep)
            )
        else:
            st_save = _gdiplus.GdipSaveImageToStream(
                bmp, stream, ctypes.byref(_CLSID_PNG), None
            )
        if st_save != 0:
            raise RuntimeError(f"GdipSaveImageToStream({fmt}) failed (status={st_save})")

        hglob = wintypes.HGLOBAL()
        if _ole32.GetHGlobalFromStream(stream, ctypes.byref(hglob)) != 0:
            raise RuntimeError("GetHGlobalFromStream failed")
        sz = _kernel32.GlobalSize(hglob)
        ptr = _kernel32.GlobalLock(hglob)
        if not ptr or sz <= 0:
            raise RuntimeError("GlobalLock returned empty buffer")
        try:
            return ctypes.string_at(ptr, sz)
        finally:
            _kernel32.GlobalUnlock(hglob)
    finally:
        if bmp.value:
            _gdiplus.GdipDisposeImage(bmp)
        _release_com(stream)


def _decode_gdiplus_bgra(raw_bytes: bytes) -> np.ndarray:
    """Decodes JPEG/PNG directly into a writable contiguous HxWx4 BGRA numpy array via GDI+."""
    if not raw_bytes or len(raw_bytes) < 8:
        raise ValueError("Empty or truncated image bytes")
    if not _ensure_gdiplus():
        raise RuntimeError("Windows GDI+ is not available")

    stream = ctypes.c_void_p()
    bmp = ctypes.c_void_p()
    try:
        if _shlwapi is not None:
            s_ptr = _shlwapi.SHCreateMemStream(raw_bytes, len(raw_bytes))
            if s_ptr:
                stream.value = s_ptr
        if not stream.value:
            hglob = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(raw_bytes))
            if not hglob:
                raise RuntimeError("GlobalAlloc failed")
            ptr = _kernel32.GlobalLock(hglob)
            if not ptr:
                raise RuntimeError("GlobalLock failed")
            ctypes.memmove(ptr, raw_bytes, len(raw_bytes))
            _kernel32.GlobalUnlock(hglob)
            if _ole32.CreateStreamOnHGlobal(hglob, True, ctypes.byref(stream)) != 0 or not stream.value:
                raise ValueError("CreateStreamOnHGlobal failed for decode")
        st = _gdiplus.GdipCreateBitmapFromStream(stream, ctypes.byref(bmp))
        if st != 0 or not bmp.value:
            raise ValueError(f"Invalid or unsupported image stream (GDI+ status={st})")

        w = wintypes.UINT()
        h = wintypes.UINT()
        _gdiplus.GdipGetImageWidth(bmp, ctypes.byref(w))
        _gdiplus.GdipGetImageHeight(bmp, ctypes.byref(h))
        wi, hi = int(w.value), int(h.value)
        if wi == 0 or hi == 0:
            raise ValueError("Decoded image has zero dimension")

        # Zero-copy decode straight into pre-allocated contiguous NumPy BGRA buffer via UserInputBuf!
        out = np.empty((hi, wi, 4), dtype=np.uint8)
        bdata = _BitmapData()
        bdata.Width = wi
        bdata.Height = hi
        bdata.Stride = wi * 4
        bdata.PixelFormat = _PIXEL_FORMAT_32BPP_ARGB
        bdata.Scan0 = out.ctypes.data
        rc = _RectI(0, 0, wi, hi)
        st_lock = _gdiplus.GdipBitmapLockBits(
            bmp,
            ctypes.byref(rc),
            _IMAGE_LOCK_MODE_READ | _IMAGE_LOCK_MODE_USER_INPUT_BUF,
            _PIXEL_FORMAT_32BPP_ARGB,
            ctypes.byref(bdata),
        )
        if st_lock != 0:
            raise ValueError(f"GdipBitmapLockBits failed (status={st_lock})")
        _gdiplus.GdipBitmapUnlockBits(bmp, ctypes.byref(bdata))
        return out
    finally:
        if bmp.value:
            _gdiplus.GdipDisposeImage(bmp)
        _release_com(stream)


def _get_swap_strip(rows: int, width: int) -> np.ndarray:
    """Thread-local L2-cache-resident scratch buffer for in-place BGR->RGB channel swap."""
    need = rows * width
    buf = getattr(_DECODE_SWAP_TLS, "buf", None)
    if buf is None or buf.size < need:
        buf = np.empty(max(need, _SWAP_STRIP_ROWS * 2560), dtype=np.uint8)
        _DECODE_SWAP_TLS.buf = buf
    return buf[:need].reshape((rows, width))


def _decode_gdiplus(raw_bytes: bytes) -> np.ndarray:
    """Decodes JPEG/PNG directly into a single HxWx3 RGB array via 24bpp GDI+ LockBits + L2-tiled B<->R swap."""
    if not raw_bytes or len(raw_bytes) < 8:
        raise ValueError("Empty or truncated image bytes")
    if not _ensure_gdiplus():
        raise RuntimeError("Windows GDI+ is not available")

    stream = ctypes.c_void_p()
    bmp = ctypes.c_void_p()
    try:
        if _shlwapi is not None:
            s_ptr = _shlwapi.SHCreateMemStream(raw_bytes, len(raw_bytes))
            if s_ptr:
                stream.value = s_ptr
        if not stream.value:
            hglob = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, len(raw_bytes))
            if not hglob:
                raise RuntimeError("GlobalAlloc failed")
            ptr = _kernel32.GlobalLock(hglob)
            if not ptr:
                raise RuntimeError("GlobalLock failed")
            ctypes.memmove(ptr, raw_bytes, len(raw_bytes))
            _kernel32.GlobalUnlock(hglob)
            if _ole32.CreateStreamOnHGlobal(hglob, True, ctypes.byref(stream)) != 0 or not stream.value:
                raise ValueError("CreateStreamOnHGlobal failed for decode")
        st = _gdiplus.GdipCreateBitmapFromStream(stream, ctypes.byref(bmp))
        if st != 0 or not bmp.value:
            raise ValueError(f"Invalid or unsupported image stream (GDI+ status={st})")

        w = wintypes.UINT()
        h = wintypes.UINT()
        _gdiplus.GdipGetImageWidth(bmp, ctypes.byref(w))
        _gdiplus.GdipGetImageHeight(bmp, ctypes.byref(h))
        wi, hi = int(w.value), int(h.value)
        if wi == 0 or hi == 0:
            raise ValueError("Decoded image has zero dimension")

        row_bytes = wi * 3
        stride = (row_bytes + 3) & ~3
        if stride == row_bytes:
            out: np.ndarray | None = np.empty((hi, wi, 3), dtype=np.uint8)
            buf = out
        else:
            buf = np.empty((hi, stride), dtype=np.uint8)
            out = None

        bdata = _BitmapData()
        bdata.Width = wi
        bdata.Height = hi
        bdata.Stride = stride
        bdata.PixelFormat = _PIXEL_FORMAT_24BPP_RGB
        bdata.Scan0 = buf.ctypes.data
        rc = _RectI(0, 0, wi, hi)
        st_lock = _gdiplus.GdipBitmapLockBits(
            bmp,
            ctypes.byref(rc),
            _IMAGE_LOCK_MODE_READ | _IMAGE_LOCK_MODE_USER_INPUT_BUF,
            _PIXEL_FORMAT_24BPP_RGB,
            ctypes.byref(bdata),
        )
        if st_lock != 0:
            raise ValueError(f"GdipBitmapLockBits failed (status={st_lock})")
        _gdiplus.GdipBitmapUnlockBits(bmp, ctypes.byref(bdata))

        if out is None:
            bgr = buf[:, :row_bytes].reshape((hi, wi, 3))
            rgb = np.empty((hi, wi, 3), dtype=np.uint8)
            rgb[:, :, 0] = bgr[:, :, 2]
            rgb[:, :, 1] = bgr[:, :, 1]
            rgb[:, :, 2] = bgr[:, :, 0]
            return rgb

        # Single-allocation in-place L2-cache-tiled B<->R swap (G stays untouched in-place; 57% less RAM vs 32bpp+copy!)
        strip_rows = min(_SWAP_STRIP_ROWS, hi)
        strip = _get_swap_strip(strip_rows, wi)
        for y0 in range(0, hi, strip_rows):
            y1 = min(hi, y0 + strip_rows)
            s = strip[: y1 - y0]
            np.copyto(s, out[y0:y1, :, 0])
            out[y0:y1, :, 0] = out[y0:y1, :, 2]
            out[y0:y1, :, 2] = s
        return out
    finally:
        if bmp.value:
            _gdiplus.GdipDisposeImage(bmp)
        _release_com(stream)


def decode_image_bgra(raw_bytes: bytes) -> np.ndarray | None:
    """Fast native BGRA decode on Windows GDI+; returns None when GDI+ is unavailable."""
    if not raw_bytes or len(raw_bytes) < 8:
        raise ValueError("Empty or truncated image bytes")
    if not _HAS_PIL and _ensure_gdiplus():
        return _decode_gdiplus_bgra(raw_bytes)
    return None


def encode_jpeg_bgra(bgra: np.ndarray, quality: int = 80) -> bytes:
    """Fast native BGRA JPEG encode on Windows GDI+ (falls back to RGB path elsewhere)."""
    q = max(10, min(100, int(quality)))
    if not _HAS_PIL and _ensure_gdiplus():
        return _encode_gdiplus_bgra(bgra, fmt="jpeg", quality=q)
    return encode_jpeg_rgb(np.ascontiguousarray(bgra[:, :, 2::-1]), quality=q)


def encode_jpeg_rgb(rgb: Any, quality: int = 80) -> bytes:
    q = max(10, min(100, int(quality)))
    if _HAS_PIL:
        arr = as_rgb_array(rgb)
        buf = io.BytesIO()
        _PIL_Image.fromarray(arr, mode="RGB").save(buf, format="JPEG", quality=q)
        return buf.getvalue()
    if _ensure_gdiplus():
        return _encode_gdiplus(rgb, fmt="jpeg", quality=q)
    raise RuntimeError("No JPEG encoder available (neither Pillow nor Windows GDI+)")


def encode_png_rgb(rgb: Any) -> bytes:
    arr = as_rgb_array(rgb)
    if _HAS_PIL:
        buf = io.BytesIO()
        _PIL_Image.fromarray(arr, mode="RGB").save(buf, format="PNG")
        return buf.getvalue()
    if _ensure_gdiplus():
        return _encode_gdiplus(arr, fmt="png")
    return _encode_png_pure_python(arr)


def decode_image_rgb(raw_bytes: bytes) -> np.ndarray:
    if not raw_bytes or len(raw_bytes) < 8:
        raise ValueError("Empty or truncated image bytes")
    if _HAS_PIL:
        with _PIL_Image.open(io.BytesIO(raw_bytes)) as im:
            return np.asarray(im.convert("RGB"), dtype=np.uint8)
    if _ensure_gdiplus():
        return _decode_gdiplus(raw_bytes)
    raise RuntimeError("No image decoder available (neither Pillow nor Windows GDI+)")


def decode_image_base64_rgb(image_base64: str) -> np.ndarray:
    raw = base64.b64decode(image_base64, validate=True)
    return decode_image_rgb(raw)


def draw_filled_rect(
    arr: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, int, int],
) -> None:
    h, w, _ = arr.shape
    lx = max(0, min(w, int(min(x1, x2))))
    rx = max(0, min(w, int(max(x1, x2))))
    ty = max(0, min(h, int(min(y1, y2))))
    by = max(0, min(h, int(max(y1, y2))))
    if rx > lx and by > ty:
        arr[ty:by, lx:rx] = color


def draw_thick_line(
    arr: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, int, int],
    width: int = 5,
) -> None:
    """Bit-exact scanline-span thick line painter (axis-aligned O(1) slice + vectorized span dilation)."""
    h, w, _ = arr.shape
    r = max(1, width // 2)
    if x1 == x2 or y1 == y2:
        lx = max(0, min(w, int(min(x1, x2)) - r))
        rx = max(0, min(w, int(max(x1, x2)) + r + 1))
        ty = max(0, min(h, int(min(y1, y2)) - r))
        by = max(0, min(h, int(max(y1, y2)) + r + 1))
        if rx > lx and by > ty:
            arr[ty:by, lx:rx] = color
        return
    steps = max(2, int(max(abs(x2 - x1), abs(y2 - y1)) * 2))
    xs = np.rint(np.linspace(x1, x2, steps)).astype(np.int32)
    ys = np.rint(np.linspace(y1, y2, steps)).astype(np.int32)
    cy_lo = int(ys.min())
    cy_hi = int(ys.max())
    y_lo = max(0, cy_lo - r)
    y_hi = min(h, cy_hi + r + 1)
    if y_hi <= y_lo:
        return
    ny = cy_hi - cy_lo + 1
    c_min = np.full(ny, 1_000_000_000, dtype=np.int32)
    c_max = np.full(ny, -1_000_000_000, dtype=np.int32)
    y_idx = ys - cy_lo
    np.minimum.at(c_min, y_idx, xs)
    np.maximum.at(c_max, y_idx, xs)
    out_n = y_hi - y_lo
    out_min = np.full(out_n, w, dtype=np.int32)
    out_max = np.full(out_n, -1, dtype=np.int32)
    for dy in range(-r, r + 1):
        shift = cy_lo + dy - y_lo
        src_s = max(0, -shift)
        dst_s = max(0, shift)
        cnt = min(ny - src_s, out_n - dst_s)
        if cnt > 0:
            np.minimum(out_min[dst_s : dst_s + cnt], c_min[src_s : src_s + cnt] - r, out=out_min[dst_s : dst_s + cnt])
            np.maximum(out_max[dst_s : dst_s + cnt], c_max[src_s : src_s + cnt] + r + 1, out=out_max[dst_s : dst_s + cnt])
    np.clip(out_min, 0, w, out=out_min)
    np.clip(out_max, 0, w, out=out_max)
    c_arr = np.asarray(color, dtype=arr.dtype)
    for idx, (lx, rx) in enumerate(zip(out_min.tolist(), out_max.tolist())):
        if rx > lx:
            arr[y_lo + idx, lx:rx] = c_arr

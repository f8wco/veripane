"""Windows Smart-App-Control-safe Visual Set-of-Mark (SoM) renderer & element_id resolver.

Renders crisp numbered bounding boxes (`1`, `2`, `3`, ...) directly onto the JPEG sent to
external AI / VLM callers using pure `numpy` + Microsoft-signed `gdiplus.dll` (zero Pillow,
zero unsigned `.pyd`, zero on-screen overlay clutter).
"""

from __future__ import annotations

import base64
import time
from dataclasses import asdict, dataclass
from typing import Any

import numpy as np

from veripane_brain.image_codec import (
    decode_image_bgra,
    decode_image_rgb,
    encode_jpeg_bgra,
    encode_jpeg_rgb,
)
from veripane_brain.protocol import UiaElementInfo

_INTERACTIVE_TYPES = frozenset(
    {
        "Button",
        "Edit",
        "MenuItem",
        "TabItem",
        "Hyperlink",
        "CheckBox",
        "RadioButton",
        "ComboBox",
        "ListItem",
        "Slider",
        "TreeItem",
        "SplitButton",
    }
)

# High-contrast RGB palette for bounding boxes & pill tags
_PALETTE: tuple[tuple[int, int, int], ...] = (
    (0, 196, 255),    # cyan
    (255, 118, 24),   # orange
    (52, 211, 153),   # emerald
    (236, 72, 153),   # pink
    (250, 204, 21),   # amber
    (129, 140, 248),  # indigo
)

# Crisp 5x7 bitmap font for digits 0-9 (zero external font/Pillow dependency)
_DIGITS_5X7: dict[str, tuple[str, ...]] = {
    "0": (
        "01110",
        "10001",
        "10011",
        "10101",
        "11001",
        "10001",
        "01110",
    ),
    "1": (
        "00100",
        "01100",
        "00100",
        "00100",
        "00100",
        "00100",
        "01110",
    ),
    "2": (
        "01110",
        "10001",
        "00001",
        "00110",
        "01000",
        "10000",
        "11111",
    ),
    "3": (
        "11110",
        "00001",
        "00001",
        "01110",
        "00001",
        "00001",
        "11110",
    ),
    "4": (
        "00010",
        "00110",
        "01010",
        "10010",
        "11111",
        "00010",
        "00010",
    ),
    "5": (
        "11111",
        "10000",
        "11110",
        "00001",
        "00001",
        "10001",
        "01110",
    ),
    "6": (
        "01110",
        "10000",
        "11110",
        "10001",
        "10001",
        "10001",
        "01110",
    ),
    "7": (
        "11111",
        "00001",
        "00010",
        "00100",
        "01000",
        "01000",
        "01000",
    ),
    "8": (
        "01110",
        "10001",
        "10001",
        "01110",
        "10001",
        "10001",
        "01110",
    ),
    "9": (
        "01110",
        "10001",
        "10001",
        "01111",
        "00001",
        "00001",
        "01110",
    ),
}

# Pre-baked boolean glyph masks for scales 1..3 (eliminates nested Python pixel loops)
_BASE_GLYPHS: dict[str, np.ndarray] = {
    ch: np.array([[bit == "1" for bit in row] for row in rows], dtype=np.bool_)
    for ch, rows in _DIGITS_5X7.items()
}
_SCALED_GLYPHS: dict[int, dict[str, np.ndarray]] = {
    s: {
        ch: np.repeat(np.repeat(mask, s, axis=0), s, axis=1)
        for ch, mask in _BASE_GLYPHS.items()
    }
    for s in (1, 2, 3)
}
_PALETTE_BGRA: tuple[tuple[int, int, int, int], ...] = tuple(
    (c[2], c[1], c[0], 255) for c in _PALETTE
)
_PALETTE_FG_RGB: tuple[tuple[int, int, int], ...] = tuple(
    (10, 12, 16) if (0.299 * c[0] + 0.587 * c[1] + 0.114 * c[2]) >= 145 else (255, 255, 255)
    for c in _PALETTE
)
_PALETTE_FG_BGRA: tuple[tuple[int, int, int, int], ...] = tuple(
    (c[2], c[1], c[0], 255) for c in _PALETTE_FG_RGB
)
_BORDER_RGB = (15, 23, 42)
_BORDER_BGRA = (42, 23, 15, 255)


def _build_prebaked_tiles(
    palette: tuple[tuple[int, ...], ...],
    fg_palette: tuple[tuple[int, ...], ...],
    scale: int = 2,
) -> tuple[dict[str, np.ndarray], ...]:
    """Pre-renders (7*scale, 5*scale, C) uint8 digit tiles for each palette color (zero runtime masking)."""
    tiles_by_color: list[dict[str, np.ndarray]] = []
    masks = _SCALED_GLYPHS[scale]
    for bg, fg in zip(palette, fg_palette):
        ch_count = len(bg)
        bg_arr = np.array(bg, dtype=np.uint8)
        fg_arr = np.array(fg, dtype=np.uint8)
        color_tiles: dict[str, np.ndarray] = {}
        for ch, mask in masks.items():
            tile = np.empty((mask.shape[0], mask.shape[1], ch_count), dtype=np.uint8)
            tile[:] = bg_arr
            tile[mask] = fg_arr
            color_tiles[ch] = tile
        tiles_by_color.append(color_tiles)
    return tuple(tiles_by_color)


_DIGIT_TILES_RGB_2X = _build_prebaked_tiles(_PALETTE, _PALETTE_FG_RGB, scale=2)
_DIGIT_TILES_BGRA_2X = _build_prebaked_tiles(_PALETTE_BGRA, _PALETTE_FG_BGRA, scale=2)


@dataclass(frozen=True)
class SomElement:
    element_id: int
    name: str
    control_type: str
    automation_id: str
    bbox_norm: tuple[int, int, int, int]
    center_norm: tuple[int, int]
    is_enabled: bool
    interactive: bool
    foreground_hwnd: int = 0
    source: str = "com_uia"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_som_elements(
    elements: list[UiaElementInfo],
    *,
    ocr_elements: list[UiaElementInfo] | None = None,
    foreground_hwnd: int = 0,
    max_marks: int = 60,
    interactive_only: bool = False,
) -> list[SomElement]:
    """Selects, prioritizes, deduplicates, and assigns 1-based Set-of-Mark IDs to UIA + OCR elements."""
    ranked: list[tuple[int, UiaElementInfo]] = []
    for el in elements:
        x1, y1, x2, y2 = el.bbox_norm
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        is_inter = el.is_enabled and el.control_type in _INTERACTIVE_TYPES
        if interactive_only and not is_inter:
            continue
        has_label = bool((el.name or "").strip() or (el.automation_id or "").strip())
        if not is_inter and not has_label:
            continue
        # Priority: interactive+named (0) > interactive (1) > named non-interactive (2)
        prio = 0 if (is_inter and has_label) else (1 if is_inter else 2)
        ranked.append((prio, el))

    ranked.sort(key=lambda item: (item[0], item[1].bbox_norm[1], item[1].bbox_norm[0]))

    marks: list[SomElement] = []
    seen_centers: list[tuple[int, int, str]] = []
    for _prio, el in ranked:
        if len(marks) >= max_marks:
            break
        x1, y1, x2, y2 = el.bbox_norm
        cx = max(0, min(1000, (x1 + x2) // 2))
        cy = max(0, min(1000, (y1 + y2) // 2))
        # Skip duplicate wrappers pointing to essentially the same pixel & name
        dup = False
        for sx, sy, sname in seen_centers:
            if abs(cx - sx) <= 4 and abs(cy - sy) <= 4 and (el.name or "") == sname:
                dup = True
                break
        if dup:
            continue
        seen_centers.append((cx, cy, el.name or ""))
        marks.append(
            SomElement(
                element_id=len(marks) + 1,
                name=el.name,
                control_type=el.control_type,
                automation_id=el.automation_id,
                bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                center_norm=(cx, cy),
                is_enabled=el.is_enabled,
                interactive=(el.is_enabled and el.control_type in _INTERACTIVE_TYPES),
                foreground_hwnd=int(foreground_hwnd),
                source="com_uia",
            )
        )

    # Fuse non-overlapping Windows OCR elements (crucial for zero-UIA Canvas/Games/Store/PDFs)
    if ocr_elements and len(marks) < max_marks:
        uia_boxes = [m for m in marks if (m.name or "").strip()]
        ocr_sorted = sorted(ocr_elements, key=lambda e: (e.bbox_norm[1], e.bbox_norm[0]))
        for el in ocr_sorted:
            if len(marks) >= max_marks:
                break
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2 or not (el.name or "").strip():
                continue
            cx = max(0, min(1000, (x1 + x2) // 2))
            cy = max(0, min(1000, (y1 + y2) // 2))
            # Skip OCR boxes already covered by an existing named UIA element at the same spot
            covered = False
            for m in uia_boxes:
                mx1, my1, mx2, my2 = m.bbox_norm
                if mx1 <= cx <= mx2 and my1 <= cy <= my2:
                    covered = True
                    break
            if covered:
                continue
            marks.append(
                SomElement(
                    element_id=len(marks) + 1,
                    name=el.name,
                    control_type=el.control_type or "OcrText",
                    automation_id=el.automation_id or "win_ocr",
                    bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                    center_norm=(cx, cy),
                    is_enabled=True,
                    interactive=True,
                    foreground_hwnd=int(foreground_hwnd),
                    source="win_ocr",
                )
            )
    return marks


def _draw_rect_outline(
    arr: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, ...],
    thickness: int = 2,
) -> None:
    h, w, _ = arr.shape
    lx = max(0, min(w - 1, x1))
    rx = max(lx + 1, min(w, x2))
    ty = max(0, min(h - 1, y1))
    by = max(ty + 1, min(h, y2))
    t = max(1, thickness)
    arr[ty : min(by, ty + t), lx:rx] = color
    arr[max(ty, by - t) : by, lx:rx] = color
    arr[ty:by, lx : min(rx, lx + t)] = color
    arr[ty:by, max(lx, rx - t) : rx] = color


def _get_glyph_mask(ch: str, scale: int) -> np.ndarray | None:
    by_scale = _SCALED_GLYPHS.get(scale)
    if by_scale is not None:
        return by_scale.get(ch)
    base = _BASE_GLYPHS.get(ch)
    if base is None:
        return None
    return np.repeat(np.repeat(base, scale, axis=0), scale, axis=1)


def _draw_number_badge(
    arr: np.ndarray,
    x: int,
    y: int,
    number: int,
    bg_color: tuple[int, ...],
    *,
    fg_color: tuple[int, ...] | None = None,
    border_color: tuple[int, ...] | None = None,
    digit_tiles: dict[str, np.ndarray] | None = None,
    scale: int = 2,
) -> None:
    """Draws a crisp dark-outlined numeric pill badge at `(x, y)` using pre-baked glyph tiles."""
    h, w, ch_count = arr.shape
    text = str(number)
    glyph_w = 5 * scale
    glyph_h = 7 * scale
    gap = scale
    pad_x = 3
    pad_y = 2
    box_w = len(text) * glyph_w + max(0, len(text) - 1) * gap + pad_x * 2
    box_h = glyph_h + pad_y * 2

    lx = max(0, min(w - box_w, x))
    ty = max(0, min(h - box_h, y))
    rx = min(w, lx + box_w)
    by = min(h, ty + box_h)
    if rx <= lx or by <= ty:
        return

    b_col = border_color if border_color is not None else (_BORDER_BGRA if ch_count == 4 else _BORDER_RGB)
    arr[ty:by, lx:rx] = b_col
    if (rx - lx) > 2 and (by - ty) > 2:
        arr[ty + 1 : by - 1, lx + 1 : rx - 1] = bg_color

    cur_x = lx + pad_x
    base_y = ty + pad_y
    py1 = min(h, base_y + glyph_h)
    avail_h = py1 - base_y
    if avail_h <= 0:
        return

    if digit_tiles is not None:
        for ch in text:
            tile = digit_tiles.get(ch)
            if tile is None:
                continue
            px1 = min(w, cur_x + glyph_w)
            avail_w = px1 - cur_x
            if avail_w > 0:
                arr[base_y:py1, cur_x:px1] = tile[:avail_h, :avail_w]
            cur_x += glyph_w + gap
        return

    if fg_color is None:
        if ch_count == 4:
            lum = 0.299 * bg_color[2] + 0.587 * bg_color[1] + 0.114 * bg_color[0]
            fg_color = (16, 12, 10, 255) if lum >= 145 else (255, 255, 255, 255)
        else:
            lum = 0.299 * bg_color[0] + 0.587 * bg_color[1] + 0.114 * bg_color[2]
            fg_color = (10, 12, 16) if lum >= 145 else (255, 255, 255)

    for ch in text:
        mask = _get_glyph_mask(ch, scale)
        if mask is None:
            continue
        px1 = min(w, cur_x + glyph_w)
        avail_w = px1 - cur_x
        if avail_w > 0:
            patch = arr[base_y:py1, cur_x:px1]
            patch[mask[:avail_h, :avail_w]] = fg_color
        cur_x += glyph_w + gap


def _render_som_inplace(arr: np.ndarray, marks: list[SomElement], *, is_bgra: bool = False) -> np.ndarray:
    h, w, _ = arr.shape
    if h < 16 or w < 16 or not marks:
        return arr

    palette = _PALETTE_BGRA if is_bgra else _PALETTE
    fg_palette = _PALETTE_FG_BGRA if is_bgra else _PALETTE_FG_RGB
    tile_palette = _DIGIT_TILES_BGRA_2X if is_bgra else _DIGIT_TILES_RGB_2X
    border = _BORDER_BGRA if is_bgra else _BORDER_RGB
    plen = len(palette)
    sx = w / 1000.0
    sy = h / 1000.0

    for m in marks:
        pidx = (m.element_id - 1) % plen
        color = palette[pidx]
        x1 = int(round(m.bbox_norm[0] * sx))
        y1 = int(round(m.bbox_norm[1] * sy))
        x2 = int(round(m.bbox_norm[2] * sx))
        y2 = int(round(m.bbox_norm[3] * sy))
        _draw_rect_outline(arr, x1, y1, x2, y2, color=color, thickness=2)
        badge_y = y1 - 18 if y1 >= 18 else y1
        _draw_number_badge(
            arr,
            x1,
            badge_y,
            m.element_id,
            bg_color=color,
            fg_color=fg_palette[pidx],
            border_color=border,
            digit_tiles=tile_palette[pidx],
            scale=2,
        )
    return arr


def render_som_on_rgb(rgb: np.ndarray, marks: list[SomElement]) -> np.ndarray:
    """Returns a copy of `rgb` annotated with numbered Set-of-Mark bounding boxes & corner badges."""
    out = np.array(rgb, dtype=np.uint8, copy=True)
    return _render_som_inplace(out, marks, is_bgra=False)


def render_som_jpeg_base64(
    image_base64: str,
    marks: list[SomElement],
    *,
    quality: int = 82,
) -> tuple[str, float]:
    """Decodes base64 screenshot, draws Set-of-Mark annotations, re-encodes JPEG (returns `(b64, ms)`)."""
    t0 = time.perf_counter()
    raw = base64.b64decode(image_base64, validate=True)
    # Zero-channel-swap native BGRA fast path on Windows GDI+ (1 memcpy, draw in-place, direct encode)
    bgra = decode_image_bgra(raw)
    if bgra is not None:
        _render_som_inplace(bgra, marks, is_bgra=True)
        jpg = encode_jpeg_bgra(bgra, quality=quality)
    else:
        rgb = decode_image_rgb(raw)
        if not rgb.flags.writeable:
            rgb = np.array(rgb, dtype=np.uint8, copy=True)
        _render_som_inplace(rgb, marks, is_bgra=False)
        jpg = encode_jpeg_rgb(rgb, quality=quality)
    b64 = base64.b64encode(jpg).decode("ascii")
    return (b64, round((time.perf_counter() - t0) * 1000.0, 2))

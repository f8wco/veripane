"""Windows Smart-App-Control-safe Visual Set-of-Mark (SoM) renderer & element_id resolver.

Renders crisp numbered bounding boxes (`1`, `2`, `3`, ...) directly onto the JPEG sent to
external AI / VLM callers using pure `numpy` + Microsoft-signed `gdiplus.dll` (zero Pillow,
zero unsigned `.pyd`, zero on-screen overlay clutter).
"""

from __future__ import annotations

import base64
import time
from dataclasses import dataclass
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

# Pre-packed uint32 little-endian BGRA palette & complete pre-rendered badge tiles (1..120)
# Eliminates 360+ NumPy tuple-broadcast allocations & per-digit loops on every Set-of-Mark frame!
def _pack_bgra_u32(c: tuple[int, int, int, int]) -> np.uint32:
    return np.uint32(c[0] | (c[1] << 8) | (c[2] << 16) | (c[3] << 24))


_PALETTE_BGRA_U32: tuple[np.uint32, ...] = tuple(_pack_bgra_u32(c) for c in _PALETTE_BGRA)
_BORDER_BGRA_U32: np.uint32 = _pack_bgra_u32(_BORDER_BGRA)


def _prebake_complete_badges_bgra_u32(max_id: int = 120) -> tuple[np.ndarray, ...]:
    """Pre-renders complete (18, box_w) uint32 BGRA badge pills for element IDs 1..max_id."""
    scale = 2
    glyph_w = 5 * scale
    glyph_h = 7 * scale
    gap = scale
    pad_x = 3
    pad_y = 2
    box_h = glyph_h + pad_y * 2
    plen = len(_PALETTE_BGRA)
    badges: list[np.ndarray] = [np.empty((0, 0), dtype=np.uint32)]  # 0 unused (1-based IDs)
    for num in range(1, max_id + 1):
        pidx = (num - 1) % plen
        text = str(num)
        box_w = len(text) * glyph_w + max(0, len(text) - 1) * gap + pad_x * 2
        badge = np.empty((box_h, box_w, 4), dtype=np.uint8)
        badge[:, :] = _BORDER_BGRA
        badge[1 : box_h - 1, 1 : box_w - 1] = _PALETTE_BGRA[pidx]
        tiles = _DIGIT_TILES_BGRA_2X[pidx]
        cur_x = pad_x
        for ch in text:
            badge[pad_y : pad_y + glyph_h, cur_x : cur_x + glyph_w] = tiles[ch]
            cur_x += glyph_w + gap
        badges.append(np.ascontiguousarray(badge).view(np.uint32).reshape(box_h, box_w))
    return tuple(badges)


_PALETTE_RGB_ARR: tuple[np.ndarray, ...] = tuple(np.array(c, dtype=np.uint8) for c in _PALETTE)
_PALETTE_BGRA_ARR: tuple[np.ndarray, ...] = tuple(np.array(c, dtype=np.uint8) for c in _PALETTE_BGRA)


def _prebake_complete_badges_rgb(max_id: int = 120) -> tuple[np.ndarray, ...]:
    """Pre-renders complete (18, box_w, 3) uint8 RGB badge pills for element IDs 1..max_id."""
    scale = 2
    glyph_w = 5 * scale
    glyph_h = 7 * scale
    gap = scale
    pad_x = 3
    pad_y = 2
    box_h = glyph_h + pad_y * 2
    plen = len(_PALETTE)
    badges: list[np.ndarray] = [np.empty((0, 0, 3), dtype=np.uint8)]  # 0 unused (1-based IDs)
    for num in range(1, max_id + 1):
        pidx = (num - 1) % plen
        text = str(num)
        box_w = len(text) * glyph_w + max(0, len(text) - 1) * gap + pad_x * 2
        badge = np.empty((box_h, box_w, 3), dtype=np.uint8)
        badge[:, :] = _BORDER_RGB
        badge[1 : box_h - 1, 1 : box_w - 1] = _PALETTE[pidx]
        tiles = _DIGIT_TILES_RGB_2X[pidx]
        cur_x = pad_x
        for ch in text:
            badge[pad_y : pad_y + glyph_h, cur_x : cur_x + glyph_w] = tiles[ch]
            cur_x += glyph_w + gap
        badges.append(np.ascontiguousarray(badge))
    return tuple(badges)


_BADGES_BGRA_U32_2X: tuple[np.ndarray, ...] = _prebake_complete_badges_bgra_u32(120)
_BADGES_RGB_2X: tuple[np.ndarray, ...] = _prebake_complete_badges_rgb(120)


@dataclass(slots=True)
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
        return {
            "element_id": self.element_id,
            "name": self.name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "center_norm": self.center_norm,
            "is_enabled": self.is_enabled,
            "interactive": self.interactive,
            "foreground_hwnd": self.foreground_hwnd,
            "source": self.source,
        }


def build_som_elements(
    elements: list[UiaElementInfo],
    *,
    ocr_elements: list[UiaElementInfo] | None = None,
    foreground_hwnd: int = 0,
    max_marks: int = 60,
    interactive_only: bool = False,
) -> list[SomElement]:
    """Selects, prioritizes, deduplicates, and assigns 1-based Set-of-Mark IDs to UIA + OCR elements."""
    inter_types = _INTERACTIVE_TYPES
    b0: list[tuple[int, int, tuple[int, int, int, int], int, int, int, int, str, str, str, bool, bool]] = []
    b1: list[tuple[int, int, tuple[int, int, int, int], int, int, int, int, str, str, str, bool, bool]] = []
    b2: list[tuple[int, int, tuple[int, int, int, int], int, int, int, int, str, str, str, bool, bool]] = []
    a0, a1, a2 = b0.append, b1.append, b2.append

    for idx, el in enumerate(elements):
        bn = el.bbox_norm
        x1, y1, x2, y2 = bn
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        en = el.is_enabled
        ct = el.control_type
        is_inter = en and (ct in inter_types)
        if interactive_only and not is_inter:
            continue
        ename = el.name
        aid = el.automation_id
        if ename and ename[0] > " ":
            has_label = True
        elif aid and aid[0] > " ":
            has_label = True
        elif (ename and ename.strip()) or (aid and aid.strip()):
            has_label = True
        else:
            has_label = False
        if not is_inter and not has_label:
            continue
        # Single 30-bit CPython PyLong sort key `(y1 << 12) + x1 + 2048` + pre-unpacked fields
        tup = ((y1 << 12) + x1 + 2048, idx, bn, x1, y1, x2, y2, ename, ct, aid, en, is_inter)
        if is_inter:
            if has_label:
                a0(tup)
            else:
                a1(tup)
        else:
            a2(tup)

    marks: list[SomElement] = []
    fg_h = int(foreground_hwnd)
    # 3-tier adaptive per-name duplicate suppression:
    # Tier 1 (`seen_single`): 0 list/tuple allocs for unique names (~90% of controls) via packed `(cx<<11)|cy`!
    # Tier 2 (`seen_list`) & Tier 3 (`seen_grid`) are allocated lazily ONLY on duplicate names.
    seen_single: dict[str, int] = {}
    seen_list_by_name: dict[str, list[tuple[int, int]]] | None = None
    seen_grid_by_name: dict[str, dict[tuple[int, int], list[tuple[int, int]]]] | None = None
    marks_append = marks.append
    som_cls = SomElement
    mark_id = 0

    for bucket in (b0, b1, b2):
        if mark_id >= max_marks:
            break
        if not bucket:
            continue
        if len(bucket) > 1:
            bucket.sort()
        for _sk, _idx, bn, x1, y1, x2, y2, ename, ct, aid, en, is_inter in bucket:
            if mark_id >= max_marks:
                break
            cx = (x1 + x2) >> 1
            if cx < 0:
                cx = 0
            elif cx > 1000:
                cx = 1000
            cy = (y1 + y2) >> 1
            if cy < 0:
                cy = 0
            elif cy > 1000:
                cy = 1000
            kname = ename or ""

            prev_pk = seen_single.get(kname)
            if prev_pk is None:
                seen_single[kname] = (cx << 11) | cy
            elif prev_pk >= 0:
                sx = prev_pk >> 11
                sy = prev_pk & 2047
                if -4 <= (cx - sx) <= 4 and -4 <= (cy - sy) <= 4:
                    continue
                seen_single[kname] = -1
                if seen_list_by_name is None:
                    seen_list_by_name = {}
                seen_list_by_name[kname] = [(sx, sy), (cx, cy)]
            else:
                pts = seen_list_by_name.get(kname) if seen_list_by_name is not None else None
                if pts is not None:
                    dup = False
                    for sx, sy in pts:
                        if -4 <= (cx - sx) <= 4 and -4 <= (cy - sy) <= 4:
                            dup = True
                            break
                    if dup:
                        continue
                    pts.append((cx, cy))
                    if len(pts) > 16:
                        grid: dict[tuple[int, int], list[tuple[int, int]]] = {}
                        for px, py in pts:
                            grid.setdefault((px // 5, py // 5), []).append((px, py))
                        if seen_grid_by_name is None:
                            seen_grid_by_name = {}
                        seen_grid_by_name[kname] = grid
                        del seen_list_by_name[kname]
                else:
                    assert seen_grid_by_name is not None
                    grid = seen_grid_by_name[kname]
                    bx = cx // 5
                    by = cy // 5
                    dup = False
                    for ox in (-1, 0, 1):
                        gx = bx + ox
                        for oy in (-1, 0, 1):
                            cell = grid.get((gx, by + oy))
                            if cell is not None:
                                for sx, sy in cell:
                                    if -4 <= (cx - sx) <= 4 and -4 <= (cy - sy) <= 4:
                                        dup = True
                                        break
                            if dup:
                                break
                        if dup:
                            break
                    if dup:
                        continue
                    grid.setdefault((bx, by), []).append((cx, cy))

            mark_id += 1
            marks_append(
                som_cls(
                    mark_id,
                    ename,
                    ct,
                    aid,
                    bn if type(x1) is int else (int(x1), int(y1), int(x2), int(y2)),
                    (cx, cy),
                    en,
                    is_inter,
                    fg_h,
                    "com_uia",
                )
            )

    # Fuse non-overlapping Windows OCR elements using a 32-band vertical spatial index
    if ocr_elements and mark_id < max_marks:
        band_boxes: list[list[tuple[int, int, int, int]]] = [[] for _ in range(32)]
        has_uia_boxes = False
        for m in marks:
            mn = m.name
            if mn and (mn[0] > " " or mn.strip()):
                mx1, my1, mx2, my2 = m.bbox_norm
                b_lo = my1 >> 5
                if b_lo < 0:
                    b_lo = 0
                elif b_lo > 31:
                    b_lo = 31
                b_hi = my2 >> 5
                if b_hi < 0:
                    b_hi = 0
                elif b_hi > 31:
                    b_hi = 31
                box_t = (mx1, my1, mx2, my2)
                for bi in range(b_lo, b_hi + 1):
                    band_boxes[bi].append(box_t)
                has_uia_boxes = True

        ocr_ranked: list[tuple[int, int, tuple[int, int, int, int], int, int, int, int, str, str, str]] = []
        ocr_append = ocr_ranked.append
        for idx, el in enumerate(ocr_elements):
            bn = el.bbox_norm
            x1, y1, x2, y2 = bn
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            onm = el.name
            if not (onm and (onm[0] > " " or onm.strip())):
                continue
            ocr_append(((y1 << 12) + x1 + 2048, idx, bn, x1, y1, x2, y2, onm, el.control_type or "OcrText", el.automation_id or "win_ocr"))
        if len(ocr_ranked) > 1:
            ocr_ranked.sort()

        for _osk, _idx, bn, x1, y1, x2, y2, onm, oct_s, oaid in ocr_ranked:
            if mark_id >= max_marks:
                break
            cx = (x1 + x2) >> 1
            if cx < 0:
                cx = 0
            elif cx > 1000:
                cx = 1000
            cy = (y1 + y2) >> 1
            if cy < 0:
                cy = 0
            elif cy > 1000:
                cy = 1000
            if has_uia_boxes:
                b_idx = cy >> 5
                if b_idx > 31:
                    b_idx = 31
                covered = False
                for mx1, my1, mx2, my2 in band_boxes[b_idx]:
                    if mx1 <= cx <= mx2 and my1 <= cy <= my2:
                        covered = True
                        break
                if covered:
                    continue
            mark_id += 1
            marks_append(
                som_cls(
                    mark_id,
                    onm,
                    oct_s,
                    oaid,
                    bn if type(x1) is int else (int(x1), int(y1), int(x2), int(y2)),
                    (cx, cy),
                    True,
                    True,
                    fg_h,
                    "win_ocr",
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

    sx = w / 1000.0
    sy = h / 1000.0

    # Zero-allocation uint32 BGRA fast path: scalar 32-bit border fills + single-slice pre-baked badge blit!
    if is_bgra and arr.flags.c_contiguous and arr.shape[2] == 4:
        u32 = arr.view(np.uint32).reshape(h, w)
        pal_u32 = _PALETTE_BGRA_U32
        plen = len(pal_u32)
        badges = _BADGES_BGRA_U32_2X
        max_prebaked = len(badges) - 1
        w_m1 = w - 1
        h_m1 = h - 1
        for m in marks:
            eid = m.element_id
            pidx = (eid - 1) % plen
            col = pal_u32[pidx]
            bx1, by1, bx2, by2 = m.bbox_norm
            x1 = int(round(bx1 * sx))
            y1 = int(round(by1 * sy))
            x2 = int(round(bx2 * sx))
            y2 = int(round(by2 * sy))

            lx = 0 if x1 < 0 else (w_m1 if x1 > w_m1 else x1)
            rx = lx + 1 if x2 <= lx else (w if x2 > w else x2)
            ty = 0 if y1 < 0 else (h_m1 if y1 > h_m1 else y1)
            by = ty + 1 if y2 <= ty else (h if y2 > h else y2)
            t_by = ty + 2 if ty + 2 < by else by
            b_ty = by - 2 if by - 2 > ty else ty
            l_rx = lx + 2 if lx + 2 < rx else rx
            r_lx = rx - 2 if rx - 2 > lx else lx
            u32[ty:t_by, lx:rx] = col
            u32[b_ty:by, lx:rx] = col
            u32[ty:by, lx:l_rx] = col
            u32[ty:by, r_lx:rx] = col

            badge_y = y1 - 18 if y1 >= 18 else y1
            if 1 <= eid <= max_prebaked:
                badge = badges[eid]
                bh, bw = badge.shape
                blx = 0 if x1 < 0 else (w - bw if x1 > w - bw else x1)
                if blx < 0:
                    blx = 0
                bty = 0 if badge_y < 0 else (h - bh if badge_y > h - bh else badge_y)
                if bty < 0:
                    bty = 0
                brx = blx + bw if blx + bw <= w else w
                bby = bty + bh if bty + bh <= h else h
                if brx > blx and bby > bty:
                    u32[bty:bby, blx:brx] = badge[: bby - bty, : brx - blx]
            else:
                _draw_number_badge(
                    arr,
                    x1,
                    badge_y,
                    eid,
                    bg_color=_PALETTE_BGRA[pidx],
                    fg_color=_PALETTE_FG_BGRA[pidx],
                    border_color=_BORDER_BGRA,
                    digit_tiles=_DIGIT_TILES_BGRA_2X[pidx],
                    scale=2,
                )
        return arr

    # Fast RGB path using pre-cached uint8 palette arrays + pre-baked complete badge pills (1..120)!
    if not is_bgra and arr.shape[2] == 3:
        pal_arr = _PALETTE_RGB_ARR
        plen = len(pal_arr)
        badges_rgb = _BADGES_RGB_2X
        max_prebaked = len(badges_rgb) - 1
        w_m1 = w - 1
        h_m1 = h - 1
        for m in marks:
            eid = m.element_id
            pidx = (eid - 1) % plen
            col_arr = pal_arr[pidx]
            bx1, by1, bx2, by2 = m.bbox_norm
            x1 = int(round(bx1 * sx))
            y1 = int(round(by1 * sy))
            x2 = int(round(bx2 * sx))
            y2 = int(round(by2 * sy))

            lx = 0 if x1 < 0 else (w_m1 if x1 > w_m1 else x1)
            rx = lx + 1 if x2 <= lx else (w if x2 > w else x2)
            ty = 0 if y1 < 0 else (h_m1 if y1 > h_m1 else y1)
            by = ty + 1 if y2 <= ty else (h if y2 > h else y2)
            t_by = ty + 2 if ty + 2 < by else by
            b_ty = by - 2 if by - 2 > ty else ty
            l_rx = lx + 2 if lx + 2 < rx else rx
            r_lx = rx - 2 if rx - 2 > lx else lx
            arr[ty:t_by, lx:rx] = col_arr
            arr[b_ty:by, lx:rx] = col_arr
            arr[ty:by, lx:l_rx] = col_arr
            arr[ty:by, r_lx:rx] = col_arr

            badge_y = y1 - 18 if y1 >= 18 else y1
            if 1 <= eid <= max_prebaked:
                badge = badges_rgb[eid]
                bh, bw, _ = badge.shape
                blx = 0 if x1 < 0 else (w - bw if x1 > w - bw else x1)
                if blx < 0:
                    blx = 0
                bty = 0 if badge_y < 0 else (h - bh if badge_y > h - bh else badge_y)
                if bty < 0:
                    bty = 0
                brx = blx + bw if blx + bw <= w else w
                bby = bty + bh if bty + bh <= h else h
                if brx > blx and bby > bty:
                    arr[bty:bby, blx:brx] = badge[: bby - bty, : brx - blx]
            else:
                _draw_number_badge(
                    arr,
                    x1,
                    badge_y,
                    eid,
                    bg_color=_PALETTE[pidx],
                    fg_color=_PALETTE_FG_RGB[pidx],
                    border_color=_BORDER_RGB,
                    digit_tiles=_DIGIT_TILES_RGB_2X[pidx],
                    scale=2,
                )
        return arr

    palette = _PALETTE_BGRA if is_bgra else _PALETTE
    fg_palette = _PALETTE_FG_BGRA if is_bgra else _PALETTE_FG_RGB
    tile_palette = _DIGIT_TILES_BGRA_2X if is_bgra else _DIGIT_TILES_RGB_2X
    border = _BORDER_BGRA if is_bgra else _BORDER_RGB
    plen = len(palette)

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
    out = rgb.copy() if rgb.dtype == np.uint8 else np.array(rgb, dtype=np.uint8, copy=True)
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

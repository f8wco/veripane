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

from veripane_brain.image_codec import decode_image_base64_rgb, encode_jpeg_rgb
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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_som_elements(
    elements: list[UiaElementInfo],
    *,
    foreground_hwnd: int = 0,
    max_marks: int = 60,
    interactive_only: bool = False,
) -> list[SomElement]:
    """Selects, prioritizes, deduplicates, and assigns 1-based Set-of-Mark IDs to UIA elements."""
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
            )
        )
    return marks


def _draw_rect_outline(
    arr: np.ndarray,
    x1: int,
    y1: int,
    x2: int,
    y2: int,
    color: tuple[int, int, int],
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


def _draw_number_badge(
    arr: np.ndarray,
    x: int,
    y: int,
    number: int,
    bg_color: tuple[int, int, int],
    scale: int = 2,
) -> None:
    """Draws a crisp dark-outlined numeric pill badge at `(x, y)` using built-in 5x7 glyphs."""
    h, w, _ = arr.shape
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

    # Dark 1px border + colored fill for maximum readability on both light & dark themes
    arr[ty:by, lx:rx] = (15, 23, 42)
    if (rx - lx) > 2 and (by - ty) > 2:
        arr[ty + 1 : by - 1, lx + 1 : rx - 1] = bg_color

    # Choose crisp black or white ink by perceived luminance
    lum = 0.299 * bg_color[0] + 0.587 * bg_color[1] + 0.114 * bg_color[2]
    fg_color = (10, 12, 16) if lum >= 145 else (255, 255, 255)

    cur_x = lx + pad_x
    base_y = ty + pad_y
    for ch in text:
        rows = _DIGITS_5X7.get(ch)
        if rows is None:
            continue
        for r_idx, row in enumerate(rows):
            py0 = base_y + r_idx * scale
            py1 = min(h, py0 + scale)
            if py0 >= h:
                break
            for c_idx, bit in enumerate(row):
                if bit == "1":
                    px0 = cur_x + c_idx * scale
                    px1 = min(w, px0 + scale)
                    if px0 < w:
                        arr[py0:py1, px0:px1] = fg_color
        cur_x += glyph_w + gap


def render_som_on_rgb(rgb: np.ndarray, marks: list[SomElement]) -> np.ndarray:
    """Returns a copy of `rgb` annotated with numbered Set-of-Mark bounding boxes & corner badges."""
    out = np.array(rgb, dtype=np.uint8, copy=True)
    h, w, _ = out.shape
    if h < 16 or w < 16 or not marks:
        return out

    for m in marks:
        color = _PALETTE[(m.element_id - 1) % len(_PALETTE)]
        x1 = int(round(m.bbox_norm[0] * w / 1000.0))
        y1 = int(round(m.bbox_norm[1] * h / 1000.0))
        x2 = int(round(m.bbox_norm[2] * w / 1000.0))
        y2 = int(round(m.bbox_norm[3] * h / 1000.0))
        _draw_rect_outline(out, x1, y1, x2, y2, color=color, thickness=2)
        badge_y = y1 - 18 if y1 >= 18 else y1
        _draw_number_badge(out, x1, badge_y, m.element_id, bg_color=color, scale=2)
    return out


def render_som_jpeg_base64(
    image_base64: str,
    marks: list[SomElement],
    *,
    quality: int = 82,
) -> tuple[str, float]:
    """Decodes base64 screenshot, draws Set-of-Mark annotations, re-encodes JPEG (returns `(b64, ms)`)."""
    t0 = time.perf_counter()
    rgb = decode_image_base64_rgb(image_base64)
    annotated = render_som_on_rgb(rgb, marks)
    jpg = encode_jpeg_rgb(annotated, quality=quality)
    b64 = base64.b64encode(jpg).decode("ascii")
    return (b64, round((time.perf_counter() - t0) * 1000.0, 2))

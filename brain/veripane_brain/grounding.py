from __future__ import annotations

from dataclasses import dataclass

from veripane_brain.protocol import (
    Action,
    ClickAction,
    MoveAction,
    ScrollAction,
    UiaElementInfo,
)

INTERACTIVE_UIA_TYPES: frozenset[str] = frozenset(
    {
        "Button",
        "CheckBox",
        "ComboBox",
        "Edit",
        "Hyperlink",
        "ListItem",
        "MenuItem",
        "RadioButton",
        "Slider",
        "SplitButton",
        "TabItem",
        "TreeItem",
    }
)


@dataclass(frozen=True, slots=True)
class GroundedAction:
    action: Action
    matched_uia: UiaElementInfo | None = None
    snapped_via_uia: bool = False
    refined_via_crop: bool = False


def _point_in_box(x: int, y: int, box: tuple[int, int, int, int], margin: int = 0) -> bool:
    x1, y1, x2, y2 = box
    return (x1 - margin) <= x <= (x2 + margin) and (y1 - margin) <= y <= (y2 + margin)


def _dist_sq(ax: int, ay: int, bx: int, by: int) -> int:
    dx = ax - bx
    dy = ay - by
    return dx * dx + dy * dy


def find_matching_uia_element(
    x: int,
    y: int,
    uia_elements: list[UiaElementInfo],
    target_text: str = "",
    proximity_margin: int = 28,
) -> UiaElementInfo | None:
    """Finds the best enabled UIA control matching the model's visual point and optional target text.

    Single-pass zero-allocation O(N) selector (100% tie-break identical to multi-list sort):
      1. If `target_text` is provided and matches a nearby UIA element's name/automation_id, prefer it.
      2. Otherwise, choose the smallest-area interactive UIA bounding box enclosing `(x, y)`.
      3. Next, closest interactive UIA element within `proximity_margin`.
      4. Finally, fall back to smallest enclosing enabled UIA element so Gatekeeper sees its native text.
    """
    if not uia_elements:
        return None

    inter_types = INTERACTIVE_UIA_TYPES
    norm_target = target_text.strip().lower() if target_text else ""
    x_m120 = x - 120
    x_p120 = x + 120
    y_m120 = y - 120
    y_p120 = y + 120
    x_mm = x - proximity_margin
    x_pm = x + proximity_margin
    y_mm = y - proximity_margin
    y_pm = y + proximity_margin

    best_text: UiaElementInfo | None = None
    best_text_key: tuple[int, int, int] | None = None

    best_enc_inter: UiaElementInfo | None = None
    best_enc_inter_key: tuple[int, int] | None = None

    best_near_inter: UiaElementInfo | None = None
    best_near_inter_key: tuple[int, int] | None = None

    best_enc_any: UiaElementInfo | None = None
    best_enc_any_area: int = 0

    for e in uia_elements:
        if not e.is_enabled:
            continue
        x1, y1, x2, y2 = e.bbox_norm

        # Priority 1: text-matched element within 120-unit visual neighborhood
        if norm_target and x1 <= x_p120 and x2 >= x_m120 and y1 <= y_p120 and y2 >= y_m120:
            nm = e.name
            aid = e.automation_id
            if (nm and norm_target in nm.lower()) or (aid and norm_target == aid.lower()):
                dx = x - ((x1 + x2) >> 1)
                dy = y - ((y1 + y2) >> 1)
                w = x2 - x1
                h = y2 - y1
                tkey = (
                    0 if e.control_type in inter_types else 1,
                    dx * dx + dy * dy,
                    (w if w > 0 else 0) * (h if h > 0 else 0),
                )
                if best_text_key is None or tkey < best_text_key:
                    best_text_key = tkey
                    best_text = e
                continue

        # Once a Tier-1 nearby text hit exists, lower-priority spatial fallbacks can never win!
        if best_text is not None:
            continue

        # Fast spatial reject: cannot be inside or within proximity_margin
        if x1 > x_pm or x2 < x_mm or y1 > y_pm or y2 < y_mm:
            continue

        enclosed = x1 <= x <= x2 and y1 <= y <= y2
        if e.control_type in inter_types:
            dx = x - ((x1 + x2) >> 1)
            dy = y - ((y1 + y2) >> 1)
            dsq = dx * dx + dy * dy
            w = x2 - x1
            h = y2 - y1
            area = (w if w > 0 else 0) * (h if h > 0 else 0)
            if enclosed:
                ekey = (area, dsq)
                if best_enc_inter_key is None or ekey < best_enc_inter_key:
                    best_enc_inter_key = ekey
                    best_enc_inter = e
            elif best_enc_inter is None:
                nkey = (dsq, area)
                if best_near_inter_key is None or nkey < best_near_inter_key:
                    best_near_inter_key = nkey
                    best_near_inter = e
        elif enclosed and best_enc_inter is None and best_near_inter is None:
            w = x2 - x1
            h = y2 - y1
            area = (w if w > 0 else 0) * (h if h > 0 else 0)
            if best_enc_any is None or area < best_enc_any_area:
                best_enc_any_area = area
                best_enc_any = e

    if best_text is not None:
        return best_text
    if best_enc_inter is not None:
        return best_enc_inter
    if best_near_inter is not None:
        return best_near_inter
    return best_enc_any


def snap_action_with_uia(
    action: Action,
    uia_elements: list[UiaElementInfo],
    target_text: str = "",
) -> GroundedAction:
    """Applies Windows UIA semantic tree snapping to point-based actions when matched."""
    if not isinstance(action, (ClickAction, MoveAction, ScrollAction)):
        return GroundedAction(action=action)

    matched = find_matching_uia_element(action.x, action.y, uia_elements, target_text=target_text)
    if matched is None:
        return GroundedAction(action=action)

    x1, y1, x2, y2 = matched.bbox_norm
    cx = (x1 + x2) >> 1
    cy = (y1 + y2) >> 1
    if cx == action.x and cy == action.y:
        return GroundedAction(action=action, matched_uia=matched, snapped_via_uia=False)
    snapped_action = action.model_copy(update={"x": cx, "y": cy})
    return GroundedAction(
        action=snapped_action,
        matched_uia=matched,
        snapped_via_uia=True,
    )


def compute_zoom_roi(
    x_norm: int,
    y_norm: int,
    radius_norm: int = 160,
) -> tuple[int, int, int, int]:
    """Computes a clamped [x1, y1, x2, y2] ROI crop box centered around `(x_norm, y_norm)`."""
    r = max(40, min(400, radius_norm))
    x1 = max(0, x_norm - r)
    y1 = max(0, y_norm - r)
    x2 = min(1000, x_norm + r)
    y2 = min(1000, y_norm + r)
    # Maintain full crop span near edges
    if x2 - x1 < 2 * r:
        if x1 == 0:
            x2 = min(1000, 2 * r)
        elif x2 == 1000:
            x1 = max(0, 1000 - 2 * r)
    if y2 - y1 < 2 * r:
        if y1 == 0:
            y2 = min(1000, 2 * r)
        elif y2 == 1000:
            y1 = max(0, 1000 - 2 * r)
    return (x1, y1, x2, y2)


def remap_crop_point_to_screen(
    crop_x_norm: int,
    crop_y_norm: int,
    crop_box_norm: tuple[int, int, int, int],
) -> tuple[int, int]:
    """Maps a Stage-2 refined point [0, 1000] inside `crop_box_norm` back to full-monitor [0, 1000]."""
    x1, y1, x2, y2 = crop_box_norm
    cx = max(0, min(1000, crop_x_norm)) / 1000.0
    cy = max(0, min(1000, crop_y_norm)) / 1000.0
    sx = int(round(x1 + cx * (x2 - x1)))
    sy = int(round(y1 + cy * (y2 - y1)))
    return (max(0, min(1000, sx)), max(0, min(1000, sy)))

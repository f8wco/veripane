from __future__ import annotations

from dataclasses import dataclass

from veripane_brain.protocol import (
    Action,
    ClickAction,
    MoveAction,
    ScrollAction,
    UiaElementInfo,
)

INTERACTIVE_UIA_TYPES = {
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


@dataclass(frozen=True)
class GroundedAction:
    action: Action
    matched_uia: UiaElementInfo | None = None
    snapped_via_uia: bool = False
    refined_via_crop: bool = False


def _point_in_box(x: int, y: int, box: tuple[int, int, int, int], margin: int = 0) -> bool:
    x1, y1, x2, y2 = box
    return (x1 - margin) <= x <= (x2 + margin) and (y1 - margin) <= y <= (y2 + margin)


def _dist_sq(ax: int, ay: int, bx: int, by: int) -> int:
    return (ax - bx) ** 2 + (ay - by) ** 2


def find_matching_uia_element(
    x: int,
    y: int,
    uia_elements: list[UiaElementInfo],
    target_text: str = "",
    proximity_margin: int = 28,
) -> UiaElementInfo | None:
    """Finds the best enabled UIA control matching the model's visual point and optional target text.

    Strategy:
      1. If `target_text` is provided and matches a nearby UIA element's name/automation_id, prefer it.
      2. Otherwise, choose the smallest-area interactive UIA bounding box enclosing `(x, y)`.
      3. Finally, fall back to any enclosing enabled UIA element (even non-button) so Gatekeeper
         still sees its native text label!
    """
    enabled = [e for e in uia_elements if e.is_enabled]
    if not enabled:
        return None

    norm_target = target_text.strip().lower()
    if norm_target:
        text_matches = [
            e
            for e in enabled
            if (e.name and norm_target in e.name.lower())
            or (e.automation_id and norm_target == e.automation_id.lower())
        ]
        # Prefer a text-matched element within a reasonable visual neighborhood (120/1000 ~ 12% of screen)
        nearby_text = [
            e
            for e in text_matches
            if _point_in_box(x, y, e.bbox_norm, margin=120)
        ]
        if nearby_text:
            nearby_text.sort(
                key=lambda e: (
                    0 if e.control_type in INTERACTIVE_UIA_TYPES else 1,
                    _dist_sq(x, y, *e.center_norm),
                    e.area_norm,
                )
            )
            return nearby_text[0]

    # Smallest interactive UIA control containing (x, y) (or within tight snap margin)
    enclosing_interactive = [
        e
        for e in enabled
        if e.control_type in INTERACTIVE_UIA_TYPES
        and _point_in_box(x, y, e.bbox_norm, margin=0)
    ]
    if enclosing_interactive:
        enclosing_interactive.sort(key=lambda e: (e.area_norm, _dist_sq(x, y, *e.center_norm)))
        return enclosing_interactive[0]

    near_interactive = [
        e
        for e in enabled
        if e.control_type in INTERACTIVE_UIA_TYPES
        and _point_in_box(x, y, e.bbox_norm, margin=proximity_margin)
    ]
    if near_interactive:
        near_interactive.sort(key=lambda e: (_dist_sq(x, y, *e.center_norm), e.area_norm))
        return near_interactive[0]

    enclosing_any = [e for e in enabled if _point_in_box(x, y, e.bbox_norm, margin=0)]
    if enclosing_any:
        enclosing_any.sort(key=lambda e: e.area_norm)
        return enclosing_any[0]

    return None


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

    cx, cy = matched.center_norm
    snapped_action = action.model_copy(update={"x": cx, "y": cy})
    return GroundedAction(
        action=snapped_action,
        matched_uia=matched,
        snapped_via_uia=(cx != action.x or cy != action.y),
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

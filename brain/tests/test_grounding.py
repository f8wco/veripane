from veripane_brain.grounding import (
    compute_zoom_roi,
    remap_crop_point_to_screen,
    snap_action_with_uia,
)
from veripane_brain.protocol import ClickAction, UiaElementInfo


def _sample_elements() -> list[UiaElementInfo]:
    return [
        UiaElementInfo(
            name="Main Toolbar",
            control_type="Pane",
            automation_id="Toolbar",
            bbox_norm=(0, 0, 1000, 120),
            bbox_px=(0, 0, 1920, 130),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="Save",
            control_type="Button",
            automation_id="BtnSave",
            bbox_norm=(100, 40, 160, 80),
            bbox_px=(192, 43, 307, 86),
            is_enabled=True,
        ),
        UiaElementInfo(
            name="Cancel",
            control_type="Button",
            automation_id="BtnCancel",
            bbox_norm=(170, 40, 230, 80),
            bbox_px=(326, 43, 442, 86),
            is_enabled=True,
        ),
    ]


def test_uia_snaps_slightly_offset_click_to_exact_button_center():
    elems = _sample_elements()
    # Model clicked slightly off-center near the Save button edge (105, 78)
    raw_click = ClickAction(x=105, y=78)
    grounded = snap_action_with_uia(raw_click, elems, target_text="Save")

    assert grounded.matched_uia is not None
    assert grounded.matched_uia.name == "Save"
    assert grounded.snapped_via_uia is True
    assert (grounded.action.x, grounded.action.y) == (130, 60)


def test_uia_prefers_smallest_interactive_control_over_parent_pane():
    elems = _sample_elements()
    raw_click = ClickAction(x=180, y=50)
    grounded = snap_action_with_uia(raw_click, elems, target_text="")

    assert grounded.matched_uia is not None
    assert grounded.matched_uia.name == "Cancel"
    assert (grounded.action.x, grounded.action.y) == (200, 60)


def test_pure_vision_fallback_when_no_uia_elements_exist():
    raw_click = ClickAction(x=742, y=618)
    grounded = snap_action_with_uia(raw_click, [], target_text="Canvas Icon")
    assert grounded.matched_uia is None
    assert grounded.snapped_via_uia is False
    assert (grounded.action.x, grounded.action.y) == (742, 618)


def test_zoom_roi_and_stage2_crop_coordinate_remapping():
    # Near top-left edge: maintains full span without negative coordinates
    box = compute_zoom_roi(40, 50, radius_norm=150)
    assert box == (0, 0, 300, 300)

    # Interior ROI: [340, 240, 660, 560]
    box2 = compute_zoom_roi(500, 400, radius_norm=160)
    assert box2 == (340, 240, 660, 560)

    # Stage-2 refined point at (500, 500) inside crop maps back to (500, 400)
    assert remap_crop_point_to_screen(500, 500, box2) == (500, 400)
    # Top-left corner of crop maps to (340, 240)
    assert remap_crop_point_to_screen(0, 0, box2) == (340, 240)
    # Bottom-right corner of crop maps to (660, 560)
    assert remap_crop_point_to_screen(1000, 1000, box2) == (660, 560)

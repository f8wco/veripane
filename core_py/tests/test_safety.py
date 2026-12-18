from veripane_core_py.safety import HumanOverrideDetector, SafetyController
from veripane_core_py.win32_types import (
    LLKHF_INJECTED,
    LLMHF_INJECTED,
    LLMHF_LOWER_IL_INJECTED,
    VK_ESCAPE,
)


def test_injected_mouse_events_never_trigger_override():
    det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
    assert det.on_mouse_event(100, 100, LLMHF_INJECTED, True, False) is None
    assert det.on_mouse_event(900, 900, LLMHF_INJECTED, True, False) is None
    assert det.on_mouse_event(900, 900, LLMHF_LOWER_IL_INJECTED, False, True) is None
    assert det.injected_mouse_events == 3
    assert det.physical_events == 0


def test_physical_jitter_ignored_large_move_and_click_trigger():
    det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
    assert det.on_mouse_event(500, 500, 0, True, False) is None
    assert det.on_mouse_event(505, 504, 0, True, False) is None
    assert det.on_mouse_event(520, 500, 0, True, False) == "human_mouse_override"
    assert det.on_mouse_event(520, 500, 0, False, True) == "human_mouse_override"


def test_double_esc_triggers_only_when_physical_and_within_window():
    det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
    assert det.on_key_event(VK_ESCAPE, LLKHF_INJECTED, True, 100) is None
    assert det.on_key_event(VK_ESCAPE, LLKHF_INJECTED, True, 200) is None
    assert det.on_key_event(VK_ESCAPE, 0, True, 1000) is None
    assert det.on_key_event(VK_ESCAPE, 0, False, 1050) is None
    assert det.on_key_event(VK_ESCAPE, 0, True, 2500) is None
    assert det.on_key_event(VK_ESCAPE, 0, True, 2900) == "double_escape"


def test_safety_controller_hook_lifecycle_and_signals():
    ctrl = SafetyController(mouse_threshold_px=14, double_esc_window_ms=1000)
    events = []
    ctrl.add_listener(events.append)

    # Install and cleanly uninstall OS low-level hooks without triggering any input
    assert ctrl.start_hooks() is True
    assert ctrl.hooks_active is True

    ctrl.trigger_stop("manual_stop")
    assert ctrl.is_stopped() is True
    assert events[-1].emergency_stop is True
    assert events[-1].reason == "manual_stop"

    ctrl.reset()
    assert ctrl.is_stopped() is False
    assert events[-1].emergency_stop is False
    assert events[-1].reason == "reset"

    ctrl.stop_hooks()
    assert ctrl.hooks_active is False

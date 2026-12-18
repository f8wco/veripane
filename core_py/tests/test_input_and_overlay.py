from veripane_core_py.input_exec import InputExecutor, map_key_name_to_vk
from veripane_core_py.overlay import OverlayManager, parse_hex_color, render_overlay_premultiplied_bgra
from veripane_core_py.protocol import (
    ClickAction,
    HotkeyAction,
    MonitorInfo,
    OverlayAnnotation,
    OverlayCountdown,
    OverlayState,
    TypeTextAction,
    VirtualDesktopInfo,
)
from veripane_core_py.safety import SafetyController


def _make_dry_executor():
    safety = SafetyController(14, 1000)
    mon = MonitorInfo(index=0, left=0, top=0, width=2560, height=1440, dpi_x=144, dpi_y=144)
    vd = VirtualDesktopInfo(left=0, top=0, width=2560, height=1440)
    return InputExecutor(dry_run=True, monitor=mon, virtual_desktop=vd, safety=safety), safety


def test_dry_run_blocks_when_emergency_stop_active():
    ex, safety = _make_dry_executor()
    safety.trigger_stop("manual_stop")
    res = ex.execute(ClickAction(x=500, y=500))
    assert res.ok is False
    assert res.blocked_by_emergency_stop is True
    safety.reset()


def test_dry_run_simulates_click_unicode_and_validates_keys():
    ex, _ = _make_dry_executor()
    assert ex.execute(ClickAction(x=500, y=500)).ok is True
    assert ex.execute(TypeTextAction(text="你好 VeriPane")).ok is True
    assert ex.execute(HotkeyAction(keys=["ctrl", "s"])).ok is True
    assert ex.execute(HotkeyAction(keys=["ctrl", "unknown_xyz"])).ok is False
    assert map_key_name_to_vk("ctrl") == 0xA2
    assert map_key_name_to_vk("f5") == 0x74


def test_overlay_render_and_wda_exclude_from_capture():
    assert parse_hex_color("#FF3B30") == (255, 59, 48)
    state = OverlayState(
        visible=True,
        mode="confirm",
        status_text="Confirm Delete",
        annotations=[OverlayAnnotation(kind="box", box_norm=(200, 200, 400, 400), label="Delete", color="#FF3B30")],
        countdown=OverlayCountdown(title="High Risk", detail="Shift+Delete", remaining_ms=2500, total_ms=5000),
    )
    buf = render_overlay_premultiplied_bgra(state, 400, 300)
    assert len(buf) == 400 * 300 * 4
    assert buf[3] > 0  # Top-left border pixel non-transparent

    # Verify Win32 layered overlay starts with WDA_EXCLUDEFROMCAPTURE and shuts down cleanly
    mon = MonitorInfo(index=0, left=0, top=0, width=300, height=200, dpi_x=96, dpi_y=96)
    mgr = OverlayManager(mon)
    assert mgr.start() is True
    assert mgr.exclude_from_capture_ok is True
    mgr.shutdown()

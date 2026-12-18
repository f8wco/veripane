import ctypes
import struct

from veripane_core_py.dpi import (
    init_dpi_awareness,
    norm_box_to_monitor_local_px,
    norm_to_physical,
    physical_to_norm,
    physical_to_virtual_absolute,
    query_monitors,
    query_virtual_desktop,
)
from veripane_core_py.protocol import MonitorInfo, VirtualDesktopInfo
from veripane_core_py.win32_types import INPUT


def test_win32_input_struct_size_on_x64():
    if struct.calcsize("P") == 8:
        assert ctypes.sizeof(INPUT) == 40


def test_norm_physical_roundtrip_150_percent_4k():
    mon = MonitorInfo(
        index=0, left=0, top=0, width=3840, height=2160, dpi_x=144, dpi_y=144, is_primary=True
    )
    px, py = norm_to_physical(500, 500, mon)
    assert abs(px - 1920) <= 1
    assert abs(py - 1080) <= 1
    assert physical_to_norm(px, py, mon) == (500, 500)
    assert norm_to_physical(0, 0, mon) == (0, 0)
    assert norm_to_physical(1000, 1000, mon) == (3839, 2159)


def test_virtual_desktop_negative_left_monitor_mapping():
    vdesk = VirtualDesktopInfo(left=-1920, top=0, width=1920 + 2560, height=1440)
    left_mon = MonitorInfo(
        index=1, left=-1920, top=0, width=1920, height=1080, dpi_x=96, dpi_y=96, is_primary=False
    )
    px, py = norm_to_physical(0, 0, left_mon)
    assert (px, py) == (-1920, 0)
    assert physical_to_virtual_absolute(px, py, vdesk) == (0, 0)
    assert physical_to_virtual_absolute(2559, 1439, vdesk) == (65535, 65535)


def test_dpi_init_and_live_monitor_query():
    assert init_dpi_awareness() is True
    mons = query_monitors()
    assert len(mons) >= 1
    assert mons[0].width > 0 and mons[0].height > 0
    vdesk = query_virtual_desktop()
    assert vdesk.width >= mons[0].width


def test_norm_box_clamps_inverted_or_zero_area():
    mon = MonitorInfo(index=0, left=0, top=0, width=1920, height=1080, dpi_x=120, dpi_y=120)
    x1, y1, x2, y2 = norm_box_to_monitor_local_px((600, 500, 400, 500), mon)
    assert x2 > x1 and y2 > y1
    assert x2 <= 1920 and y2 <= 1080

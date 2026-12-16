import base64
import io

import numpy as np
from PIL import Image

from skydive_core_py.capture import (
    CachedFrame,
    ScreenCapturer,
    compute_sampled_diff_ratio,
    encode_highres_crop_png,
    encode_stream_jpeg,
)
from skydive_core_py.dpi import init_dpi_awareness, query_monitors
from skydive_core_py.protocol import MonitorInfo


def test_sampled_diff_detects_static_vs_changed():
    a = np.full((120, 160, 3), 100, dtype=np.uint8)
    b = a.copy()
    assert compute_sampled_diff_ratio(a, b) == 0.0
    b[:60, :, :] = 220
    ratio = compute_sampled_diff_ratio(a, b)
    assert 0.45 < ratio < 0.55


def test_jpeg_stream_and_highres_png_crop():
    img = Image.new("RGB", (200, 100), color=(30, 120, 200))
    ew, eh, b64 = encode_stream_jpeg(img, scale_width=100, quality=80)
    assert (ew, eh) == (100, 50)
    decoded = Image.open(io.BytesIO(base64.b64decode(b64)))
    assert decoded.size == (100, 50)

    mon = MonitorInfo(index=0, left=0, top=0, width=200, height=100, dpi_x=96, dpi_y=96)
    cached = CachedFrame(frame_id=1, timestamp_ms=0, backend="test", image=img)
    phys_box, crop_b64 = encode_highres_crop_png(cached, mon, (250, 250, 750, 750))
    assert phys_box == (50, 25, 150, 75)
    cropped = Image.open(io.BytesIO(base64.b64decode(crop_b64)))
    assert cropped.size == (100, 50)


def test_live_readonly_gdi_capture_and_crop():
    init_dpi_awareness()
    mon = query_monitors()[0]
    cap = ScreenCapturer(mon, scale_width=640, jpeg_quality=75, min_dirty_ratio=0.002)
    pkt = cap.capture_next(force=True)
    assert pkt is not None
    assert pkt.physical_width == mon.width
    assert pkt.physical_height == mon.height
    assert pkt.encoded_width <= 640
    assert cap.store.latest() is not None

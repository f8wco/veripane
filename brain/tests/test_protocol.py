import pytest
from pydantic import ValidationError

from veripane_brain.protocol import (
    ACTION_ADAPTER,
    CORE_EVENT_ADAPTER,
    ClickAction,
    FrameEvent,
    HelloEvent,
    SafetyEvent,
    TypeTextAction,
)


def test_hello_event_roundtrip():
    raw = """{
      "type": "hello",
      "protocol_version": 1,
      "dry_run": true,
      "dpi_aware": true,
      "capture_backend": "dxgi",
      "monitor": {"index": 0, "left": 0, "top": 0, "width": 2560, "height": 1440, "dpi_x": 144, "dpi_y": 144, "is_primary": true},
      "virtual_desktop": {"left": -1920, "top": 0, "width": 4480, "height": 1440},
      "emergency_stop": false
    }"""
    ev = CORE_EVENT_ADAPTER.validate_json(raw)
    assert isinstance(ev, HelloEvent)
    assert ev.dpi_aware is True
    assert ev.monitor.dpi_x == 144
    assert ev.virtual_desktop.left == -1920


def test_safety_and_frame_events_parse():
    sev = CORE_EVENT_ADAPTER.validate_python(
        {
            "type": "safety_event",
            "emergency_stop": True,
            "reason": "human_mouse_override",
            "timestamp_ms": 1765840000123,
        }
    )
    assert isinstance(sev, SafetyEvent)
    assert sev.emergency_stop is True
    assert sev.reason == "human_mouse_override"

    fev = CORE_EVENT_ADAPTER.validate_python(
        {
            "type": "frame",
            "frame_id": 7,
            "timestamp_ms": 1765840000200,
            "backend": "dxgi",
            "physical_width": 1920,
            "physical_height": 1080,
            "encoded_width": 1280,
            "encoded_height": 720,
            "mime_type": "image/jpeg",
            "dirty_rect_count": 2,
            "dirty_ratio": 0.08,
            "capture_latency_ms": 7.5,
            "image_base64": "AAAA",
        }
    )
    assert isinstance(fev, FrameEvent)
    assert fev.frame_id == 7


def test_action_coordinate_bounds_validation():
    ok = ACTION_ADAPTER.validate_python({"kind": "click", "x": 500, "y": 250, "button": "left", "clicks": 2})
    assert isinstance(ok, ClickAction)
    assert ok.clicks == 2

    cn = ACTION_ADAPTER.validate_python({"kind": "type_text", "text": "你好 VeriPane!"})
    assert isinstance(cn, TypeTextAction)
    assert cn.text == "你好 VeriPane!"

    with pytest.raises(ValidationError):
        ACTION_ADAPTER.validate_python({"kind": "click", "x": 1500, "y": 500})

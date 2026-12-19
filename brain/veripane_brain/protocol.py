from __future__ import annotations

from typing import Annotated, Literal, Union

from pydantic import BaseModel, Field, TypeAdapter

PROTOCOL_VERSION = 1

MouseButton = Literal["left", "right", "middle"]
SafetyReason = Literal[
    "human_mouse_override",
    "human_keyboard_override",
    "double_escape",
    "f8_hotkey",
    "voice_stop",
    "manual_stop",
    "reset",
]
OverlayMode = Literal["control", "guide", "paused", "confirm"]
AnnotationKind = Literal["box", "circle", "target"]


class MonitorInfo(BaseModel):
    index: int
    left: int
    top: int
    width: int
    height: int
    dpi_x: int
    dpi_y: int
    is_primary: bool = True


class VirtualDesktopInfo(BaseModel):
    left: int
    top: int
    width: int
    height: int


# ---- Normalized [0, 1000] Actions ----


class MoveAction(BaseModel):
    kind: Literal["move"] = "move"
    x: int = Field(ge=0, le=1000)
    y: int = Field(ge=0, le=1000)


class ClickAction(BaseModel):
    kind: Literal["click"] = "click"
    x: int = Field(ge=0, le=1000)
    y: int = Field(ge=0, le=1000)
    button: MouseButton = "left"
    clicks: int = Field(default=1, ge=1, le=3)


class DragAction(BaseModel):
    kind: Literal["drag"] = "drag"
    from_x: int = Field(ge=0, le=1000)
    from_y: int = Field(ge=0, le=1000)
    to_x: int = Field(ge=0, le=1000)
    to_y: int = Field(ge=0, le=1000)
    button: MouseButton = "left"
    duration_ms: int = Field(default=200, ge=16, le=5000)


class ScrollAction(BaseModel):
    kind: Literal["scroll"] = "scroll"
    x: int = Field(ge=0, le=1000)
    y: int = Field(ge=0, le=1000)
    delta_x: int = 0
    delta_y: int = -360


class TypeTextAction(BaseModel):
    kind: Literal["type_text"] = "type_text"
    text: str


class HotkeyAction(BaseModel):
    kind: Literal["hotkey"] = "hotkey"
    keys: list[str] = Field(min_length=1)


class KeyPressAction(BaseModel):
    kind: Literal["key_press"] = "key_press"
    key: str


class WaitAction(BaseModel):
    kind: Literal["wait"] = "wait"
    ms: int = Field(default=300, ge=0, le=10000)


Action = Annotated[
    Union[
        MoveAction,
        ClickAction,
        DragAction,
        ScrollAction,
        TypeTextAction,
        HotkeyAction,
        KeyPressAction,
        WaitAction,
    ],
    Field(discriminator="kind"),
]

ACTION_ADAPTER = TypeAdapter(Action)
ACTION_VALIDATOR = ACTION_ADAPTER.validator.validate_python


# ---- Overlay & UIA Models ----


class OverlayAnnotation(BaseModel):
    kind: AnnotationKind = "box"
    box_norm: tuple[int, int, int, int]
    label: str = ""
    color: str = "#00D4FF"


class OverlayCountdown(BaseModel):
    title: str
    detail: str
    remaining_ms: int
    total_ms: int


class OverlayState(BaseModel):
    visible: bool = False
    mode: OverlayMode = "control"
    status_text: str = ""
    annotations: list[OverlayAnnotation] = Field(default_factory=list)
    countdown: OverlayCountdown | None = None


class ForegroundWindowInfo(BaseModel):
    hwnd: int
    pid: int
    process_name: str
    window_title: str


class UiaElementInfo(BaseModel):
    name: str
    control_type: str
    automation_id: str
    bbox_norm: tuple[int, int, int, int]
    bbox_px: tuple[int, int, int, int]
    is_enabled: bool = True
    toggle_state: Literal["on", "off", "indeterminate"] | None = None
    value: str = ""

    @property
    def center_norm(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bbox_norm
        return ((x1 + x2) // 2, (y1 + y2) // 2)

    @property
    def area_norm(self) -> int:
        x1, y1, x2, y2 = self.bbox_norm
        return max(0, x2 - x1) * max(0, y2 - y1)


# ---- Core -> Brain Events ----


class HelloEvent(BaseModel):
    type: Literal["hello"] = "hello"
    protocol_version: int
    dry_run: bool
    dpi_aware: bool
    capture_backend: str
    monitor: MonitorInfo
    virtual_desktop: VirtualDesktopInfo
    emergency_stop: bool


class FrameEvent(BaseModel):
    type: Literal["frame"] = "frame"
    frame_id: int
    timestamp_ms: int
    backend: str
    physical_width: int
    physical_height: int
    encoded_width: int
    encoded_height: int
    mime_type: str
    dirty_rect_count: int
    dirty_ratio: float
    capture_latency_ms: float
    image_base64: str


class SafetyEvent(BaseModel):
    type: Literal["safety_event"] = "safety_event"
    emergency_stop: bool
    reason: SafetyReason
    timestamp_ms: int


class ActionResultEvent(BaseModel):
    type: Literal["action_result"] = "action_result"
    request_id: str
    ok: bool
    dry_run: bool
    blocked_by_emergency_stop: bool
    message: str


class CropResultEvent(BaseModel):
    type: Literal["crop_result"] = "crop_result"
    request_id: str
    frame_id: int
    box_norm: tuple[int, int, int, int]
    physical_box: tuple[int, int, int, int]
    mime_type: str
    image_base64: str


class UiaSnapshotEvent(BaseModel):
    type: Literal["uia_snapshot"] = "uia_snapshot"
    request_id: str
    foreground: ForegroundWindowInfo | None = None
    elements: list[UiaElementInfo] = Field(default_factory=list)


class AckEvent(BaseModel):
    type: Literal["ack"] = "ack"
    request_id: str
    ok: bool
    message: str


class ErrorEvent(BaseModel):
    type: Literal["error"] = "error"
    request_id: str | None = None
    message: str


CoreEvent = Annotated[
    Union[
        HelloEvent,
        FrameEvent,
        SafetyEvent,
        ActionResultEvent,
        CropResultEvent,
        UiaSnapshotEvent,
        AckEvent,
        ErrorEvent,
    ],
    Field(discriminator="type"),
]

CORE_EVENT_ADAPTER = TypeAdapter(CoreEvent)
CORE_EVENT_VALIDATOR = CORE_EVENT_ADAPTER.validator.validate_json

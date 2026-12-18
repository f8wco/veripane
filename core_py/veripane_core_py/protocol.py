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


# ---- Brain -> Core Commands ----


class ExecuteActionCommand(BaseModel):
    type: Literal["execute_action"] = "execute_action"
    request_id: str
    action: Action


class RequestFrameCommand(BaseModel):
    type: Literal["request_frame"] = "request_frame"
    request_id: str


class RequestCropCommand(BaseModel):
    type: Literal["request_crop"] = "request_crop"
    request_id: str
    box_norm: tuple[int, int, int, int]


class RequestUiaCommand(BaseModel):
    type: Literal["request_uia"] = "request_uia"
    request_id: str
    max_elements: int | None = None


class SetOverlayCommand(BaseModel):
    type: Literal["set_overlay"] = "set_overlay"
    request_id: str
    state: OverlayState


class ClearOverlayCommand(BaseModel):
    type: Literal["clear_overlay"] = "clear_overlay"
    request_id: str


class EmergencyStopCommand(BaseModel):
    type: Literal["emergency_stop"] = "emergency_stop"
    request_id: str


class ResetEmergencyStopCommand(BaseModel):
    type: Literal["reset_emergency_stop"] = "reset_emergency_stop"
    request_id: str


class PingCommand(BaseModel):
    type: Literal["ping"] = "ping"
    request_id: str


BrainCommand = Annotated[
    Union[
        ExecuteActionCommand,
        RequestFrameCommand,
        RequestCropCommand,
        RequestUiaCommand,
        SetOverlayCommand,
        ClearOverlayCommand,
        EmergencyStopCommand,
        ResetEmergencyStopCommand,
        PingCommand,
    ],
    Field(discriminator="type"),
]

BRAIN_COMMAND_ADAPTER = TypeAdapter(BrainCommand)

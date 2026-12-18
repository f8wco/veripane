use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub index: usize,
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualDesktopInfo {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyReason {
    HumanMouseOverride,
    HumanKeyboardOverride,
    DoubleEscape,
    F8Hotkey,
    VoiceStop,
    ManualStop,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

impl Default for MouseButton {
    fn default() -> Self {
        Self::Left
    }
}

/// Abstract actions sent from the Python Brain using normalized [0, 1000] screen coordinates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    Move {
        x: u32,
        y: u32,
    },
    Click {
        x: u32,
        y: u32,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_clicks")]
        clicks: u8,
    },
    Drag {
        from_x: u32,
        from_y: u32,
        to_x: u32,
        to_y: u32,
        #[serde(default)]
        button: MouseButton,
        #[serde(default = "default_drag_ms")]
        duration_ms: u32,
    },
    Scroll {
        x: u32,
        y: u32,
        #[serde(default)]
        delta_x: i32,
        #[serde(default)]
        delta_y: i32,
    },
    TypeText {
        text: String,
    },
    Hotkey {
        keys: Vec<String>,
    },
    KeyPress {
        key: String,
    },
    Wait {
        ms: u64,
    },
}

fn default_clicks() -> u8 {
    1
}

fn default_drag_ms() -> u32 {
    200
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayMode {
    Control,
    Guide,
    Paused,
    Confirm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnotationKind {
    Box,
    Circle,
    Target,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverlayAnnotation {
    pub kind: AnnotationKind,
    /// Normalized [x1, y1, x2, y2] in [0, 1000]
    pub box_norm: [u32; 4],
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_color")]
    pub color: String,
}

fn default_color() -> String {
    "#00D4FF".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverlayCountdown {
    pub title: String,
    pub detail: String,
    pub remaining_ms: u64,
    pub total_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverlayState {
    pub visible: bool,
    pub mode: OverlayMode,
    #[serde(default)]
    pub status_text: String,
    #[serde(default)]
    pub annotations: Vec<OverlayAnnotation>,
    #[serde(default)]
    pub countdown: Option<OverlayCountdown>,
}

impl Default for OverlayState {
    fn default() -> Self {
        Self {
            visible: false,
            mode: OverlayMode::Control,
            status_text: String::new(),
            annotations: Vec::new(),
            countdown: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundWindowInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub process_name: String,
    pub window_title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiaElementInfo {
    pub name: String,
    pub control_type: String,
    pub automation_id: String,
    /// Normalized [x1, y1, x2, y2] in [0, 1000]
    pub bbox_norm: [u32; 4],
    /// Physical pixels [left, top, right, bottom]
    pub bbox_px: [i32; 4],
    pub is_enabled: bool,
}

/// Commands sent from Python Brain -> Rust Core.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BrainCommand {
    ExecuteAction {
        request_id: String,
        action: Action,
    },
    RequestFrame {
        request_id: String,
    },
    RequestCrop {
        request_id: String,
        box_norm: [u32; 4],
    },
    RequestUia {
        request_id: String,
        #[serde(default)]
        max_elements: Option<usize>,
    },
    SetOverlay {
        request_id: String,
        state: OverlayState,
    },
    ClearOverlay {
        request_id: String,
    },
    EmergencyStop {
        request_id: String,
    },
    ResetEmergencyStop {
        request_id: String,
    },
    Ping {
        request_id: String,
    },
}

/// Events and responses sent from Rust Core -> Python Brain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CoreEvent {
    Hello {
        protocol_version: u32,
        dry_run: bool,
        dpi_aware: bool,
        capture_backend: String,
        monitor: MonitorInfo,
        virtual_desktop: VirtualDesktopInfo,
        emergency_stop: bool,
    },
    Frame {
        frame_id: u64,
        timestamp_ms: u64,
        backend: String,
        physical_width: u32,
        physical_height: u32,
        encoded_width: u32,
        encoded_height: u32,
        mime_type: String,
        dirty_rect_count: usize,
        dirty_ratio: f32,
        capture_latency_ms: f32,
        image_base64: String,
    },
    SafetyEvent {
        emergency_stop: bool,
        reason: SafetyReason,
        timestamp_ms: u64,
    },
    ActionResult {
        request_id: String,
        ok: bool,
        dry_run: bool,
        blocked_by_emergency_stop: bool,
        message: String,
    },
    CropResult {
        request_id: String,
        frame_id: u64,
        box_norm: [u32; 4],
        physical_box: [i32; 4],
        mime_type: String,
        image_base64: String,
    },
    UiaSnapshot {
        request_id: String,
        foreground: Option<ForegroundWindowInfo>,
        elements: Vec<UiaElementInfo>,
    },
    Ack {
        request_id: String,
        ok: bool,
        message: String,
    },
    Error {
        request_id: Option<String>,
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_execute_action_json() {
        let cmd = BrainCommand::ExecuteAction {
            request_id: "req-1".into(),
            action: Action::Click {
                x: 500,
                y: 250,
                button: MouseButton::Left,
                clicks: 2,
            },
        };
        let raw = serde_json::to_string(&cmd).unwrap();
        let parsed: BrainCommand = serde_json::from_str(&raw).unwrap();
        assert_eq!(cmd, parsed);
    }

    #[test]
    fn roundtrip_overlay_countdown_json() {
        let cmd = BrainCommand::SetOverlay {
            request_id: "ov-1".into(),
            state: OverlayState {
                visible: true,
                mode: OverlayMode::Confirm,
                status_text: "Awaiting confirmation".into(),
                annotations: vec![OverlayAnnotation {
                    kind: AnnotationKind::Box,
                    box_norm: [100, 200, 300, 400],
                    label: "Delete".into(),
                    color: "#FF3B30".into(),
                }],
                countdown: Some(OverlayCountdown {
                    title: "High-risk action".into(),
                    detail: "Shift+Delete".into(),
                    remaining_ms: 3500,
                    total_ms: 5000,
                }),
            },
        };
        let raw = serde_json::to_string(&cmd).unwrap();
        let parsed: BrainCommand = serde_json::from_str(&raw).unwrap();
        assert_eq!(cmd, parsed);
    }
}

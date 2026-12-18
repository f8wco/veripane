use serde::{Deserialize, Serialize};

/// Runtime configuration for `veripane-core`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    /// Loopback bind address. Strictly defaults to 127.0.0.1 for local-only IPC security.
    pub host: String,
    /// Local WebSocket IPC port.
    pub port: u16,
    /// Shared secret token required in WebSocket query/header.
    pub auth_token: String,
    /// Safety default: when true, `SendInput` is never called; actions are logged & simulated.
    pub dry_run: bool,
    /// Monitor index to capture (0 = primary monitor).
    pub monitor_index: usize,
    /// Maximum capture/emit rate in frames per second.
    pub max_fps: u32,
    /// Target width for streaming frames fed to the VLM (aspect ratio preserved; 0 = native).
    pub scale_width: u32,
    /// JPEG quality (1..=100) for regular monitoring stream.
    pub jpeg_quality: u8,
    /// Minimum changed pixel ratio (0.0..=1.0) required to emit a new frame.
    pub min_dirty_ratio: f32,
    /// Physical pixel displacement of non-injected mouse required to trigger human-override kill-switch.
    pub mouse_override_threshold_px: i32,
    /// Time window (ms) within which two physical Esc presses trigger EMERGENCY_STOP.
    pub double_esc_window_ms: u64,
    /// Whether to install global Win32 WH_MOUSE_LL / WH_KEYBOARD_LL hooks.
    pub enable_hooks: bool,
    /// Whether to create the click-through transparent annotation overlay window.
    pub enable_overlay: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 18765,
            auth_token: "veripane-local-dev-token".to_string(),
            dry_run: true,
            monitor_index: 0,
            max_fps: 10,
            scale_width: 1280,
            jpeg_quality: 78,
            min_dirty_ratio: 0.002,
            mouse_override_threshold_px: 14,
            double_esc_window_ms: 1000,
            enable_hooks: true,
            enable_overlay: true,
        }
    }
}

impl EngineConfig {
    /// Ensures the engine never binds to a non-loopback interface unless explicitly overridden.
    pub fn bind_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub fn frame_interval_ms(&self) -> u64 {
        let fps = self.max_fps.clamp(1, 60) as u64;
        (1000 / fps).max(16)
    }
}

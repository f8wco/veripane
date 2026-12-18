from __future__ import annotations

from pydantic import BaseModel


class EngineConfig(BaseModel):
    """Runtime configuration mirroring `core/src/config.rs` with safe dry-run defaults."""

    host: str = "127.0.0.1"
    port: int = 18765
    auth_token: str = "veripane-local-dev-token"
    dry_run: bool = True
    monitor_index: int = 0
    max_fps: int = 10
    scale_width: int = 1280
    jpeg_quality: int = 78
    min_dirty_ratio: float = 0.002
    mouse_override_threshold_px: int = 14
    double_esc_window_ms: int = 1000
    enable_hooks: bool = True
    enable_overlay: bool = True

    def frame_interval_sec(self) -> float:
        fps = max(1, min(60, self.max_fps))
        return max(0.016, 1.0 / fps)

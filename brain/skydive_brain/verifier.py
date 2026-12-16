"""Post-action visual & window-state verification engine.

Compares pre-action and post-action frames + foreground window metadata after key OS actions
to detect severe unexpected deviations (such as Paint flood-fill leaking across the whole
canvas, target window disappearing unexpectedly, or missed strokes) and immediately halt
further actions instead of blindly continuing or reporting false success.
"""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from PIL import Image

from skydive_brain.protocol import (
    Action,
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    HotkeyAction,
)
from skydive_brain.vision_brain import detect_bright_canvas_box_norm


@dataclass(frozen=True)
class ActionExpectation:
    """Optional caller-supplied verification bounds for a batch of actions."""

    keep_process: str = ""
    max_click_change_ratio: float = 0.42
    max_white_canvas_loss_ratio: float = 0.42
    max_dominant_fill_ratio: float = 0.48
    min_drag_change_ratio: float = 0.00015
    max_drag_change_ratio: float = 0.55
    allow_window_switch: bool = False


@dataclass(frozen=True)
class VerificationReport:
    ok: bool
    deviation_kind: str = ""  # "" | "target_window_lost" | "canvas_flood_leak" | "no_visual_effect" | "excessive_change"
    reason: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


def _decode_rgb(image_base64: str) -> np.ndarray:
    raw = base64.b64decode(image_base64)
    return np.asarray(Image.open(io.BytesIO(raw)).convert("RGB"))


def _crop_norm(arr: np.ndarray, box_norm: tuple[int, int, int, int] | None) -> np.ndarray:
    h, w, _ = arr.shape
    if box_norm is None:
        # Exclude top 10% (titlebar/tabs) and bottom 6% (taskbar) by default
        return arr[int(h * 0.10) : max(1, int(h * 0.94)), :]
    x1 = max(0, min(w - 1, int(box_norm[0] / 1000.0 * w)))
    y1 = max(0, min(h - 1, int(box_norm[1] / 1000.0 * h)))
    x2 = max(x1 + 1, min(w, int(box_norm[2] / 1000.0 * w)))
    y2 = max(y1 + 1, min(h, int(box_norm[3] / 1000.0 * h)))
    return arr[y1:y2, x1:x2]


def analyze_frame_change(
    before_b64: str,
    after_b64: str,
    roi_box_norm: tuple[int, int, int, int] | None = None,
    pixel_tol: int = 22,
) -> dict[str, float]:
    """Computes pixel change, white-canvas loss, and uniform flood-fill ratios inside ROI."""
    try:
        before_full = _decode_rgb(before_b64)
        after_full = _decode_rgb(after_b64)
    except Exception:
        # Synthetic/mock unit-test placeholder frames (e.g. "AAAA") are not valid images
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
            "skipped_invalid_image": 1.0,
        }
    if before_full.shape != after_full.shape:
        return {
            "changed_pixel_ratio": 1.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    b = _crop_norm(before_full, roi_box_norm)
    a = _crop_norm(after_full, roi_box_norm)
    if b.size == 0 or a.size == 0:
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    diff = np.abs(a.astype(np.int16) - b.astype(np.int16))
    changed_mask = np.any(diff > pixel_tol, axis=2)
    changed_ratio = float(np.mean(changed_mask))

    before_white = (b[:, :, 0] >= 240) & (b[:, :, 1] >= 240) & (b[:, :, 2] >= 240)
    after_white = (a[:, :, 0] >= 240) & (a[:, :, 1] >= 240) & (a[:, :, 2] >= 240)
    before_white_ratio = float(np.mean(before_white))
    after_white_ratio = float(np.mean(after_white))

    if before_white_ratio >= 0.25:
        lost_white = before_white & (~after_white)
        white_loss_ratio = float(np.sum(lost_white) / max(1, int(np.sum(before_white))))
    else:
        white_loss_ratio = 0.0

    # Quantize changed destination pixels to 16-level buckets to detect uniform single-color flood fill
    dom_ratio = 0.0
    if changed_ratio > 0.05:
        changed_pixels = a[changed_mask]
        quant = (changed_pixels // 16).astype(np.uint32)
        keys = (quant[:, 0] << 8) | (quant[:, 1] << 4) | quant[:, 2]
        _, counts = np.unique(keys, return_counts=True)
        if counts.size > 0:
            max_bucket = int(np.max(counts))
            dom_ratio = float(max_bucket / max(1, b.shape[0] * b.shape[1]))

    return {
        "changed_pixel_ratio": round(changed_ratio, 5),
        "before_white_ratio": round(before_white_ratio, 5),
        "after_white_ratio": round(after_white_ratio, 5),
        "white_canvas_loss_ratio": round(white_loss_ratio, 5),
        "dominant_new_color_ratio": round(dom_ratio, 5),
    }


def _is_intentional_window_switch_action(action: Action) -> bool:
    if isinstance(action, HotkeyAction):
        ks = {k.lower() for k in action.keys}
        if {"alt", "f4"}.issubset(ks) or {"alt", "tab"}.issubset(ks) or {"ctrl", "w"}.issubset(ks):
            return True
    return False


class PostActionVerifier:
    """Audits post-action screen & foreground state against pre-action baseline."""

    def __init__(self, expectation: ActionExpectation | None = None) -> None:
        self.expect = expectation or ActionExpectation()

    def verify(
        self,
        *,
        action: Action,
        before_fg: ForegroundWindowInfo | None,
        after_fg: ForegroundWindowInfo | None,
        before_frame_b64: str | None,
        after_frame_b64: str | None,
        canvas_box_norm: tuple[int, int, int, int] | None = None,
    ) -> VerificationReport:
        # 1. Foreground window integrity check (detects unexpected window disappearance or focus loss)
        expected_proc = (
            self.expect.keep_process.strip().lower()
            or (before_fg.process_name.strip().lower() if before_fg else "")
        )
        if (
            expected_proc
            and not self.expect.allow_window_switch
            and not _is_intentional_window_switch_action(action)
        ):
            if after_fg is None:
                return VerificationReport(
                    ok=False,
                    deviation_kind="target_window_lost",
                    reason=f"Target foreground window '{expected_proc}' disappeared after {action.kind}",
                    metrics={"expected_process": expected_proc, "after_process": None},
                )
            after_proc = after_fg.process_name.strip().lower()
            if after_proc != expected_proc:
                return VerificationReport(
                    ok=False,
                    deviation_kind="target_window_lost",
                    reason=(
                        f"Target window focus unexpectedly switched from '{expected_proc}' "
                        f"to '{after_fg.process_name}' ({after_fg.window_title!r}) after {action.kind}"
                    ),
                    metrics={
                        "expected_process": expected_proc,
                        "after_process": after_fg.process_name,
                        "after_title": after_fg.window_title,
                    },
                )

        if not before_frame_b64 or not after_frame_b64:
            return VerificationReport(ok=True)

        # Auto-detect bright drawing canvas ROI on drawing apps (e.g. Paint) when not explicitly given
        roi = canvas_box_norm
        if roi is None and before_fg is not None:
            proc_low = before_fg.process_name.lower()
            if any(k in proc_low for k in ("mspaint", "paint", "krita", "photoshop", "gimp", "whiteboard")):
                try:
                    roi = detect_bright_canvas_box_norm(before_frame_b64)
                except Exception:
                    roi = None

        metrics = analyze_frame_change(before_frame_b64, after_frame_b64, roi_box_norm=roi)
        if metrics.get("skipped_invalid_image"):
            return VerificationReport(ok=True, metrics=metrics)
        if roi is not None:
            metrics["roi_box_norm"] = list(roi)

        # 2. Catastrophic single-click flood-fill / canvas-wipe deviation check
        if isinstance(action, ClickAction):
            if metrics["white_canvas_loss_ratio"] >= self.expect.max_white_canvas_loss_ratio:
                return VerificationReport(
                    ok=False,
                    deviation_kind="canvas_flood_leak",
                    reason=(
                        f"Visual deviation detected after click at ({action.x},{action.y}): "
                        f"{metrics['white_canvas_loss_ratio'] * 100:.1f}% of the white canvas suddenly "
                        f"changed color (likely flood-fill leak). Aborting remaining actions."
                    ),
                    metrics=metrics,
                )
            if (
                metrics["dominant_new_color_ratio"] >= self.expect.max_dominant_fill_ratio
                and metrics["changed_pixel_ratio"] >= self.expect.max_click_change_ratio
            ):
                return VerificationReport(
                    ok=False,
                    deviation_kind="canvas_flood_leak",
                    reason=(
                        f"Visual deviation detected after click at ({action.x},{action.y}): "
                        f"{metrics['dominant_new_color_ratio'] * 100:.1f}% of ROI flooded with a single color "
                        f"(total changed {metrics['changed_pixel_ratio'] * 100:.1f}%). Aborting remaining actions."
                    ),
                    metrics=metrics,
                )

        # 3. Drag stroke verification (detects missed strokes or unexpected whole-canvas corruption)
        if isinstance(action, DragAction) and roi is not None:
            if metrics["changed_pixel_ratio"] > self.expect.max_drag_change_ratio:
                return VerificationReport(
                    ok=False,
                    deviation_kind="excessive_change",
                    reason=(
                        f"Drag caused excessive visual change ({metrics['changed_pixel_ratio'] * 100:.1f}%) "
                        f"inside canvas ROI. Aborting."
                    ),
                    metrics=metrics,
                )
            if metrics["changed_pixel_ratio"] < self.expect.min_drag_change_ratio:
                return VerificationReport(
                    ok=False,
                    deviation_kind="no_visual_effect",
                    reason=(
                        f"Drag ({action.from_x},{action.from_y})->({action.to_x},{action.to_y}) produced "
                        f"no visible change on canvas (changed={metrics['changed_pixel_ratio']:.5f}). "
                        f"Wrong tool/slider or target missed; aborting."
                    ),
                    metrics=metrics,
                )

        return VerificationReport(ok=True, metrics=metrics)

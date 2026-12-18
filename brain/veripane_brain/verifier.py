"""Post-action visual & window-state verification engine.

Compares pre-action and post-action frames + foreground window identity (process, PID, HWND)
after key OS actions to catch:
  - Missing or corrupted verification frames (`missing_verification_frame` / `invalid_verification_frame`)
  - Target window disappearing or switching to another process/PID/HWND (`target_window_lost` / `target_window_changed`)
  - Paint/canvas flood-fill leaks (`canvas_flood_leak`)
  - Missed drags producing zero visual change (`no_visual_effect`)
"""

from __future__ import annotations

import base64
import io
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from veripane_brain.image_codec import decode_image_base64_rgb, decode_image_bgra, decode_image_rgb
from veripane_brain.protocol import (
    Action,
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    HotkeyAction,
)
from veripane_brain.vision_brain import (
    detect_bright_canvas_box_norm,
    detect_bright_canvas_box_norm_from_array,
)

ALLOWED_EXPECT_KEYS: frozenset[str] = frozenset(
    {
        "keep_process",
        "max_click_change_ratio",
        "max_white_canvas_loss_ratio",
        "max_dominant_fill_ratio",
        "min_drag_change_ratio",
        "max_drag_change_ratio",
        "allow_window_switch",
        "allow_same_process_window_switch",
        "require_visual_evidence",
        "prevent_flood_leak",
    }
)


@dataclass(frozen=True)
class ActionExpectation:
    """Caller-supplied or default verification bounds for a batch of actions."""

    keep_process: str = ""
    max_click_change_ratio: float = 0.42
    max_white_canvas_loss_ratio: float = 0.42
    max_dominant_fill_ratio: float = 0.48
    min_drag_change_ratio: float = 0.00015
    max_drag_change_ratio: float = 0.55
    allow_window_switch: bool = False
    allow_same_process_window_switch: bool = False
    require_visual_evidence: bool = True
    prevent_flood_leak: bool = False


def parse_expectation(raw: dict[str, Any] | None) -> ActionExpectation:
    """Validates `expect` strictly before any action executes (rejects typos/unknown keys)."""
    if raw is None:
        return ActionExpectation()
    if not isinstance(raw, dict):
        raise ValueError("`expect` must be a JSON object")
    unknown = sorted(set(raw.keys()) - ALLOWED_EXPECT_KEYS)
    if unknown:
        raise ValueError(
            f"Unknown field(s) in `expect`: {unknown}. Allowed: {sorted(ALLOWED_EXPECT_KEYS)}"
        )
    for ratio_key in (
        "max_click_change_ratio",
        "max_white_canvas_loss_ratio",
        "max_dominant_fill_ratio",
        "min_drag_change_ratio",
        "max_drag_change_ratio",
    ):
        if ratio_key in raw:
            val = float(raw[ratio_key])
            if not (0.0 <= val <= 1.0):
                raise ValueError(f"`expect.{ratio_key}` must be in [0.0, 1.0], got {val}")
    return ActionExpectation(**raw)


@dataclass(frozen=True)
class VerificationReport:
    ok: bool
    status: str = "passed"  # "passed" | "failed" | "insufficient_evidence" | "skipped"
    deviation_kind: str = ""
    reason: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


def _decode_rgb(image_base64: str) -> np.ndarray:
    return decode_image_base64_rgb(image_base64)


def _decode_fast_3ch(image_base64: str) -> np.ndarray:
    """Zero-swizzle 3-channel decode (BGR view on Windows GDI+, RGB fallback elsewhere).

    All verifier operations (per-channel abs-diff, white >= 240, 12-bit histogram, flood-fill
    color distance) are 100% channel-order invariant, eliminating full-frame RGB swizzle copies.
    """
    raw = base64.b64decode(image_base64, validate=True)
    bgra = decode_image_bgra(raw)
    if bgra is not None:
        return bgra[:, :, :3]
    return decode_image_rgb(raw)


def predict_flood_fill_coverage(
    image_base64: str,
    click_norm: tuple[int, int],
    *,
    canvas_box_norm: tuple[int, int, int, int] | None = None,
    color_tol: int = 28,
    max_safe_ratio: float = 0.40,
) -> dict[str, Any]:
    """Simulates a 4-connected flood-fill BEFORE clicking to prevent Paint canvas flood leaks.

    Single zero-swizzle decode + pure uint8 tolerance + flat 1D bytearray BFS (~5–8 ms on 1280×536):
    - Computes the connected region of similar-colored pixels reachable from `click_norm`.
    - Detects whether the region leaks to the outer canvas border or exceeds `max_safe_ratio`.
    - If leaky, automatically searches for a genuinely enclosed interior pocket inside the canvas
      and returns its safe centroid (`safe_interior_seed_norm`) if one exists.
    """
    from collections import deque

    try:
        arr = _decode_fast_3ch(image_base64)
    except Exception:
        return {
            "valid": False,
            "is_enclosed": False,
            "predicted_fill_ratio": 1.0,
            "touches_canvas_border": True,
            "safe_interior_seed_norm": None,
        }

    h, w, _ = arr.shape
    # Reuse already-decoded array instead of decoding the JPEG a second time!
    box = canvas_box_norm or detect_bright_canvas_box_norm_from_array(arr)
    if box is None:
        box = (50, 200, 950, 900)

    cx1 = max(0, min(w - 1, int(box[0] / 1000.0 * w)))
    cy1 = max(0, min(h - 1, int(box[1] / 1000.0 * h)))
    cx2 = max(cx1 + 1, min(w, int(box[2] / 1000.0 * w)))
    cy2 = max(cy1 + 1, min(h, int(box[3] / 1000.0 * h)))
    roi = arr[cy1:cy2, cx1:cx2]
    rh, rw, _ = roi.shape
    if rh < 8 or rw < 8:
        return {
            "valid": False,
            "is_enclosed": False,
            "predicted_fill_ratio": 1.0,
            "touches_canvas_border": True,
            "safe_interior_seed_norm": None,
        }

    # Downsample to ~180px wide using boundary-preserving block max-diff (never skips 1-2px shape outlines!)
    stride = max(1, rw // 180)
    gh = rh // stride
    gw = rw // stride
    if gh < 6 or gw < 6:
        stride = 1
        gh, gw = rh, rw
    total_cells = gh * gw

    px = int(round(click_norm[0] / 1000.0 * w))
    py = int(round(click_norm[1] / 1000.0 * h))
    gx = max(0, min(gw - 1, (px - cx1) // stride))
    gy = max(0, min(gh - 1, (py - cy1) // stride))

    seed = roi[min(rh - 1, gy * stride), min(rw - 1, gx * stride)]
    trimmed = roi[: gh * stride, : gw * stride]
    # Pure uint8 channel-wise abs-diff without int16 copy!
    lo = np.maximum(seed.astype(np.int16) - color_tol, 0).astype(np.uint8)
    hi = np.minimum(seed.astype(np.int16) + color_tol, 255).astype(np.uint8)
    within = (
        (trimmed[:, :, 0] >= lo[0]) & (trimmed[:, :, 0] <= hi[0])
        & (trimmed[:, :, 1] >= lo[1]) & (trimmed[:, :, 1] <= hi[1])
        & (trimmed[:, :, 2] >= lo[2]) & (trimmed[:, :, 2] <= hi[2])
    )
    similar_2d = within.reshape(gh, stride, gw, stride).all(axis=(1, 3))
    similar_2d[gy, gx] = True

    # Flat 1D bytearray BFS (avoids tens of thousands of slow 2D numpy scalar index ops!)
    sim_flat = similar_2d.tobytes()
    visited = bytearray(total_cells)
    gh_m2 = gh - 2
    gw_m2 = gw - 2

    def _bfs(start_y: int, start_x: int) -> tuple[int, bool, float, float]:
        s_idx = start_y * gw + start_x
        visited[s_idx] = 1
        q: deque[int] = deque([s_idx])
        count = 0
        sum_x = 0
        sum_y = 0
        touches_border = False
        while q:
            idx = q.popleft()
            y, x = divmod(idx, gw)
            count += 1
            sum_x += x
            sum_y += y
            if y <= 1 or y >= gh_m2 or x <= 1 or x >= gw_m2:
                touches_border = True
            if y > 0:
                ni = idx - gw
                if not visited[ni] and sim_flat[ni]:
                    visited[ni] = 1
                    q.append(ni)
            if y + 1 < gh:
                ni = idx + gw
                if not visited[ni] and sim_flat[ni]:
                    visited[ni] = 1
                    q.append(ni)
            if x > 0:
                ni = idx - 1
                if not visited[ni] and sim_flat[ni]:
                    visited[ni] = 1
                    q.append(ni)
            if x + 1 < gw:
                ni = idx + 1
                if not visited[ni] and sim_flat[ni]:
                    visited[ni] = 1
                    q.append(ni)
        return (count, touches_border, sum_x / max(1, count), sum_y / max(1, count))

    cnt, touches_border, _, _ = _bfs(gy, gx)
    fill_ratio = cnt / max(1, total_cells)
    is_enclosed = (not touches_border) and (fill_ratio <= max_safe_ratio)

    safe_seed: tuple[int, int] | None = None
    if not is_enclosed:
        best_cnt = 0
        best_xy: tuple[float, float] | None = None
        for sy in range(2, gh - 2, 3):
            row_off = sy * gw
            for sx in range(2, gw - 2, 3):
                idx = row_off + sx
                if not visited[idx] and sim_flat[idx]:
                    c2, tb2, mx, my = _bfs(sy, sx)
                    r2 = c2 / max(1, total_cells)
                    if not tb2 and 0.004 <= r2 <= max_safe_ratio and c2 > best_cnt:
                        best_cnt = c2
                        best_xy = (mx, my)
        if best_xy is not None:
            orig_x = cx1 + best_xy[0] * stride
            orig_y = cy1 + best_xy[1] * stride
            safe_seed = (
                max(0, min(1000, int(round(orig_x * 1000.0 / w)))),
                max(0, min(1000, int(round(orig_y * 1000.0 / h)))),
            )

    return {
        "valid": True,
        "is_enclosed": is_enclosed,
        "predicted_fill_ratio": round(fill_ratio, 5),
        "touches_canvas_border": touches_border,
        "canvas_box_norm": list(box),
        "safe_interior_seed_norm": list(safe_seed) if safe_seed is not None else None,
    }


def _crop_norm(arr: np.ndarray, box_norm: tuple[int, int, int, int] | None) -> np.ndarray:
    h, w, _ = arr.shape
    if box_norm is None:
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
    *,
    _before_arr: np.ndarray | None = None,
    _after_arr: np.ndarray | None = None,
) -> dict[str, float]:
    """Computes pixel change, white-canvas loss, and uniform flood-fill ratios inside ROI."""
    identical_b64 = (_before_arr is None and _after_arr is None and before_b64 == after_b64)
    try:
        before_full = _before_arr if _before_arr is not None else _decode_fast_3ch(before_b64)
        after_full = (
            before_full
            if identical_b64
            else (_after_arr if _after_arr is not None else _decode_fast_3ch(after_b64))
        )
    except Exception:
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
            "invalid_image": 1.0,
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

    if identical_b64:
        white_ratio = float(np.mean((b[:, :, 0] >= 240) & (b[:, :, 1] >= 240) & (b[:, :, 2] >= 240)))
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": round(white_ratio, 5),
            "after_white_ratio": round(white_ratio, 5),
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    # Fast per-channel uint8 abs-diff (avoids 3-channel strided temporaries on BGRA views)
    a0, a1, a2 = a[:, :, 0], a[:, :, 1], a[:, :, 2]
    b0, b1, b2 = b[:, :, 0], b[:, :, 1], b[:, :, 2]
    changed_mask = (
        ((np.maximum(a0, b0) - np.minimum(a0, b0)) > pixel_tol)
        | ((np.maximum(a1, b1) - np.minimum(a1, b1)) > pixel_tol)
        | ((np.maximum(a2, b2) - np.minimum(a2, b2)) > pixel_tol)
    )
    changed_count = int(np.count_nonzero(changed_mask))
    total_px = max(1, b.shape[0] * b.shape[1])
    changed_ratio = float(changed_count / total_px)

    before_white = (b0 >= 240) & (b1 >= 240) & (b2 >= 240)
    after_white = (a0 >= 240) & (a1 >= 240) & (a2 >= 240)
    before_white_cnt = int(np.count_nonzero(before_white))
    before_white_ratio = float(before_white_cnt / total_px)
    after_white_ratio = float(np.count_nonzero(after_white) / total_px)

    if before_white_ratio >= 0.25:
        lost_white = before_white & (~after_white)
        white_loss_ratio = float(np.count_nonzero(lost_white) / max(1, before_white_cnt))
    else:
        white_loss_ratio = 0.0

    dom_ratio = 0.0
    if changed_ratio > 0.05:
        # 2x-subsampled linear bincount for large (>5%) flood regions: exact to ~0.0005 and 4x faster!
        cm_s = changed_mask[::2, ::2]
        c0 = a0[::2, ::2][cm_s]
        c1 = a1[::2, ::2][cm_s]
        c2 = a2[::2, ::2][cm_s]
        if c0.size > 0:
            keys = (
                ((c0 >> 4).astype(np.uint16) << 8)
                | ((c1 >> 4).astype(np.uint16) << 4)
                | (c2 >> 4).astype(np.uint16)
            )
            counts = np.bincount(keys, minlength=4096)
            dom_ratio = float(int(counts.max()) / max(1, cm_s.size))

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
        # 1. Foreground window integrity check (process, PID, and HWND)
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
                    status="failed",
                    deviation_kind="target_window_lost",
                    reason=f"Target foreground window '{expected_proc}' disappeared after {action.kind}",
                    metrics={"expected_process": expected_proc, "after_process": None},
                )
            after_proc = after_fg.process_name.strip().lower()
            if after_proc != expected_proc:
                return VerificationReport(
                    ok=False,
                    status="failed",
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
            # Item #14: detect PID or HWND drift even under the same process name!
            if (
                before_fg is not None
                and not self.expect.allow_same_process_window_switch
                and (after_fg.pid != before_fg.pid or after_fg.hwnd != before_fg.hwnd)
            ):
                return VerificationReport(
                    ok=False,
                    status="failed",
                    deviation_kind="target_window_changed",
                    reason=(
                        f"Foreground window handle/PID drifted within '{after_fg.process_name}': "
                        f"(pid={before_fg.pid}, hwnd={before_fg.hwnd}) -> "
                        f"(pid={after_fg.pid}, hwnd={after_fg.hwnd})"
                    ),
                    metrics={
                        "before_pid": before_fg.pid,
                        "before_hwnd": before_fg.hwnd,
                        "after_pid": after_fg.pid,
                        "after_hwnd": after_fg.hwnd,
                    },
                )

        # 2. Item #13: Never treat missing or corrupted frames as verification passed!
        if not before_frame_b64 or not after_frame_b64:
            if self.expect.require_visual_evidence:
                return VerificationReport(
                    ok=False,
                    status="insufficient_evidence",
                    deviation_kind="missing_verification_frame",
                    reason=(
                        f"Missing visual verification frame for {action.kind} "
                        f"(before={bool(before_frame_b64)}, after={bool(after_frame_b64)}). "
                        f"Refusing to continue unverified."
                    ),
                    metrics={"has_before": bool(before_frame_b64), "has_after": bool(after_frame_b64)},
                )
            return VerificationReport(
                ok=True,
                status="skipped",
                reason="Visual evidence not required by expectation",
            )

        roi = canvas_box_norm
        decoded_before: np.ndarray | None = None
        if roi is None and before_fg is not None:
            proc_low = before_fg.process_name.lower()
            if any(k in proc_low for k in ("mspaint", "paint", "krita", "photoshop", "gimp", "whiteboard")):
                try:
                    decoded_before = _decode_fast_3ch(before_frame_b64)
                    roi = detect_bright_canvas_box_norm_from_array(decoded_before)
                except Exception:
                    decoded_before = None
                    roi = None

        metrics = analyze_frame_change(
            before_frame_b64,
            after_frame_b64,
            roi_box_norm=roi,
            _before_arr=decoded_before,
        )
        if metrics.get("invalid_image"):
            if self.expect.require_visual_evidence:
                return VerificationReport(
                    ok=False,
                    status="insufficient_evidence",
                    deviation_kind="invalid_verification_frame",
                    reason=f"Corrupted or non-image frame received during verification of {action.kind}. Halting.",
                    metrics=metrics,
                )
            return VerificationReport(ok=True, status="skipped", metrics=metrics)

        if roi is not None:
            metrics["roi_box_norm"] = list(roi)

        # 3. Catastrophic single-click flood-fill / canvas-wipe deviation check
        if isinstance(action, ClickAction):
            if metrics["white_canvas_loss_ratio"] >= self.expect.max_white_canvas_loss_ratio:
                return VerificationReport(
                    ok=False,
                    status="failed",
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
                    status="failed",
                    deviation_kind="canvas_flood_leak",
                    reason=(
                        f"Visual deviation detected after click at ({action.x},{action.y}): "
                        f"{metrics['dominant_new_color_ratio'] * 100:.1f}% of ROI flooded with a single color "
                        f"(total changed {metrics['changed_pixel_ratio'] * 100:.1f}%). Aborting remaining actions."
                    ),
                    metrics=metrics,
                )

        # 4. Drag stroke verification
        if isinstance(action, DragAction) and roi is not None:
            if metrics["changed_pixel_ratio"] > self.expect.max_drag_change_ratio:
                return VerificationReport(
                    ok=False,
                    status="failed",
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
                    status="failed",
                    deviation_kind="no_visual_effect",
                    reason=(
                        f"Drag ({action.from_x},{action.from_y})->({action.to_x},{action.to_y}) produced "
                        f"no visible change on canvas (changed={metrics['changed_pixel_ratio']:.5f}). "
                        f"Wrong tool/slider or target missed; aborting."
                    ),
                    metrics=metrics,
                )

        return VerificationReport(ok=True, status="passed", metrics=metrics)

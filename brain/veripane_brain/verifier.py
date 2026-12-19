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
import threading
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


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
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


_AE_S0 = ActionExpectation.keep_process.__set__
_AE_S1 = ActionExpectation.max_click_change_ratio.__set__
_AE_S2 = ActionExpectation.max_white_canvas_loss_ratio.__set__
_AE_S3 = ActionExpectation.max_dominant_fill_ratio.__set__
_AE_S4 = ActionExpectation.min_drag_change_ratio.__set__
_AE_S5 = ActionExpectation.max_drag_change_ratio.__set__
_AE_S6 = ActionExpectation.allow_window_switch.__set__
_AE_S7 = ActionExpectation.allow_same_process_window_switch.__set__
_AE_S8 = ActionExpectation.require_visual_evidence.__set__
_AE_S9 = ActionExpectation.prevent_flood_leak.__set__

_DEFAULT_EXPECTATION = ActionExpectation()


def _new_action_expectation(
    keep_process: str = "",
    max_click_change_ratio: float = 0.42,
    max_white_canvas_loss_ratio: float = 0.42,
    max_dominant_fill_ratio: float = 0.48,
    min_drag_change_ratio: float = 0.00015,
    max_drag_change_ratio: float = 0.55,
    allow_window_switch: bool = False,
    allow_same_process_window_switch: bool = False,
    require_visual_evidence: bool = True,
    prevent_flood_leak: bool = False,
    _new: Any = _OBJ_NEW,
    _cls: Any = ActionExpectation,
    _s0: Any = _AE_S0,
    _s1: Any = _AE_S1,
    _s2: Any = _AE_S2,
    _s3: Any = _AE_S3,
    _s4: Any = _AE_S4,
    _s5: Any = _AE_S5,
    _s6: Any = _AE_S6,
    _s7: Any = _AE_S7,
    _s8: Any = _AE_S8,
    _s9: Any = _AE_S9,
) -> ActionExpectation:
    obj = _new(_cls)
    _s0(obj, keep_process)
    _s1(obj, max_click_change_ratio)
    _s2(obj, max_white_canvas_loss_ratio)
    _s3(obj, max_dominant_fill_ratio)
    _s4(obj, min_drag_change_ratio)
    _s5(obj, max_drag_change_ratio)
    _s6(obj, allow_window_switch)
    _s7(obj, allow_same_process_window_switch)
    _s8(obj, require_visual_evidence)
    _s9(obj, prevent_flood_leak)
    return obj


_UNSET: Any = object()


def parse_expectation(raw: dict[str, Any] | None) -> ActionExpectation:
    """Validates `expect` strictly before any action executes (rejects typos/unknown keys)."""
    if raw is None:
        return _DEFAULT_EXPECTATION
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("`expect` must be a JSON object")
    if not raw:
        return _DEFAULT_EXPECTATION
    if not (raw.keys() <= ALLOWED_EXPECT_KEYS):
        unknown = sorted(raw.keys() - ALLOWED_EXPECT_KEYS)
        raise ValueError(
            f"Unknown field(s) in `expect`: {unknown}. Allowed: {sorted(ALLOWED_EXPECT_KEYS)}"
        )

    get = raw.get
    unset = _UNSET
    keep_proc = get("keep_process", "")

    v = get("max_click_change_ratio", unset)
    if v is unset:
        max_ccr = 0.42
    else:
        max_ccr = v if type(v) is float else float(v)
        if not (0.0 <= max_ccr <= 1.0):
            raise ValueError(f"`expect.max_click_change_ratio` must be in [0.0, 1.0], got {max_ccr}")

    v = get("max_white_canvas_loss_ratio", unset)
    if v is unset:
        max_wcl = 0.42
    else:
        max_wcl = v if type(v) is float else float(v)
        if not (0.0 <= max_wcl <= 1.0):
            raise ValueError(f"`expect.max_white_canvas_loss_ratio` must be in [0.0, 1.0], got {max_wcl}")

    v = get("max_dominant_fill_ratio", unset)
    if v is unset:
        max_dfr = 0.48
    else:
        max_dfr = v if type(v) is float else float(v)
        if not (0.0 <= max_dfr <= 1.0):
            raise ValueError(f"`expect.max_dominant_fill_ratio` must be in [0.0, 1.0], got {max_dfr}")

    v = get("min_drag_change_ratio", unset)
    if v is unset:
        min_dcr = 0.00015
    else:
        min_dcr = v if type(v) is float else float(v)
        if not (0.0 <= min_dcr <= 1.0):
            raise ValueError(f"`expect.min_drag_change_ratio` must be in [0.0, 1.0], got {min_dcr}")

    v = get("max_drag_change_ratio", unset)
    if v is unset:
        max_dcr = 0.55
    else:
        max_dcr = v if type(v) is float else float(v)
        if not (0.0 <= max_dcr <= 1.0):
            raise ValueError(f"`expect.max_drag_change_ratio` must be in [0.0, 1.0], got {max_dcr}")

    return _new_action_expectation(
        keep_proc,
        max_ccr,
        max_wcl,
        max_dfr,
        min_dcr,
        max_dcr,
        get("allow_window_switch", False),
        get("allow_same_process_window_switch", False),
        get("require_visual_evidence", True),
        get("prevent_flood_leak", False),
    )


@dataclass(frozen=True, slots=True)
class VerificationReport:
    ok: bool
    status: str = "passed"  # "passed" | "failed" | "insufficient_evidence" | "skipped"
    deviation_kind: str = ""
    reason: str = ""
    metrics: dict[str, Any] = field(default_factory=dict)


def _decode_rgb(image_base64: str) -> np.ndarray:
    return decode_image_base64_rgb(image_base64)


def _decode_fast_native(image_base64: str) -> np.ndarray:
    """Zero-swizzle native decode (contiguous HxWx4 BGRA on Windows GDI+, HxWx3 RGB fallback).

    All verifier operations (per-channel abs-diff, white >= 240, 12-bit histogram, flood-fill
    color distance) are 100% channel-order invariant, eliminating full-frame RGB swizzle copies
    and enabling single-instruction uint32 SIMD white/diff checks on 4-channel BGRA frames.
    """
    raw = base64.b64decode(image_base64, validate=True)
    bgra = decode_image_bgra(raw)
    if bgra is not None:
        return bgra
    return decode_image_rgb(raw)


def _decode_fast_3ch(image_base64: str) -> np.ndarray:
    """Zero-swizzle 3-channel view (BGR view on Windows GDI+, RGB fallback elsewhere)."""
    arr = _decode_fast_native(image_base64)
    return arr[:, :, :3] if arr.ndim == 3 and arr.shape[2] == 4 else arr


def predict_flood_fill_coverage(
    image_base64: str,
    click_norm: tuple[int, int],
    *,
    canvas_box_norm: tuple[int, int, int, int] | None = None,
    color_tol: int = 28,
    max_safe_ratio: float = 0.40,
) -> dict[str, Any]:
    """Simulates a 4-connected flood-fill BEFORE clicking to prevent Paint canvas flood leaks.

    Single zero-swizzle decode + exact bound-pruned uint8 tolerance + C-memchr horizontal
    scanline flood-fill (~4–5 ms on 1280×720):
    - Computes the connected region of similar-colored pixels reachable from `click_norm`.
    - Detects whether the region leaks to the outer canvas border or exceeds `max_safe_ratio`.
    - If leaky, automatically searches for a genuinely enclosed interior pocket inside the canvas
      and returns its safe centroid (`safe_interior_seed_norm`) if one exists.
    """
    try:
        arr_native = _decode_fast_native(image_base64)
        arr = arr_native[:, :, :3] if (arr_native.ndim == 3 and arr_native.shape[2] == 4) else arr_native
    except Exception:
        return {
            "valid": False,
            "is_enclosed": False,
            "predicted_fill_ratio": 1.0,
            "touches_canvas_border": True,
            "safe_interior_seed_norm": None,
        }

    h, w, _ = arr.shape
    # Reuse already-decoded native array (enables uint32 BGRA fast path in canvas box detection!)
    box = canvas_box_norm or detect_bright_canvas_box_norm_from_array(arr_native)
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

    # Downsample to ~180px wide using boundary-preserving block min/max check (never skips 1-2px shape outlines!)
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
    s0, s1, s2 = int(seed[0]), int(seed[1]), int(seed[2])
    lo0, hi0 = max(0, s0 - color_tol), min(255, s0 + color_tol)
    lo1, hi1 = max(0, s1 - color_tol), min(255, s1 + color_tol)
    lo2, hi2 = max(0, s2 - color_tol), min(255, s2 + color_tol)

    trimmed = roi[: gh * stride, : gw * stride]
    # Mathematically exact redundant-bound pruning: skip `>= 0` and `<= 255` (white canvases skip all 3 upper checks!)
    within: np.ndarray | None = None
    for ch_idx, lo_c, hi_c in ((0, lo0, hi0), (1, lo1, hi1), (2, lo2, hi2)):
        ch = trimmed[:, :, ch_idx]
        if lo_c > 0:
            m = ch >= lo_c
            within = m if within is None else (within & m)
        if hi_c < 255:
            m = ch <= hi_c
            within = m if within is None else (within & m)
    if within is None:
        similar_2d = np.ones((gh, gw), dtype=np.bool_)
    elif stride == 1:
        similar_2d = within
    else:
        similar_2d = within.reshape(gh, stride, gw, stride).all(axis=(1, 3))
    similar_2d[gy, gx] = True

    # C-memchr horizontal scanline flood-fill: collapses entire horizontal runs into single C bytes.find / memcpy ops!
    sim_buf = similar_2d.tobytes()
    sim_rows = [sim_buf[y * gw : (y + 1) * gw] for y in range(gh)]
    vis_rows = [bytearray(gw) for _ in range(gh)]
    ones_row = b"\x01" * gw
    gh_m2 = gh - 2
    gw_m2 = gw - 2

    def _scanline_fill(start_y: int, start_x: int) -> tuple[int, bool, float, float]:
        if vis_rows[start_y][start_x] or not sim_rows[start_y][start_x]:
            return (0, False, float(start_x), float(start_y))
        stack: list[tuple[int, int]] = [(start_y, start_x)]
        count = 0
        sum_x = 0
        sum_y = 0
        touches_border = False
        while stack:
            y, x = stack.pop()
            vrow = vis_rows[y]
            if vrow[x]:
                continue
            srow = sim_rows[y]
            if not srow[x]:
                continue
            lx = srow.rfind(b"\x00", 0, x) + 1
            rx = srow.find(b"\x00", x)
            if rx < 0:
                rx = gw
            span = rx - lx
            vrow[lx:rx] = ones_row[:span]
            count += span
            sum_y += y * span
            sum_x += (span * (lx + rx - 1)) >> 1
            if y <= 1 or y >= gh_m2 or lx <= 1 or (rx - 1) >= gw_m2:
                touches_border = True
            for ny in (y - 1, y + 1):
                if 0 <= ny < gh:
                    ns = sim_rows[ny]
                    nv = vis_rows[ny]
                    cur = lx
                    while cur < rx:
                        pos = ns.find(b"\x01", cur, rx)
                        if pos < 0:
                            break
                        end = ns.find(b"\x00", pos, rx)
                        if end < 0:
                            end = rx
                        # Push one seed per unvisited sub-run inside [pos, end)
                        sub = pos
                        while sub < end:
                            if not nv[sub]:
                                stack.append((ny, sub))
                                nxt_v = nv.find(b"\x01", sub, end)
                                if nxt_v < 0:
                                    break
                                sub = nxt_v + 1
                            else:
                                nxt_u = nv.find(b"\x00", sub, end)
                                if nxt_u < 0:
                                    break
                                sub = nxt_u
                        cur = end + 1
        return (count, touches_border, sum_x / max(1, count), sum_y / max(1, count))

    cnt, touches_border, _, _ = _scanline_fill(gy, gx)
    fill_ratio = cnt / max(1, total_cells)
    is_enclosed = (not touches_border) and (fill_ratio <= max_safe_ratio)

    safe_seed: tuple[int, int] | None = None
    if not is_enclosed:
        best_cnt = 0
        best_xy: tuple[float, float] | None = None
        for sy in range(2, gh - 2, 3):
            srow = sim_rows[sy]
            vrow = vis_rows[sy]
            for sx in range(2, gw - 2, 3):
                if not vrow[sx] and srow[sx]:
                    c2, tb2, mx, my = _scanline_fill(sy, sx)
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


_L2_STEP_PX = 32768  # 128 KB BGRA strip fits cleanly inside CPU L1/L2 cache
_U32_WHITE_MASK = np.uint32(0x00F0F0F0)
_U32_RGB_MASK = np.uint32(0x00FFFFFF)
_VERIFIER_TLS = threading.local()


def _get_verifier_scratch() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    bufs = getattr(_VERIFIER_TLS, "bufs", None)
    if bufs is None:
        bufs = (
            np.empty(_L2_STEP_PX, dtype=np.uint32),
            np.empty(_L2_STEP_PX * 4, dtype=np.uint8),
            np.empty(_L2_STEP_PX * 4, dtype=np.uint8),
            np.empty(_L2_STEP_PX * 4, dtype=np.bool_),
            np.empty(_L2_STEP_PX, dtype=np.bool_),
            np.empty(_L2_STEP_PX, dtype=np.bool_),
        )
        _VERIFIER_TLS.bufs = bufs
    return bufs


def _count_white_u32_l2(bu1: np.ndarray, tu32: np.ndarray, tbw: np.ndarray) -> int:
    """Counts white pixels (`R,G,B >= 240`) inside L1/L2 cache without allocating a full-frame mask."""
    n = bu1.size
    cnt = 0
    step = _L2_STEP_PX
    wm = _U32_WHITE_MASK
    for i in range(0, n, step):
        end = min(n, i + step)
        m = end - i
        tu = tu32[:m]
        tb = tbw[:m]
        np.bitwise_and(bu1[i:end], wm, out=tu)
        np.equal(tu, wm, out=tb)
        cnt += int(np.count_nonzero(tb))
    return cnt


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
    identical_b64 = bool(before_b64 and after_b64 and before_b64 == after_b64)
    try:
        before_full = _before_arr if _before_arr is not None else _decode_fast_native(before_b64)
        after_full = (
            before_full
            if identical_b64
            else (_after_arr if _after_arr is not None else _decode_fast_native(after_b64))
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

    if before_full.shape[:2] != after_full.shape[:2]:
        return {
            "changed_pixel_ratio": 1.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    b_raw = _crop_norm(before_full, roi_box_norm)
    a_raw = _crop_norm(after_full, roi_box_norm)
    if b_raw.size == 0 or a_raw.size == 0:
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": 0.0,
            "after_white_ratio": 0.0,
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    is_u32_bgra = (
        b_raw.ndim == 3
        and a_raw.ndim == 3
        and b_raw.shape[2] == 4
        and a_raw.shape[2] == 4
        and b_raw.strides[2] == 1
        and b_raw.strides[1] == 4
        and a_raw.strides[2] == 1
        and a_raw.strides[1] == 4
        and (b_raw.ctypes.data & 3) == 0
        and (a_raw.ctypes.data & 3) == 0
    )
    b = b_raw[:, :, :3] if b_raw.shape[2] == 4 else b_raw
    a = a_raw[:, :, :3] if a_raw.shape[2] == 4 else a_raw

    if identical_b64:
        if is_u32_bgra:
            bu = b_raw.view(np.uint32)[:, :, 0]
            if b_raw.flags.c_contiguous:
                tu32, _thi, _tlo, _tgt, tbw, _taw = _get_verifier_scratch()
                white_ratio = float(_count_white_u32_l2(bu.ravel(), tu32, tbw) / max(1, bu.size))
            else:
                white_ratio = float(
                    np.count_nonzero((bu & _U32_WHITE_MASK) == _U32_WHITE_MASK) / max(1, bu.size)
                )
        else:
            white_ratio = float(np.mean((b[:, :, 0] >= 240) & (b[:, :, 1] >= 240) & (b[:, :, 2] >= 240)))
        return {
            "changed_pixel_ratio": 0.0,
            "before_white_ratio": round(white_ratio, 5),
            "after_white_ratio": round(white_ratio, 5),
            "white_canvas_loss_ratio": 0.0,
            "dominant_new_color_ratio": 0.0,
        }

    total_px = max(1, b.shape[0] * b.shape[1])
    changed_mask: np.ndarray | None = None
    _u32_white_mask = _U32_WHITE_MASK

    if is_u32_bgra:
        # Zero-copy 32-bit SIMD white detection & L2-cache-resident diff (bit-exact on full frames & ROIs!).
        bu = b_raw.view(np.uint32)[:, :, 0]
        au = a_raw.view(np.uint32)[:, :, 0]
        is_contig = bool(b_raw.flags.c_contiguous and a_raw.flags.c_contiguous)

        neq = au != bu
        neq_cnt = int(np.count_nonzero(neq))
        if neq_cnt == 0:
            if is_contig:
                tu32, _thi, _tlo, _tgt, tbw, _taw = _get_verifier_scratch()
                before_white_cnt = _count_white_u32_l2(bu.ravel(), tu32, tbw)
            else:
                before_white_cnt = int(np.count_nonzero((bu & _u32_white_mask) == _u32_white_mask))
            before_white_ratio = float(before_white_cnt / total_px)
            changed_count = 0
            after_white_cnt = before_white_cnt
            lost_white_cnt = 0
        elif neq_cnt < (total_px // 3):
            if is_contig:
                tu32, _thi, _tlo, _tgt, tbw, _taw = _get_verifier_scratch()
                before_white_cnt = _count_white_u32_l2(bu.ravel(), tu32, tbw)
            else:
                before_white_cnt = int(np.count_nonzero((bu & _u32_white_mask) == _u32_white_mask))
            before_white_ratio = float(before_white_cnt / total_px)

            # Compact 1D uint32 gather -> contiguous (N, 4) AVX2 diff (skips 3D strided fancy indexing & full-frame bw mask!)
            bu_neq = bu[neq]
            au_neq = au[neq]
            bv = bu_neq.view(np.uint8).reshape(-1, 4)
            av = au_neq.view(np.uint8).reshape(-1, 4)
            d4 = np.maximum(av, bv)
            d4 -= np.minimum(av, bv)
            cm_sub = ((d4 > pixel_tol).view(np.uint32).ravel() & _U32_RGB_MASK) != 0
            changed_count = int(np.count_nonzero(cm_sub))
            if changed_count / total_px > 0.05:
                changed_mask = np.zeros(bu.shape, dtype=np.bool_)
                changed_mask[neq] = cm_sub
            bw_neq = (bu_neq & _u32_white_mask) == _u32_white_mask
            aw_neq = (au_neq & _u32_white_mask) == _u32_white_mask
            lost_white_cnt = int(np.count_nonzero(bw_neq & (~aw_neq)))
            gained_white_cnt = int(np.count_nonzero((~bw_neq) & aw_neq))
            after_white_cnt = before_white_cnt - lost_white_cnt + gained_white_cnt
        elif is_contig:
            # Single-pass L2-cache-resident strip scan: computes before_white, after_white, lost_white & exact diff
            # inside 128 KB strips with ZERO 3MB temporary allocations!
            tu32, thi, tlo, tgt, tbw, taw = _get_verifier_scratch()
            bu1 = bu.ravel()
            au1 = au.ravel()
            bf1 = b_raw.ravel()
            af1 = a_raw.ravel()
            cm_flat = np.empty(total_px, dtype=np.bool_)
            before_white_cnt = 0
            after_white_cnt = 0
            lost_white_cnt = 0
            changed_count = 0
            step = _L2_STEP_PX
            rgb_mask = _U32_RGB_MASK
            for i in range(0, total_px, step):
                end = min(total_px, i + step)
                m = end - i
                mb = m * 4
                ib = i * 4
                eb = end * 4
                tu = tu32[:m]
                bw_s = tbw[:m]
                aw_s = taw[:m]
                np.bitwise_and(bu1[i:end], _u32_white_mask, out=tu)
                np.equal(tu, _u32_white_mask, out=bw_s)
                before_white_cnt += int(np.count_nonzero(bw_s))
                np.bitwise_and(au1[i:end], _u32_white_mask, out=tu)
                np.equal(tu, _u32_white_mask, out=aw_s)
                after_white_cnt += int(np.count_nonzero(aw_s))
                np.logical_not(aw_s, out=aw_s)
                np.logical_and(bw_s, aw_s, out=aw_s)
                lost_white_cnt += int(np.count_nonzero(aw_s))

                hi = thi[:mb]
                lo = tlo[:mb]
                gt = tgt[:mb]
                np.maximum(af1[ib:eb], bf1[ib:eb], out=hi)
                np.minimum(af1[ib:eb], bf1[ib:eb], out=lo)
                np.subtract(hi, lo, out=hi)
                np.greater(hi, pixel_tol, out=gt)
                np.bitwise_and(gt.view(np.uint32), rgb_mask, out=tu)
                cm_s = cm_flat[i:end]
                np.not_equal(tu, 0, out=cm_s)
                changed_count += int(np.count_nonzero(cm_s))
            before_white_ratio = float(before_white_cnt / total_px)
            if before_white_ratio < 0.25:
                lost_white_cnt = 0
            changed_mask = cm_flat.reshape(bu.shape)
        else:
            before_white = (bu & _u32_white_mask) == _u32_white_mask
            before_white_cnt = int(np.count_nonzero(before_white))
            before_white_ratio = float(before_white_cnt / total_px)
            after_white = (au & _u32_white_mask) == _u32_white_mask
            after_white_cnt = int(np.count_nonzero(after_white))
            lost_white_cnt = (
                int(np.count_nonzero(before_white & (~after_white))) if before_white_ratio >= 0.25 else 0
            )
            a0, a1, a2 = a[:, :, 0], a[:, :, 1], a[:, :, 2]
            b0, b1, b2 = b[:, :, 0], b[:, :, 1], b[:, :, 2]
            changed_mask = (
                ((np.maximum(a0, b0) - np.minimum(a0, b0)) > pixel_tol)
                | ((np.maximum(a1, b1) - np.minimum(a1, b1)) > pixel_tol)
                | ((np.maximum(a2, b2) - np.minimum(a2, b2)) > pixel_tol)
            )
            changed_count = int(np.count_nonzero(changed_mask))

        after_white_ratio = float(after_white_cnt / total_px)
        white_loss_ratio = (
            float(lost_white_cnt / max(1, before_white_cnt)) if before_white_ratio >= 0.25 else 0.0
        )
    else:
        # Fast per-channel uint8 abs-diff fallback for 3-channel RGB arrays
        a0, a1, a2 = a[:, :, 0], a[:, :, 1], a[:, :, 2]
        b0, b1, b2 = b[:, :, 0], b[:, :, 1], b[:, :, 2]
        changed_mask = (
            ((np.maximum(a0, b0) - np.minimum(a0, b0)) > pixel_tol)
            | ((np.maximum(a1, b1) - np.minimum(a1, b1)) > pixel_tol)
            | ((np.maximum(a2, b2) - np.minimum(a2, b2)) > pixel_tol)
        )
        changed_count = int(np.count_nonzero(changed_mask))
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

    changed_ratio = float(changed_count / total_px)

    dom_ratio = 0.0
    if changed_ratio > 0.05 and changed_mask is not None:
        # 2x-subsampled linear bincount for large (>5%) flood regions: exact to ~0.0005 and 4x faster!
        cm_s = changed_mask[::2, ::2]
        if is_u32_bgra:
            vals = au[::2, ::2][cm_s]
            if vals.size > 0:
                keys = np.right_shift(vals, 4)
                keys &= 0xF
                t1 = np.right_shift(vals, 8)
                t1 &= 0xF0
                keys |= t1
                np.right_shift(vals, 12, out=t1)
                t1 &= 0xF00
                keys |= t1
                counts = np.bincount(keys, minlength=4096)
                dom_ratio = float(int(counts.max()) / max(1, cm_s.size))
        else:
            c0 = a[:, :, 0][::2, ::2][cm_s]
            c1 = a[:, :, 1][::2, ::2][cm_s]
            c2 = a[:, :, 2][::2, ::2][cm_s]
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
        # Bounded decoded-frame cache: consecutive batch steps reuse step k's `after_frame_b64`
        # as step k+1's `before_frame_b64`, eliminating ~40-50% of redundant JPEG decodes!
        self._frame_cache: dict[tuple[int, str, str], np.ndarray] = {}

    def _get_decoded_native(self, image_base64: str) -> np.ndarray:
        key = (len(image_base64), image_base64[:48], image_base64[-48:])
        cached = self._frame_cache.get(key)
        if cached is not None:
            return cached
        arr = _decode_fast_native(image_base64)
        if len(self._frame_cache) >= 4:
            self._frame_cache.pop(next(iter(self._frame_cache)))
        self._frame_cache[key] = arr
        return arr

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
        decoded_after: np.ndarray | None = None
        try:
            decoded_before = self._get_decoded_native(before_frame_b64)
            decoded_after = (
                decoded_before
                if after_frame_b64 == before_frame_b64
                else self._get_decoded_native(after_frame_b64)
            )
        except Exception:
            decoded_before = None
            decoded_after = None

        if roi is None and before_fg is not None and decoded_before is not None:
            proc_low = before_fg.process_name.lower()
            if any(k in proc_low for k in ("mspaint", "paint", "krita", "photoshop", "gimp", "whiteboard")):
                try:
                    roi = detect_bright_canvas_box_norm_from_array(decoded_before)
                except Exception:
                    roi = None

        metrics = analyze_frame_change(
            before_frame_b64,
            after_frame_b64,
            roi_box_norm=roi,
            _before_arr=decoded_before,
            _after_arr=decoded_after,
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

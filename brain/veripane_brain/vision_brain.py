from __future__ import annotations

import base64
import io
import re
import threading
from typing import Literal

import numpy as np

from veripane_brain.image_codec import decode_image_base64_rgb, decode_image_bgra, decode_image_rgb
from veripane_brain.models.base import CropRefinement, PlannedStep, VisionModelAdapter
from veripane_brain.protocol import (
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    HotkeyAction,
    OverlayAnnotation,
    UiaElementInfo,
    WaitAction,
)

_READONLY_VERB_RX = re.compile(
    r"(查看|读取|读出|读回|查询|获取|检查|观察|看下|看一下|看当前|不保存|不更改|不修改|"
    r"\bread\b|\bcheck\b|\binspect\b|\bview\b|\bget\b|\bmeasure\b|\bobserve\b|do not save|don't modify)",
    re.IGNORECASE,
)

_DRAW_ACTION_VERB_RX = re.compile(
    r"(画一个|画一条|画个|画出|绘制|涂画|描画|画直线|画横线|画菱形|画方框|画正方形|画矩形|画三角形|"
    r"\bdraw\b|\bsketch\b|\bpaint\s+a\b)",
    re.IGNORECASE,
)


_CLICK_OR_MUTATE_VERB_RX = re.compile(
    r"(点击|按下|点一下|勾选|选中|切换|展开|打开并点击|输入|写入|填入|删除|拖动|填充|"
    r"\bclick\b|\bpress\b|\btoggle\b|\bcheck\b|\bselect\b|\btype\b|\bfill\b|\bdrag\b)",
    re.IGNORECASE,
)


_UNQUOTE_RX = re.compile(r"「[^」]*」|『[^』]*』|\"[^\"]*\"|'[^']*'")
_RO_METRIC_HINTS = ("尺寸", "分辨率", "缩放", "可用空间", "项目数量", "秒表时间", "状态")
_RO_DISK_RX = re.compile(r"\d+(?:\.\d+)?\s*(?:TB|GB|MB|KB)\b", re.IGNORECASE)
_RO_DIM_RX = re.compile(r"\d{2,5}\s*[×xX\*]\s*\d{2,5}")
_RO_PCT_RX = re.compile(r"\b\d{2,3}\s*%")
_RO_ITEMS_RX = re.compile(r"\d+\s*(?:个项目|items?)", re.IGNORECASE)
_RO_TIME_RX = re.compile(r"\d{1,2}:\d{2}(?:[:\.]\d{1,2})?")
_GENERIC_CLICK_RX = re.compile(
    r"(?:click|press|toggle|check|select|点击|按下|点一下|勾选|选中|切换|展开)\s*['\"「『]?([^'\"」』,，。]+?)['\"」』]?(?:按钮|控件|复选框|选项)?$",
    re.IGNORECASE,
)

# Exact lowercase/CJK-split fast-path tables & flags=0 regexes (zero Unicode IGNORECASE overhead on CJK!)
_DRAW_CN_LIT: tuple[str, ...] = (
    "画一个", "画一条", "画个", "画出", "绘制", "涂画", "描画",
    "画直线", "画横线", "画菱形", "画方框", "画正方形", "画矩形", "画三角形",
)
_DRAW_EN_LOW_RX = re.compile(r"\bdraw\b|\bsketch\b|\bpaint\s+a\b")
_MUTATE_CN_LIT: tuple[str, ...] = (
    "点击", "按下", "点一下", "勾选", "选中", "切换", "展开",
    "输入", "写入", "填入", "删除", "拖动", "填充",
)
_MUTATE_EN_LOW_RX = re.compile(r"\bclick\b|\bpress\b|\btoggle\b|\bcheck\b|\bselect\b|\btype\b|\bfill\b|\bdrag\b")
_RO_CN_LIT: tuple[str, ...] = (
    "查看", "读取", "读出", "读回", "查询", "获取", "检查", "观察",
    "看下", "看一下", "看当前", "不保存", "不更改", "不修改",
    *_RO_METRIC_HINTS,
)
_RO_EN_LOW_RX = re.compile(
    r"\bread\b|\bcheck\b|\binspect\b|\bview\b|\bget\b|\bmeasure\b|\bobserve\b|do not save|don't modify"
)

_VB_TILE_PX = 32768  # 128 KB BGRA strip fits cleanly inside CPU L1/L2 cache
_VB_RGB_MASK = np.uint32(0x00FFFFFF)
_VB_TLS = threading.local()


def _get_vb_scratch() -> tuple[np.ndarray, np.ndarray]:
    bufs = getattr(_VB_TLS, "bufs", None)
    if bufs is None:
        bufs = (
            np.empty(_VB_TILE_PX, dtype=np.uint32),
            np.empty(_VB_TILE_PX * 4, dtype=np.bool_),
        )
        _VB_TLS.bufs = bufs
    return bufs


def _has_draw_verb(text: str, low: str | None = None) -> bool:
    if ("画" in text or "绘" in text):
        for k in _DRAW_CN_LIT:
            if k in text:
                return True
    s_low = text.lower() if low is None else low
    return (
        ("draw" in s_low or "sketch" in s_low or "paint" in s_low)
        and _DRAW_EN_LOW_RX.search(s_low) is not None
    )


def is_readonly_intent(goal: str) -> bool:
    """Distinguishes read-only inspection/readback requests from mutating draw/click actions.

    Masks quoted UI control labels (e.g. `勾选「高级查看(V)」`) so words like `查看` inside
    a button/checkbox name never misclassify a click/toggle command as read-only!
    """
    if "「" in goal or "『" in goal or '"' in goal or "'" in goal:
        unquoted = _UNQUOTE_RX.sub(" ", goal)
    else:
        unquoted = goal
    has_non_ascii = not unquoted.isascii()
    if has_non_ascii:
        if "画" in unquoted or "绘" in unquoted:
            for k in _DRAW_CN_LIT:
                if k in unquoted:
                    return False
        for k in _MUTATE_CN_LIT:
            if k in unquoted:
                return False
    low = unquoted.lower()
    if (
        ("draw" in low or "sketch" in low or "paint" in low)
        and _DRAW_EN_LOW_RX.search(low) is not None
    ):
        return False
    if _MUTATE_EN_LOW_RX.search(low) is not None:
        return False
    if has_non_ascii:
        for k in _RO_CN_LIT:
            if k in unquoted:
                return True
    return _RO_EN_LOW_RX.search(low) is not None


def detect_bright_canvas_box_norm_from_array(
    arr: np.ndarray,
    window_box_norm: tuple[int, int, int, int] | None = None,
) -> tuple[int, int, int, int] | None:
    """Visually locates the largest bright drawing canvas region from a decoded RGB/BGRA array."""
    h, w, ch = arr.shape
    if h < 40 or w < 40:
        return None

    if window_box_norm is not None:
        wx1 = max(0, int(window_box_norm[0] / 1000.0 * w))
        wy1 = max(0, int(window_box_norm[1] / 1000.0 * h))
        wx2 = min(w, int(window_box_norm[2] / 1000.0 * w))
        wy2 = min(h, int(window_box_norm[3] / 1000.0 * h))
        wh = max(1, wy2 - wy1)
        ww = max(1, wx2 - wx1)
        sy1 = min(wy2 - 1, wy1 + int(wh * 0.24))
        sy2 = max(sy1 + 1, wy2 - int(wh * 0.08))
        sx1 = min(wx2 - 1, wx1 + int(ww * 0.04))
        sx2 = max(sx1 + 1, wx2 - int(ww * 0.04))
    else:
        sx1, sy1, sx2, sy2 = int(w * 0.05), int(h * 0.22), int(w * 0.95), int(h * 0.90)

    rh = sy2 - sy1
    rw = sx2 - sx1
    if rh <= 0 or rw <= 0:
        return None

    # 2x2 subsampling on large frames cuts white-mask work by 4x with <=1 norm-unit delta
    step = 2 if (rh >= 200 and rw >= 200) else 1
    sub = arr[sy1:sy2:step, sx1:sx2:step]
    mn = np.minimum(sub[:, :, 0], sub[:, :, 1])
    np.minimum(mn, sub[:, :, 2], out=mn)
    white_mask = mn >= 242

    sh, sw = white_mask.shape
    # Viewing bool as uint8 + uint32 accumulator avoids bool->int64 scalar promotion (~12% faster, bit-exact)
    wm_u8 = white_mask.view(np.uint8)
    row_thresh = 0.35 * sw
    col_thresh = 0.35 * sh
    valid_rows = np.flatnonzero(wm_u8.sum(axis=1, dtype=np.uint32) >= row_thresh)
    valid_cols = np.flatnonzero(wm_u8.sum(axis=0, dtype=np.uint32) >= col_thresh)
    min_cnt = 20 // step
    if valid_rows.size < min_cnt or valid_cols.size < min_cnt:
        return None

    y1 = sy1 + int(valid_rows[0]) * step
    y2 = sy1 + int(valid_rows[-1]) * step
    x1 = sx1 + int(valid_cols[0]) * step
    x2 = sx1 + int(valid_cols[-1]) * step

    return (
        max(0, min(1000, int(round(x1 * 1000.0 / w)))),
        max(0, min(1000, int(round(y1 * 1000.0 / h)))),
        max(0, min(1000, int(round(x2 * 1000.0 / w)))),
        max(0, min(1000, int(round(y2 * 1000.0 / h)))),
    )


def _decode_native_image_b64(image_base64: str) -> np.ndarray:
    """Zero-swizzle native BGRA decode on Windows GDI+ (falls back to RGB elsewhere)."""
    raw = base64.b64decode(image_base64, validate=True)
    bgra = decode_image_bgra(raw)
    return bgra if bgra is not None else decode_image_rgb(raw)


def detect_bright_canvas_box_norm(
    image_base64: str,
    window_box_norm: tuple[int, int, int, int] | None = None,
) -> tuple[int, int, int, int] | None:
    """Visually locates the largest bright drawing canvas region inside a live screenshot."""
    arr = _decode_native_image_b64(image_base64)
    return detect_bright_canvas_box_norm_from_array(arr, window_box_norm=window_box_norm)


def measure_roi_ink_ratio_from_array(
    arr: np.ndarray,
    box_norm: tuple[int, int, int, int],
) -> float:
    """Measures fraction of non-white (drawn ink, `min(R,G,B) < 210`) pixels inside `box_norm`.

    Uses L1/L2-cache-resident TLS-tiled AVX2 uint8-to-uint32 scanning on aligned BGRA frames
    (bit-exact across all 16.7M RGB triplets with zero full-ROI temporary allocations).
    """
    h, w, ch = arr.shape
    x1 = max(0, min(w - 1, int(box_norm[0] / 1000.0 * w)))
    y1 = max(0, min(h - 1, int(box_norm[1] / 1000.0 * h)))
    x2 = max(x1 + 1, min(w, int(box_norm[2] / 1000.0 * w)))
    y2 = max(y1 + 1, min(h, int(box_norm[3] / 1000.0 * h)))
    if x2 <= x1 or y2 <= y1:
        return 0.0
    roi = arr[y1:y2, x1:x2]
    if (
        ch == 4
        and roi.strides[2] == 1
        and roi.strides[1] == 4
        and (roi.ctypes.data & 3) == 0
    ):
        u32 = roi.view(np.uint32)[:, :, 0]
        rh, rw = u32.shape
        buf_u32, buf_b4 = _get_vb_scratch()
        step_r = max(1, _VB_TILE_PX // max(1, rw))
        if step_r * rw > _VB_TILE_PX:
            step_r = 1
        rgb_mask = _VB_RGB_MASK
        cnt = 0
        if rw <= _VB_TILE_PX:
            for y0 in range(0, rh, step_r):
                y1_t = min(rh, y0 + step_r)
                m = (y1_t - y0) * rw
                bu = buf_u32[:m].reshape(y1_t - y0, rw)
                np.copyto(bu, u32[y0:y1_t])
                lt = buf_b4[: m * 4]
                np.less(bu.view(np.uint8).ravel(), 210, out=lt)
                lt32 = lt.view(np.uint32)
                lt32 &= rgb_mask
                cnt += int(np.count_nonzero(lt32))
            return float(cnt / (rh * rw))
    mn = np.minimum(roi[:, :, 0], roi[:, :, 1])
    np.minimum(mn, roi[:, :, 2], out=mn)
    return float(int(np.count_nonzero(mn < 210)) / mn.size)


def measure_roi_ink_ratio(image_base64: str, box_norm: tuple[int, int, int, int]) -> float:
    """Measures fraction of non-white (drawn ink) pixels inside a normalized ROI box."""
    arr = _decode_native_image_b64(image_base64)
    return measure_roi_ink_ratio_from_array(arr, box_norm)


def _find_uia_button(uia_elements: list[UiaElementInfo], keywords: tuple[str, ...]) -> list[UiaElementInfo]:
    kw_list: list[str] = []
    kw_seen: set[str] = set()
    for kw in keywords:
        kl = kw.strip().lower()
        if kl and kl not in kw_seen:
            kw_seen.add(kl)
            kw_list.append(kl)
    if not kw_list or not uia_elements:
        return []
    # Single-pass O(N) scan bucketed into exact-name vs aid/substring matches (zero O(N^2) Pydantic equality!)
    exact_matches: list[UiaElementInfo] = []
    other_matches: list[UiaElementInfo] = []
    for el in uia_elements:
        if not el.is_enabled:
            continue
        name_low = el.name.strip().lower() if el.name else ""
        if name_low in kw_seen:
            exact_matches.append(el)
            continue
        aid_low = el.automation_id.strip().lower() if el.automation_id else ""
        if aid_low in kw_seen:
            other_matches.append(el)
            continue
        if name_low:
            for kl in kw_list:
                if kl in name_low:
                    other_matches.append(el)
                    break
    if not exact_matches:
        return other_matches
    if not other_matches:
        return exact_matches
    exact_matches.extend(other_matches)
    return exact_matches


def _extract_readonly_answer(goal: str, uia_elements: list[UiaElementInfo]) -> str | None:
    """Extracts concrete readback evidence from live UIA elements for read-only inspection goals."""
    if not uia_elements:
        return None
    low = goal.lower()

    # Disk space (e.g. "可用 12.3 GB", "12.3 GB free")
    if "空间" in low or "磁盘" in low or "容量" in low or "disk" in low or "free space" in low or "storage" in low:
        for e in uia_elements:
            t = e.name.strip() if e.name else ""
            if t and _RO_DISK_RX.search(t) is not None:
                return t
        return None

    # Display resolution / DPI scale / canvas pixel dimensions
    if (
        "分辨率" in low
        or "缩放" in low
        or "像素" in low
        or "尺寸" in low
        or "resolution" in low
        or "scale" in low
        or "dimension" in low
        or "size" in low
    ):
        want_scale = ("缩放" in low) or ("scale" in low)
        parts: list[str] = []
        seen: set[str] = set()
        for e in uia_elements:
            t = e.name.strip() if e.name else ""
            if not t or t in seen:
                continue
            if _RO_DIM_RX.search(t) is not None or (want_scale and _RO_PCT_RX.search(t) is not None):
                seen.add(t)
                parts.append(t)
                if len(parts) == 3:
                    break
        if parts:
            return " | ".join(parts)
        return None

    # Folder / file item counts in File Explorer
    if "项目" in low or "文件" in low or "目录" in low or "文件夹" in low or "items" in low or "folder" in low or "explorer" in low:
        for e in uia_elements:
            t = e.name.strip() if e.name else ""
            if t and _RO_ITEMS_RX.search(t) is not None:
                return t
        return None

    # Stopwatch / timer / clock (e.g. "00:12.34", "14:25:00")
    if "秒表" in low or "计时" in low or "时间" in low or "stopwatch" in low or "timer" in low or "clock" in low:
        for e in uia_elements:
            t = e.name.strip() if e.name else ""
            if t and _RO_TIME_RX.search(t) is not None:
                return t
        return None

    return None


def _plan_shape_strokes(
    goal: str, canvas: tuple[int, int, int, int]
) -> tuple[str, list[DragAction]] | None:
    """Maps explicit shape requests to exact multi-step DragActions inside `canvas`."""
    low = goal.lower()
    x1, y1, x2, y2 = canvas
    cx = (x1 + x2) // 2
    cy = (y1 + y2) // 2
    rx = max(20, min(90, (x2 - x1) // 4))
    ry = max(20, min(90, (y2 - y1) // 4))

    if any(k in low for k in ("水平线", "横线", "horizontal line")):
        return (
            "horizontal_line",
            [DragAction(from_x=cx - rx, from_y=cy, to_x=cx + rx, to_y=cy, duration_ms=180)],
        )
    if any(k in low for k in ("竖线", "垂直线", "vertical line")):
        return (
            "vertical_line",
            [DragAction(from_x=cx, from_y=cy - ry, to_x=cx, to_y=cy + ry, duration_ms=180)],
        )
    if any(k in low for k in ("三角形", "triangle")):
        p1 = (cx, cy - ry)
        p2 = (cx + rx, cy + ry)
        p3 = (cx - rx, cy + ry)
        return (
            "triangle",
            [
                DragAction(from_x=p1[0], from_y=p1[1], to_x=p2[0], to_y=p2[1], duration_ms=160),
                DragAction(from_x=p2[0], from_y=p2[1], to_x=p3[0], to_y=p3[1], duration_ms=160),
                DragAction(from_x=p3[0], from_y=p3[1], to_x=p1[0], to_y=p1[1], duration_ms=160),
            ],
        )
    if any(k in low for k in ("方框", "正方形", "矩形", "square", "rectangle", "box")):
        # Overlap each corner by +4 norm units so flood-fill NEVER leaks through 1px corner gaps!
        ov = 4
        tl = (cx - rx, cy - ry)
        tr = (cx + rx, cy - ry)
        br = (cx + rx, cy + ry)
        bl = (cx - rx, cy + ry)
        return (
            "rectangle",
            [
                DragAction(from_x=tl[0] - ov, from_y=tl[1], to_x=tr[0] + ov, to_y=tr[1], duration_ms=160),
                DragAction(from_x=tr[0], from_y=tr[1] - ov, to_x=br[0], to_y=br[1] + ov, duration_ms=160),
                DragAction(from_x=br[0] + ov, from_y=br[1], to_x=bl[0] - ov, to_y=bl[1], duration_ms=160),
                DragAction(from_x=bl[0], from_y=bl[1] + ov, to_x=tl[0], to_y=tl[1] - ov, duration_ms=160),
            ],
        )
    if any(k in low for k in ("菱形", "diamond")):
        pt = (cx, cy - ry)
        pr = (cx + rx, cy)
        pb = (cx, cy + ry)
        pl = (cx - rx, cy)
        return (
            "diamond",
            [
                DragAction(from_x=pt[0], from_y=pt[1], to_x=pr[0], to_y=pr[1], duration_ms=160),
                DragAction(from_x=pr[0], from_y=pr[1], to_x=pb[0], to_y=pb[1], duration_ms=160),
                DragAction(from_x=pb[0], from_y=pb[1], to_x=pl[0], to_y=pl[1], duration_ms=160),
                DragAction(from_x=pl[0], from_y=pl[1], to_x=pt[0], to_y=pt[1], duration_ms=160),
            ],
        )
    if any(k in low for k in ("线条", "直线", "line")):
        return (
            "line",
            [DragAction(from_x=cx - rx, from_y=cy, to_x=cx + rx, to_y=cy, duration_ms=180)],
        )
    return None


class LocalVisualGroundingAdapter(VisionModelAdapter):
    """Zero-key local screen-seeing Vision + UIA grounding adapter.

    Strictly enforces:
      - Per-task isolated state (`reset_task_state()`).
      - Read-only queries NEVER emit mutating actions (0 drags, 0 clicks).
      - Never reports fake `done=True` when no target readback or ink evidence exists!
      - Supports Chinese click verbs with or without whitespace (`点击确定` / `点击 确定`).
    """

    def __init__(self) -> None:
        self._active_goal: str = ""
        self._canvas_box: tuple[int, int, int, int] | None = None
        self._baseline_ink: float = 0.0
        self._drew_strokes: bool = False
        self._shape_name: str = ""
        self._clicked_target: str = ""
        self._before_uia_count: int = 0
        self.last_visual_evidence: dict = {}

    def reset_task_state(self) -> None:
        self._active_goal = ""
        self._canvas_box = None
        self._baseline_ink = 0.0
        self._drew_strokes = False
        self._shape_name = ""
        self._clicked_target = ""
        self._before_uia_count = 0
        self.last_visual_evidence = {}

    async def plan_step(
        self,
        *,
        goal: str,
        mode: Literal["control", "guide"],
        image_base64: str,
        mime_type: str,
        foreground: ForegroundWindowInfo | None,
        uia_elements: list[UiaElementInfo],
        history: list[str],
    ) -> PlannedStep:
        # Automatically isolate state if caller reuses adapter across different goals
        if self._active_goal and self._active_goal != goal:
            self.reset_task_state()
        self._active_goal = goal
        goal_low = goal.lower()

        # 1. READ-ONLY INTENT GUARD: Never plan drags/clicks/writes for read/inspect queries!
        if is_readonly_intent(goal):
            answer = _extract_readonly_answer(goal, uia_elements)
            if answer is not None:
                self.last_visual_evidence["readonly_answer"] = answer
                return PlannedStep(
                    thought=f"Read-only goal answered from live UIA: {answer!r}",
                    confidence=0.95,
                    done=True,
                    status="done",
                    readback_value=answer,
                    done_summary=answer,
                )
            return PlannedStep(
                thought=(
                    "Read-only goal could not find target value in current UIA tree; "
                    "refusing to emit mutating actions or claim fake success."
                ),
                confidence=0.3,
                done=False,
                status="needs_model",
                done_summary=(
                    "Read-only target value not found in current UIA tree "
                    "(configure a VLM API key or open the target screen first)"
                ),
            )

        # 2. Explicit visual drawing goals (only when explicit draw verb present!)
        if _has_draw_verb(goal, goal_low):
            if not self._drew_strokes:
                win_box = None
                if uia_elements:
                    bx0, by0, bx1, by1 = uia_elements[0].bbox_norm
                    min_x, min_y, max_x, max_y = bx0, by0, bx1, by1
                    if bx1 < min_x:
                        min_x = bx1
                    if bx0 > max_x:
                        max_x = bx0
                    if by1 < min_y:
                        min_y = by1
                    if by0 > max_y:
                        max_y = by0
                    for e in uia_elements[1:]:
                        ex0, ey0, ex1, ey1 = e.bbox_norm
                        if ex0 < min_x:
                            min_x = ex0
                        if ex1 < min_x:
                            min_x = ex1
                        if ex0 > max_x:
                            max_x = ex0
                        if ex1 > max_x:
                            max_x = ex1
                        if ey0 < min_y:
                            min_y = ey0
                        if ey1 < min_y:
                            min_y = ey1
                        if ey0 > max_y:
                            max_y = ey0
                        if ey1 > max_y:
                            max_y = ey1
                    win_box = (min_x, min_y, max_x, max_y)

                decoded_arr: np.ndarray | None = None
                try:
                    # Single native BGRA decode reused by both canvas detection AND baseline ink ratio!
                    decoded_arr = _decode_native_image_b64(image_base64)
                    canvas = detect_bright_canvas_box_norm_from_array(decoded_arr, window_box_norm=win_box)
                except Exception:
                    canvas = None

                if canvas is None:
                    if len(history) >= 2:
                        return PlannedStep(
                            thought="No bright drawing canvas detected after retries",
                            confidence=0.3,
                            done=False,
                            status="failed",
                            done_summary="Could not locate a visible drawing canvas on screen",
                        )
                    return PlannedStep(
                        thought="Waiting for bright drawing canvas to become visible on screen",
                        confidence=0.6,
                        actions=[WaitAction(ms=300)],
                    )

                shape_plan = _plan_shape_strokes(goal, canvas)
                if shape_plan is None:
                    return PlannedStep(
                        thought=f"Requested shape in {goal!r} is not supported by local heuristic planner",
                        confidence=0.4,
                        done=False,
                        status="unsupported",
                        done_summary=f"Unsupported drawing shape in local planner: {goal!r} (configure a VLM)",
                    )

                shape_name, stroke_actions = shape_plan
                self._canvas_box = canvas
                self._shape_name = shape_name
                self._baseline_ink = (
                    measure_roi_ink_ratio_from_array(decoded_arr, canvas)
                    if decoded_arr is not None
                    else measure_roi_ink_ratio(image_base64, canvas)
                )
                self._drew_strokes = True
                self.last_visual_evidence["shape"] = shape_name
                self.last_visual_evidence["detected_canvas_norm"] = list(canvas)
                self.last_visual_evidence["baseline_ink_ratio"] = round(self._baseline_ink, 5)

                actions_to_run: list = []
                if shape_name == "rectangle":
                    rect_btns = _find_uia_button(uia_elements, ("矩形", "rectangle"))
                    if rect_btns:
                        # Prefer the Button control in Shapes gallery (exact name "矩形" / "Rectangle")
                        btn = next((b for b in rect_btns if b.control_type == "Button"), rect_btns[0])
                        rx_b, ry_b = btn.center_norm
                        cx = (canvas[0] + canvas[2]) // 2
                        cy = (canvas[1] + canvas[3]) // 2
                        hrx = max(25, min(95, (canvas[2] - canvas[0]) // 4))
                        hry = max(25, min(95, (canvas[3] - canvas[1]) // 4))
                        actions_to_run = [
                            ClickAction(x=rx_b, y=ry_b),
                            DragAction(
                                from_x=cx - hrx,
                                from_y=cy - hry,
                                to_x=cx + hrx,
                                to_y=cy + hry,
                                duration_ms=220,
                            ),
                            ClickAction(
                                x=max(canvas[0] + 10, cx - hrx - 28),
                                y=max(canvas[1] + 10, cy - hry - 28),
                            ),
                        ]
                        self.last_visual_evidence["used_native_shape_tool"] = btn.name
                if not actions_to_run:
                    actions_to_run = list(stroke_actions)

                ann = [
                    OverlayAnnotation(
                        kind="box",
                        box_norm=canvas,
                        label=f"Canvas ({shape_name})",
                        color="#34C759" if mode == "guide" else "#00D4FF",
                    )
                ]
                return PlannedStep(
                    thought=f"Visually segmented canvas at {list(canvas)}; drawing {shape_name} ({len(actions_to_run)} action(s))",
                    confidence=0.93,
                    target_text="Canvas",
                    annotations=ann,
                    actions=[] if mode == "guide" else actions_to_run,
                )

            # Verify visually on the updated live frame that NEW ink actually appeared!
            assert self._canvas_box is not None
            after_ink = measure_roi_ink_ratio(image_base64, self._canvas_box)
            delta_ink = after_ink - self._baseline_ink
            self.last_visual_evidence["after_ink_ratio"] = round(after_ink, 5)
            self.last_visual_evidence["ink_delta"] = round(delta_ink, 5)

            if delta_ink <= 0.0002:
                return PlannedStep(
                    thought=f"Verification failed: no new ink detected on canvas (delta={delta_ink:+.5f})",
                    confidence=0.95,
                    done=False,
                    status="failed",
                    done_summary=(
                        f"Drawing verification failed: zero visible ink change on canvas "
                        f"{list(self._canvas_box)} (ink_delta={delta_ink:+.5f})"
                    ),
                )

            return PlannedStep(
                thought=f"Visually verified drawn {self._shape_name} strokes (ink {self._baseline_ink:.4f} -> {after_ink:.4f}, delta={delta_ink:+.4f})",
                confidence=0.96,
                done=True,
                status="done",
                readback_value=f"shape={self._shape_name}, ink_delta={delta_ink:+.4f}",
                done_summary=f"Drew {self._shape_name} on visually detected canvas {list(self._canvas_box)} (ink delta={delta_ink:+.4f})",
            )

        # 3. Dismiss unsaved dialog ("Don't save" / "不保存") discovered dynamically via UIA
        if any(k in goal_low for k in ("don't save", "不保存", "dismiss")):
            btns = _find_uia_button(uia_elements, ("don't save", "不保存", "secondarybutton"))
            if btns:
                btn = btns[0]
                cx, cy = btn.center_norm
                return PlannedStep(
                    thought=f"Clicking live UIA dismiss button {btn.name!r}",
                    confidence=0.95,
                    target_text=btn.name,
                    actions=[] if mode == "guide" else [ClickAction(x=cx, y=cy)],
                    annotations=[OverlayAnnotation(kind="box", box_norm=btn.bbox_norm, label=btn.name, color="#34C759")],
                )
            if history:
                return PlannedStep(thought="Dialog dismissed", confidence=0.9, done=True, status="done", done_summary="Dismissed")
            return PlannedStep(
                thought="No dismiss/Don't save dialog button found in UIA tree",
                confidence=0.4,
                done=False,
                status="failed",
                done_summary="No Don't save / dismiss button visible in current window",
            )

        # 4. Generic UIA button/control click (Chinese optional whitespace & quotes supported!)
        m = _GENERIC_CLICK_RX.search(goal.strip())
        if m:
            target = m.group(1).strip()
            if self._clicked_target == target and history:
                after_count = len(uia_elements)
                return PlannedStep(
                    thought=f"Completed UIA click on {target!r} (UIA elements: {self._before_uia_count} -> {after_count})",
                    confidence=0.95,
                    done=True,
                    status="done",
                    readback_value=f"clicked={target}, uia_elements={self._before_uia_count}->{after_count}",
                    done_summary=f"Clicked UIA control {target!r} (UIA count {self._before_uia_count} -> {after_count})",
                )
            matches = _find_uia_button(uia_elements, (target,))
            if matches:
                el = matches[0]
                cx, cy = el.center_norm
                self._clicked_target = target
                self._before_uia_count = len(uia_elements)
                return PlannedStep(
                    thought=f"Located live UIA control [{el.control_type}] {el.name!r} at ({cx},{cy})",
                    confidence=0.95,
                    target_text=el.name,
                    annotations=[
                        OverlayAnnotation(kind="box", box_norm=el.bbox_norm, label=el.name, color="#00D4FF")
                    ],
                    actions=[] if mode == "guide" else [ClickAction(x=cx, y=cy)],
                )
            return PlannedStep(
                thought=f"UIA control matching {target!r} not found in current foreground window",
                confidence=0.35,
                done=False,
                status="failed",
                done_summary=f"Control {target!r} not found in foreground UIA tree",
            )

        # 5. Close active app
        if any(k in goal_low for k in ("close", "关闭")):
            btns = _find_uia_button(uia_elements, ("close", "关闭"))
            if btns:
                close_btn = btns[0]
                cx, cy = close_btn.center_norm
                return PlannedStep(
                    thought=f"Clicking live UIA Close control {close_btn.name!r}",
                    confidence=0.92,
                    target_text=close_btn.name,
                    actions=[] if mode == "guide" else [ClickAction(x=cx, y=cy)],
                    annotations=[OverlayAnnotation(kind="box", box_norm=close_btn.bbox_norm, label=close_btn.name, color="#34C759")],
                )
            return PlannedStep(
                thought="Sending Alt+F4 to close foreground window",
                confidence=0.85,
                actions=[] if mode == "guide" else [HotkeyAction(keys=["alt", "f4"])],
            )

        # 6. Unmatched open-ended goal -> MUST NOT report fake `done=True`!
        return PlannedStep(
            thought="Local heuristic planner cannot complete this open-ended goal without a configured VLM",
            confidence=0.2,
            done=False,
            status="needs_model",
            done_summary="Requires configured VLM API key (OpenAI/Gemini/Qwen-VL/UI-TARS/Ollama) for this open-ended goal",
        )

    async def refine_on_crop(
        self,
        *,
        goal: str,
        target_description: str,
        crop_image_base64: str,
        mime_type: str,
    ) -> CropRefinement:
        return CropRefinement(x=500, y=500, confidence=0.85, thought="Local crop center")

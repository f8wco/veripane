"""Hybrid COM UIA + Dual-Polarity Windows OCR semantic text grounding (`click_text` & `type_into`).

Allows external AI clients to click any visible button, tab, menu item, or Canvas label by its
text (`click_text`) or locate a labeled input field and type text into it (`type_into`) in a
single `desktop_perform_actions` step — ZERO coordinates, ZERO extra `screen_observe` round-trips,
ZERO image tokens — while preserving full 4-tier Gatekeeper checks (clicking "永久删除" or typing
dangerous shell commands / into Tier-3 password/CAPTCHA fields is still blocked!), hardware
`EMERGENCY_STOP`, and post-action visual verification.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.protocol import UiaElementInfo

VALID_CLICK_TEXT_SOURCES = frozenset({"auto", "uia", "ocr"})
VALID_MATCH_MODES = frozenset({"contains", "exact", "regex"})
VALID_BUTTONS = frozenset({"left", "right", "middle"})

_INTERACTIVE_UIA = frozenset(
    {
        "Button",
        "CheckBox",
        "RadioButton",
        "MenuItem",
        "TabItem",
        "Hyperlink",
        "ComboBox",
        "ListItem",
        "SplitButton",
        "TreeItem",
        "Edit",
    }
)


_INPUT_UIA_TYPES = frozenset({"Edit", "ComboBox", "Document", "Spinner"})


@dataclass(frozen=True)
class ClickTextSpec:
    text: str
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    button: str = "left"
    clicks: int = 1
    timeout_ms: int = 2000
    poll_ms: int = 60
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass(frozen=True)
class TypeIntoSpec:
    target: str
    text: str
    clear_first: bool = True
    submit: bool = False
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    timeout_ms: int = 2000
    poll_ms: int = 60
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class TextTargetOutcome:
    matched: bool
    source: str = ""  # "com_uia" | "win_ocr"
    strategy: str = ""  # "direct" | "adjacent_input" | "ocr_adjacent_input" | "ocr_direct"
    name: str = ""
    label_text: str = ""
    control_type: str = ""
    bbox_norm: tuple[int, int, int, int] = (0, 0, 0, 0)
    center_norm: tuple[int, int] = (0, 0)
    match_count: int = 0
    elapsed_ms: float = 0.0
    polls: int = 0
    blocked_by_emergency_stop: bool = False
    reason: str = ""
    last_uia: Any = None


def parse_click_text_spec(raw: dict[str, Any], *, index: int = 0) -> ClickTextSpec:
    """Strictly validates a `click_text` action dict before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {"kind", "text", "source", "match_mode", "index", "button", "clicks", "timeout_ms", "poll_ms"}
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    text = raw.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError(f"Validation failed at '{prefix}.text': non-empty string required")

    source = raw.get("source", "auto")
    if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
        raise ValueError(
            f"Validation failed at '{prefix}.source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
        )

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
        )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(text, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at '{prefix}.text': invalid regex ({exc})") from exc

    def _check_int(name: str, default: int, lo: int, hi: int) -> int:
        v = raw.get(name, default)
        if not isinstance(v, int) or isinstance(v, bool) or v < lo or v > hi:
            raise ValueError(
                f"Validation failed at '{prefix}.{name}': must be integer in [{lo}, {hi}], got {v!r}"
            )
        return int(v)

    button = raw.get("button", "left")
    if not isinstance(button, str) or button not in VALID_BUTTONS:
        raise ValueError(
            f"Validation failed at '{prefix}.button': must be one of {sorted(VALID_BUTTONS)}, got {button!r}"
        )

    return ClickTextSpec(
        text=text.strip(),
        source=source,
        match_mode=match_mode,
        index=_check_int("index", 0, 0, 50),
        button=button,
        clicks=_check_int("clicks", 1, 1, 3),
        timeout_ms=_check_int("timeout_ms", 2000, 0, 15000),
        poll_ms=_check_int("poll_ms", 60, 30, 500),
        compiled_regex=compiled_re,
    )


def parse_type_into_spec(raw: dict[str, Any], *, index: int = 0) -> TypeIntoSpec:
    """Strictly validates a `type_into` action dict before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {
        "kind",
        "target",
        "text",
        "clear_first",
        "submit",
        "source",
        "match_mode",
        "index",
        "timeout_ms",
        "poll_ms",
    }
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    target = raw.get("target")
    if not isinstance(target, str) or not target.strip():
        raise ValueError(f"Validation failed at '{prefix}.target': non-empty string required")

    text = raw.get("text")
    if not isinstance(text, str):
        raise ValueError(f"Validation failed at '{prefix}.text': string required")

    clear_first = raw.get("clear_first", True)
    if not isinstance(clear_first, bool):
        raise ValueError(f"Validation failed at '{prefix}.clear_first': boolean required")

    submit = raw.get("submit", False)
    if not isinstance(submit, bool):
        raise ValueError(f"Validation failed at '{prefix}.submit': boolean required")

    if not text and not clear_first and not submit:
        raise ValueError(
            f"Validation failed at '{prefix}.text': empty text requires clear_first=true or submit=true"
        )

    source = raw.get("source", "auto")
    if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
        raise ValueError(
            f"Validation failed at '{prefix}.source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
        )

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
        )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(target, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at '{prefix}.target': invalid regex ({exc})") from exc

    def _check_int(name: str, default: int, lo: int, hi: int) -> int:
        v = raw.get(name, default)
        if not isinstance(v, int) or isinstance(v, bool) or v < lo or v > hi:
            raise ValueError(
                f"Validation failed at '{prefix}.{name}': must be integer in [{lo}, {hi}], got {v!r}"
            )
        return int(v)

    return TypeIntoSpec(
        target=target.strip(),
        text=text,
        clear_first=clear_first,
        submit=submit,
        source=source,
        match_mode=match_mode,
        index=_check_int("index", 0, 0, 50),
        timeout_ms=_check_int("timeout_ms", 2000, 0, 15000),
        poll_ms=_check_int("poll_ms", 60, 30, 500),
        compiled_regex=compiled_re,
    )


def _matches_text(
    candidate: str,
    needle: str,
    match_mode: str,
    compiled_regex: re.Pattern[str] | None,
) -> tuple[bool, bool]:
    """Returns `(matched, is_exact)` for `candidate` against `needle`."""
    cand = (candidate or "").strip()
    if not cand:
        return (False, False)
    if match_mode == "regex":
        if compiled_regex is None:
            return (False, False)
        m = compiled_regex.search(cand)
        return (bool(m), bool(m and m.span() == (0, len(cand))))
    low_c = cand.lower()
    low_t = needle.lower()
    if match_mode == "exact":
        return (low_c == low_t, low_c == low_t)
    if low_t in low_c:
        return (True, low_c == low_t)
    return (False, False)


def _matches(candidate: str, spec: ClickTextSpec) -> tuple[bool, bool]:
    """Returns `(matched, is_exact)` for `candidate` against `spec`."""
    return _matches_text(candidate, spec.text, spec.match_mode, spec.compiled_regex)


def select_best_uia_match(
    elements: list[UiaElementInfo], spec: ClickTextSpec
) -> tuple[UiaElementInfo | None, int]:
    """Ranks matching UIA elements (exact + interactive first, then reading order) and picks `spec.index`."""
    matches: list[tuple[int, int, int, UiaElementInfo]] = []
    for el in elements:
        x1, y1, x2, y2 = el.bbox_norm
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        ok, is_exact = _matches(el.name or "", spec)
        if not ok and el.automation_id:
            ok, is_exact = _matches(el.automation_id, spec)
        if not ok:
            continue
        is_inter = el.is_enabled and el.control_type in _INTERACTIVE_UIA
        if is_inter and is_exact:
            prio = 0
        elif is_inter:
            prio = 1
        elif is_exact:
            prio = 2
        else:
            prio = 3
        matches.append((prio, int(y1), int(x1), el))

    if not matches:
        return (None, 0)
    matches.sort(key=lambda item: (item[0], item[1], item[2]))
    if spec.index >= len(matches):
        return (None, len(matches))
    return (matches[spec.index][3], len(matches))


def select_best_ocr_match(boxes: list[Any], spec: ClickTextSpec) -> tuple[Any | None, int]:
    """Ranks matching OCR text boxes (exact first, then reading order) and picks `spec.index`."""
    matches: list[tuple[int, int, int, Any]] = []
    for b in boxes:
        txt = str(getattr(b, "text", "") or "")
        bbox = getattr(b, "bbox_norm", (0, 0, 0, 0))
        if len(bbox) != 4 or (bbox[2] - bbox[0]) < 2 or (bbox[3] - bbox[1]) < 2:
            continue
        ok, is_exact = _matches(txt, spec)
        if not ok:
            continue
        matches.append((0 if is_exact else 1, int(bbox[1]), int(bbox[0]), b))

    if not matches:
        return (None, 0)
    matches.sort(key=lambda item: (item[0], item[1], item[2]))
    if spec.index >= len(matches):
        return (None, len(matches))
    return (matches[spec.index][3], len(matches))


async def resolve_click_text_target(
    spec: ClickTextSpec,
    *,
    ipc: Any,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 80,
) -> TextTargetOutcome:
    """Resolves `spec.text` via COM UIA first, falling back to Dual-Polarity Windows OCR."""
    t0 = time.perf_counter()
    deadline = t0 + (spec.timeout_ms / 1000.0)
    poll_sec = spec.poll_ms / 1000.0
    polls = 0
    last_uia: Any = None
    last_match_count = 0

    while True:
        if is_emergency_stopped():
            return TextTargetOutcome(
                matched=False,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                polls=polls,
                blocked_by_emergency_stop=True,
                reason="Aborted click_text grounding: EMERGENCY_STOP is active",
                last_uia=last_uia,
            )

        polls += 1
        uia = await ipc.request_uia(max_elements=max_uia if spec.source != "ocr" else 0)
        last_uia = uia

        # 1. Try fast single-IPC COM UIA first when source in ("auto", "uia")
        if spec.source in ("auto", "uia"):
            el, cnt = select_best_uia_match(uia.elements, spec)
            last_match_count = cnt
            if el is not None:
                x1, y1, x2, y2 = el.bbox_norm
                cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
                cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
                elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                return TextTargetOutcome(
                    matched=True,
                    source="com_uia",
                    name=el.name or el.automation_id or spec.text,
                    control_type=el.control_type,
                    bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                    center_norm=(cx, cy),
                    match_count=cnt,
                    elapsed_ms=elapsed,
                    polls=polls,
                    reason=f"Grounded click_text({spec.text!r}) via COM UIA ({el.name!r}) in {elapsed:.1f} ms",
                    last_uia=uia,
                )

        # 2. Fallback to Dual-Polarity Native-Res Windows OCR when source in ("auto", "ocr")
        if spec.source in ("auto", "ocr") and ocr_fn is not None:
            prev_f = ipc.frames.peek()
            prev_fid = prev_f.frame_id if prev_f is not None else 0
            await ipc.request_frame()
            frame = await ipc.frames.wait_next(timeout=0.8, min_frame_id=prev_fid)
            if frame is None:
                frame = ipc.frames.peek()
            fg_hwnd = int(uia.foreground.hwnd) if uia.foreground else 0
            mon_info = ipc.hello.monitor if ipc.hello else None
            b64 = frame.image_base64 if frame is not None else ""
            if b64 or fg_hwnd:
                ocr_res = await asyncio.to_thread(ocr_fn, b64, fg_hwnd, mon_info)
                boxes = getattr(ocr_res, "boxes", None) or []
                box, cnt = select_best_ocr_match(boxes, spec)
                last_match_count = cnt
                if box is not None:
                    x1, y1, x2, y2 = box.bbox_norm
                    cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
                    cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                    return TextTargetOutcome(
                        matched=True,
                        source="win_ocr",
                        name=str(box.text),
                        control_type="OcrText",
                        bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                        center_norm=(cx, cy),
                        match_count=cnt,
                        elapsed_ms=elapsed,
                        polls=polls,
                        reason=f"Grounded click_text({spec.text!r}) via Windows OCR ({box.text!r}) in {elapsed:.1f} ms",
                        last_uia=uia,
                    )

        now = time.perf_counter()
        remaining = deadline - now
        if remaining <= 0:
            elapsed = round((now - t0) * 1000.0, 1)
            fg_name = uia.foreground.process_name if (uia and uia.foreground) else "<none>"
            return TextTargetOutcome(
                matched=False,
                match_count=last_match_count,
                elapsed_ms=elapsed,
                polls=polls,
                reason=(
                    f"click_text({spec.text!r}, source={spec.source!r}, index={spec.index}) not found "
                    f"on foreground '{fg_name}' after {elapsed:.1f} ms ({polls} polls, matches_seen={last_match_count})"
                ),
                last_uia=last_uia,
            )

        await asyncio.sleep(min(poll_sec, remaining))


def _find_adjacent_input_control(
    label_bbox: tuple[int, int, int, int],
    elements: list[UiaElementInfo],
    *,
    exclude_elem: UiaElementInfo | None = None,
) -> UiaElementInfo | None:
    """Finds the nearest enabled Edit/ComboBox/Document/Spinner right of or directly below `label_bbox`."""
    lx1, ly1, lx2, ly2 = label_bbox
    lcy = (ly1 + ly2) * 0.5
    lh = max(12, ly2 - ly1)
    best: tuple[float, UiaElementInfo] | None = None

    for el in elements:
        if el is exclude_elem or not el.is_enabled or el.control_type not in _INPUT_UIA_TYPES:
            continue
        ex1, ey1, ex2, ey2 = el.bbox_norm
        if (ex2 - ex1) < 8 or (ey2 - ey1) < 4:
            continue
        ecy = (ey1 + ey2) * 0.5

        # Case 1: Input sits horizontally to the right of the label on the same row
        same_row_tol = max(35.0, lh * 2.2)
        if ex1 >= lx1 - 15 and (ex1 - lx2) <= 220 and abs(ecy - lcy) <= same_row_tol:
            score = max(0.0, float(ex1 - lx2)) + abs(ecy - lcy) * 2.5
            if best is None or score < best[0]:
                best = (score, el)
            continue

        # Case 2: Input sits directly below the label (stacked form layout)
        if ey1 >= ly1 and (ey1 - ly2) <= 95:
            horiz_aligned = (ex1 <= lx2 + 40 and ex2 >= lx1 - 40) or abs(ex1 - lx1) <= 120
            if horiz_aligned:
                score = 260.0 + max(0.0, float(ey1 - ly2)) * 2.0 + abs(float(ex1 - lx1))
                if best is None or score < best[0]:
                    best = (score, el)

    return best[1] if best is not None else None


def select_best_input_uia_match(
    elements: list[UiaElementInfo], spec: TypeIntoSpec
) -> tuple[UiaElementInfo | None, str, str, int]:
    """Selects the best input field for `spec.target`.

    Returns `(element_or_none, strategy, matched_label_text, total_matches)`:
      1. Direct enabled input (`Edit`/`ComboBox`/`Document`/`Spinner`) matching `target` by name/automation_id.
      2. Enabled input adjacent (right-of or below) to a matching `Text`/`Custom` label.
      3. Direct fallback matching enabled interactive control (e.g. custom search box).
    """
    # Map box_key -> best (prio, y, x, target_elem, strategy, label_text) so direct_input
    # always wins over adjacent_input when both resolve to the exact same Edit control!
    best_by_box: dict[tuple[int, int, int, int], tuple[int, int, int, UiaElementInfo, str, str]] = {}

    def _offer(
        box_key: tuple[int, int, int, int],
        entry: tuple[int, int, int, UiaElementInfo, str, str],
    ) -> None:
        prev = best_by_box.get(box_key)
        if prev is None or entry[0] < prev[0]:
            best_by_box[box_key] = entry

    for el in elements:
        x1, y1, x2, y2 = el.bbox_norm
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        ok, is_exact = _matches_text(el.name or "", spec.target, spec.match_mode, spec.compiled_regex)
        matched_label = el.name or ""
        if not ok and el.automation_id:
            ok, is_exact = _matches_text(el.automation_id, spec.target, spec.match_mode, spec.compiled_regex)
            matched_label = el.name or el.automation_id
        if not ok:
            continue

        if el.is_enabled and el.control_type in _INPUT_UIA_TYPES:
            prio = 0 if is_exact else 1
            box_key = (int(x1), int(y1), int(x2), int(y2))
            _offer(box_key, (prio, int(y1), int(x1), el, "direct_input", matched_label))
        else:
            adj = _find_adjacent_input_control((int(x1), int(y1), int(x2), int(y2)), elements, exclude_elem=el)
            if adj is not None:
                prio = 2 if is_exact else 3
                ax1, ay1, ax2, ay2 = adj.bbox_norm
                box_key = (int(ax1), int(ay1), int(ax2), int(ay2))
                _offer(box_key, (prio, int(ay1), int(ax1), adj, "adjacent_input", matched_label))
            elif el.is_enabled and el.control_type in (_INTERACTIVE_UIA | {"Custom", "Group", "Pane"}):
                prio = 4 if is_exact else 5
                box_key = (int(x1), int(y1), int(x2), int(y2))
                _offer(box_key, (prio, int(y1), int(x1), el, "direct_fallback", matched_label))

    candidates = list(best_by_box.values())
    if not candidates:
        return (None, "", "", 0)
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    if spec.index >= len(candidates):
        return (None, "", "", len(candidates))
    _, _, _, chosen, strategy, label_text = candidates[spec.index]
    return (chosen, strategy, label_text, len(candidates))


async def resolve_type_into_target(
    spec: TypeIntoSpec,
    *,
    ipc: Any,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 80,
) -> TextTargetOutcome:
    """Resolves `spec.target` to a clickable input field via COM UIA (direct or adjacent) or Windows OCR."""
    t0 = time.perf_counter()
    deadline = t0 + (spec.timeout_ms / 1000.0)
    poll_sec = spec.poll_ms / 1000.0
    polls = 0
    last_uia: Any = None
    last_match_count = 0

    while True:
        if is_emergency_stopped():
            return TextTargetOutcome(
                matched=False,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                polls=polls,
                blocked_by_emergency_stop=True,
                reason="Aborted type_into grounding: EMERGENCY_STOP is active",
                last_uia=last_uia,
            )

        polls += 1
        uia = await ipc.request_uia(max_elements=max_uia if spec.source != "ocr" else 20)
        last_uia = uia

        # 1. Try COM UIA direct input or label-adjacent input first
        if spec.source in ("auto", "uia"):
            el, strategy, label_text, cnt = select_best_input_uia_match(uia.elements, spec)
            last_match_count = cnt
            if el is not None:
                x1, y1, x2, y2 = el.bbox_norm
                cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
                cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
                elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                return TextTargetOutcome(
                    matched=True,
                    source="com_uia",
                    strategy=strategy,
                    name=el.name or el.automation_id or label_text or spec.target,
                    label_text=label_text or el.name or spec.target,
                    control_type=el.control_type,
                    bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                    center_norm=(cx, cy),
                    match_count=cnt,
                    elapsed_ms=elapsed,
                    polls=polls,
                    reason=(
                        f"Grounded type_into({spec.target!r}) via COM UIA ({strategy}: "
                        f"{el.control_type} {el.name or label_text!r}) in {elapsed:.1f} ms"
                    ),
                    last_uia=uia,
                )

        # 2. Fallback to Dual-Polarity Windows OCR (snapping to an adjacent UIA input if present!)
        if spec.source in ("auto", "ocr") and ocr_fn is not None:
            prev_f = ipc.frames.peek()
            prev_fid = prev_f.frame_id if prev_f is not None else 0
            await ipc.request_frame()
            frame = await ipc.frames.wait_next(timeout=0.8, min_frame_id=prev_fid)
            if frame is None:
                frame = ipc.frames.peek()
            fg_hwnd = int(uia.foreground.hwnd) if uia.foreground else 0
            mon_info = ipc.hello.monitor if ipc.hello else None
            b64 = frame.image_base64 if frame is not None else ""
            if b64 or fg_hwnd:
                ocr_res = await asyncio.to_thread(ocr_fn, b64, fg_hwnd, mon_info)
                boxes = getattr(ocr_res, "boxes", None) or []
                proxy_spec = ClickTextSpec(
                    text=spec.target,
                    source="ocr",
                    match_mode=spec.match_mode,
                    index=spec.index,
                    compiled_regex=spec.compiled_regex,
                )
                box, cnt = select_best_ocr_match(boxes, proxy_spec)
                last_match_count = cnt
                if box is not None:
                    bx1, by1, bx2, by2 = (int(v) for v in box.bbox_norm)
                    adj = _find_adjacent_input_control((bx1, by1, bx2, by2), uia.elements)
                    if adj is not None:
                        x1, y1, x2, y2 = adj.bbox_norm
                        strategy = "ocr_adjacent_input"
                        ctype = adj.control_type
                        cname = adj.name or str(box.text)
                    else:
                        x1, y1, x2, y2 = bx1, by1, bx2, by2
                        strategy = "ocr_direct"
                        ctype = "OcrInput"
                        cname = str(box.text)
                    cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
                    cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                    return TextTargetOutcome(
                        matched=True,
                        source="win_ocr",
                        strategy=strategy,
                        name=cname,
                        label_text=str(box.text),
                        control_type=ctype,
                        bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                        center_norm=(cx, cy),
                        match_count=cnt,
                        elapsed_ms=elapsed,
                        polls=polls,
                        reason=(
                            f"Grounded type_into({spec.target!r}) via Windows OCR ({strategy}: "
                            f"{box.text!r}) in {elapsed:.1f} ms"
                        ),
                        last_uia=uia,
                    )

        now = time.perf_counter()
        remaining = deadline - now
        if remaining <= 0:
            elapsed = round((now - t0) * 1000.0, 1)
            fg_name = uia.foreground.process_name if (uia and uia.foreground) else "<none>"
            return TextTargetOutcome(
                matched=False,
                match_count=last_match_count,
                elapsed_ms=elapsed,
                polls=polls,
                reason=(
                    f"type_into({spec.target!r}, source={spec.source!r}, index={spec.index}) not found "
                    f"on foreground '{fg_name}' after {elapsed:.1f} ms ({polls} polls, matches_seen={last_match_count})"
                ),
                last_uia=last_uia,
            )

        await asyncio.sleep(min(poll_sec, remaining))

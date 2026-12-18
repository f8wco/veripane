"""Hybrid COM UIA + Dual-Polarity Windows OCR semantic text grounding (`kind: "click_text"`).

Allows external AI clients to click any visible button, tab, menu item, or Canvas label by its
text in a single `desktop_perform_actions` step — ZERO coordinates, ZERO extra `screen_observe`
round-trips, ZERO image tokens — while preserving full 4-tier Gatekeeper checks (clicking
"永久删除" or "确认转账" by text still triggers Tier-2 confirmation!), hardware `EMERGENCY_STOP`,
and post-action visual verification.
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


@dataclass
class TextTargetOutcome:
    matched: bool
    source: str = ""  # "com_uia" | "win_ocr"
    name: str = ""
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


def _matches(candidate: str, spec: ClickTextSpec) -> tuple[bool, bool]:
    """Returns `(matched, is_exact)` for `candidate` against `spec`."""
    cand = (candidate or "").strip()
    if not cand:
        return (False, False)
    if spec.match_mode == "regex":
        if spec.compiled_regex is None:
            return (False, False)
        m = spec.compiled_regex.search(cand)
        return (bool(m), bool(m and m.span() == (0, len(cand))))
    low_c = cand.lower()
    low_t = spec.text.lower()
    if spec.match_mode == "exact":
        return (low_c == low_t, low_c == low_t)
    if low_t in low_c:
        return (True, low_c == low_t)
    return (False, False)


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

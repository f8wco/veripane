"""Hybrid COM UIA + Dual-Polarity Windows OCR semantic primitives (`click_text`, `type_into`, `scroll_until`, `read_text`).

Allows external AI clients to click (`click_text`), fill forms (`type_into`), scroll until a target
appears (`scroll_until`), and read visible UI text inline (`read_text`) inside `desktop_perform_actions`
— ZERO coordinates, ZERO extra `screen_observe` round-trips, ZERO image tokens — while preserving full
4-tier Gatekeeper checks, Tier-3 privacy redaction, hardware `EMERGENCY_STOP`, and post-action verification.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.protocol import UiaElementInfo
from veripane_brain.verifier import analyze_frame_change

VALID_CLICK_TEXT_SOURCES = frozenset({"auto", "uia", "ocr"})
VALID_MATCH_MODES = frozenset({"contains", "exact", "regex"})
VALID_BUTTONS = frozenset({"left", "right", "middle"})
VALID_SCROLL_DIRECTIONS = frozenset({"down", "up"})
VALID_TOGGLE_STATES = frozenset({"on", "off"})

_CHROME_NAMES_LOW = frozenset(
    {
        "minimize", "maximize", "close", "restore", "system", "application",
        "最小化", "最大化", "关闭", "还原", "向下还原", "系统", "应用程序",
    }
)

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
_DIRECT_FALLBACK_UIA_TYPES = _INTERACTIVE_UIA | frozenset({"Custom", "Group", "Pane"})
_TOGGLE_UIA_TYPES = frozenset({"CheckBox", "RadioButton"})
_TOGGLE_STATES_KNOWN = frozenset({"on", "off", "indeterminate"})

# Across all 1,114,112 Unicode code points, ONLY 'i' (from U+0130 'İ') and 'k' (from U+212A 'K')
# can be produced by str.lower() of a non-ASCII character; all other 24 ASCII letters satisfy
# `(c in s.lower()) <=> (c in s or c.upper() in s)` for EVERY Unicode string `s` without calling `.lower()`.
# Likewise, every CJK Unified Ideograph (U+4E00..U+9FFF) and every ASCII non-letter is strictly
# invariant under `.lower()`, so `(c in s.lower()) <=> (c in s)`.
_SAFE_ASCII_PROBE_RANK: dict[str, int] = {
    ch: rank for rank, ch in enumerate("zqxjvbpfgwymucldrhsnoate")
}


def _pick_contains_probe(compact_lower: str) -> tuple[str, str]:
    """Selects a mathematically lossless zero-allocation prefilter probe `(p_lo, p_hi)` for `compact_lower`.

    Returns:
      - `(inv_char, "")`: single `.lower()`-invariant char (CJK or ASCII digit/symbol); `inv_char in s` is necessary.
      - `(p_lo, p_hi)`: rarest safe ASCII letter + uppercase; `(p_lo in s or p_hi in s)` is necessary.
      - `("", "")`: no lossless ASCII/CJK probe available (e.g. pure `'i'`/`'k'` or pure Cyrillic/Greek).
    """
    if not compact_lower:
        return ("", "")
    inv_char = ""
    best_letter = ""
    best_rank = 999
    for ch in compact_lower:
        o = ord(ch)
        if ("\u4e00" <= ch <= "\u9fff") or (o < 128 and not (97 <= o <= 122)):
            inv_char = ch  # Prefer trailing digit/CJK discriminator (e.g. "Item 90" -> '0', "保存更改" -> '改')
        else:
            r = _SAFE_ASCII_PROBE_RANK.get(ch)
            if r is not None and r < best_rank:
                best_rank = r
                best_letter = ch
    if inv_char:
        return (inv_char, "")
    if best_letter:
        return (best_letter, best_letter.upper())
    return ("", "")


@dataclass(frozen=True, slots=True)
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


_OBJ_NEW = object.__new__
_CT_S0 = ClickTextSpec.text.__set__
_CT_S1 = ClickTextSpec.source.__set__
_CT_S2 = ClickTextSpec.match_mode.__set__
_CT_S3 = ClickTextSpec.index.__set__
_CT_S4 = ClickTextSpec.button.__set__
_CT_S5 = ClickTextSpec.clicks.__set__
_CT_S6 = ClickTextSpec.timeout_ms.__set__
_CT_S7 = ClickTextSpec.poll_ms.__set__
_CT_S8 = ClickTextSpec.compiled_regex.__set__


def _new_click_text_spec(
    text: str,
    source: str = "auto",
    match_mode: str = "contains",
    index: int = 0,
    button: str = "left",
    clicks: int = 1,
    timeout_ms: int = 2000,
    poll_ms: int = 60,
    compiled_regex: re.Pattern[str] | None = None,
) -> ClickTextSpec:
    obj = _OBJ_NEW(ClickTextSpec)
    _CT_S0(obj, text)
    _CT_S1(obj, source)
    _CT_S2(obj, match_mode)
    _CT_S3(obj, index)
    _CT_S4(obj, button)
    _CT_S5(obj, clicks)
    _CT_S6(obj, timeout_ms)
    _CT_S7(obj, poll_ms)
    _CT_S8(obj, compiled_regex)
    return obj


@dataclass(frozen=True, slots=True)
class HoverTextSpec:
    text: str
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    timeout_ms: int = 2000
    poll_ms: int = 60
    dwell_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_HT_S0 = HoverTextSpec.text.__set__
_HT_S1 = HoverTextSpec.source.__set__
_HT_S2 = HoverTextSpec.match_mode.__set__
_HT_S3 = HoverTextSpec.index.__set__
_HT_S4 = HoverTextSpec.timeout_ms.__set__
_HT_S5 = HoverTextSpec.poll_ms.__set__
_HT_S6 = HoverTextSpec.dwell_ms.__set__
_HT_S7 = HoverTextSpec.compiled_regex.__set__


def _new_hover_text_spec(
    text: str,
    source: str = "auto",
    match_mode: str = "contains",
    index: int = 0,
    timeout_ms: int = 2000,
    poll_ms: int = 60,
    dwell_ms: int = 0,
    compiled_regex: re.Pattern[str] | None = None,
) -> HoverTextSpec:
    obj = _OBJ_NEW(HoverTextSpec)
    _HT_S0(obj, text)
    _HT_S1(obj, source)
    _HT_S2(obj, match_mode)
    _HT_S3(obj, index)
    _HT_S4(obj, timeout_ms)
    _HT_S5(obj, poll_ms)
    _HT_S6(obj, dwell_ms)
    _HT_S7(obj, compiled_regex)
    return obj


@dataclass(frozen=True, slots=True)
class SetToggleSpec:
    target: str
    state: str  # "on" | "off"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    timeout_ms: int = 2000
    poll_ms: int = 60
    verify_state: bool = True
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_ST_S0 = SetToggleSpec.target.__set__
_ST_S1 = SetToggleSpec.state.__set__
_ST_S2 = SetToggleSpec.match_mode.__set__
_ST_S3 = SetToggleSpec.index.__set__
_ST_S4 = SetToggleSpec.timeout_ms.__set__
_ST_S5 = SetToggleSpec.poll_ms.__set__
_ST_S6 = SetToggleSpec.verify_state.__set__
_ST_S7 = SetToggleSpec.compiled_regex.__set__


def _new_set_toggle_spec(
    target: str,
    state: str,
    match_mode: str = "contains",
    index: int = 0,
    timeout_ms: int = 2000,
    poll_ms: int = 60,
    verify_state: bool = True,
    compiled_regex: re.Pattern[str] | None = None,
) -> SetToggleSpec:
    obj = _OBJ_NEW(SetToggleSpec)
    _ST_S0(obj, target)
    _ST_S1(obj, state)
    _ST_S2(obj, match_mode)
    _ST_S3(obj, index)
    _ST_S4(obj, timeout_ms)
    _ST_S5(obj, poll_ms)
    _ST_S6(obj, verify_state)
    _ST_S7(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class SetToggleOutcome:
    ok: bool
    status: str  # "toggled" | "already_in_state" | "dry_run" | "target_not_found" | "toggle_state_unavailable" | "toggle_verify_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    target_name: str = ""
    control_type: str = ""
    before_state: str | None = None
    after_state: str | None = None
    clicks_performed: int = 0
    center_norm: tuple[int, int] = (0, 0)
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    countdown_ms: int = 0
    reason: str = ""
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "target_name": self.target_name,
            "control_type": self.control_type,
            "before_state": self.before_state,
            "after_state": self.after_state,
            "clicks_performed": self.clicks_performed,
            "center_norm": list(self.center_norm),
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True, slots=True)
class DragTextSpec:
    from_text: str
    to_text: str = ""
    dx_norm: int = 0
    dy_norm: int = 0
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    from_index: int = 0
    to_index: int = 0
    button: str = "left"
    duration_ms: int = 250
    timeout_ms: int = 2000
    poll_ms: int = 60
    from_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)
    to_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_DT_S0 = DragTextSpec.from_text.__set__
_DT_S1 = DragTextSpec.to_text.__set__
_DT_S2 = DragTextSpec.dx_norm.__set__
_DT_S3 = DragTextSpec.dy_norm.__set__
_DT_S4 = DragTextSpec.source.__set__
_DT_S5 = DragTextSpec.match_mode.__set__
_DT_S6 = DragTextSpec.from_index.__set__
_DT_S7 = DragTextSpec.to_index.__set__
_DT_S8 = DragTextSpec.button.__set__
_DT_S9 = DragTextSpec.duration_ms.__set__
_DT_S10 = DragTextSpec.timeout_ms.__set__
_DT_S11 = DragTextSpec.poll_ms.__set__
_DT_S12 = DragTextSpec.from_regex.__set__
_DT_S13 = DragTextSpec.to_regex.__set__


def _new_drag_text_spec(
    from_text: str,
    to_text: str = "",
    dx_norm: int = 0,
    dy_norm: int = 0,
    source: str = "auto",
    match_mode: str = "contains",
    from_index: int = 0,
    to_index: int = 0,
    button: str = "left",
    duration_ms: int = 250,
    timeout_ms: int = 2000,
    poll_ms: int = 60,
    from_regex: re.Pattern[str] | None = None,
    to_regex: re.Pattern[str] | None = None,
) -> DragTextSpec:
    obj = _OBJ_NEW(DragTextSpec)
    _DT_S0(obj, from_text)
    _DT_S1(obj, to_text)
    _DT_S2(obj, dx_norm)
    _DT_S3(obj, dy_norm)
    _DT_S4(obj, source)
    _DT_S5(obj, match_mode)
    _DT_S6(obj, from_index)
    _DT_S7(obj, to_index)
    _DT_S8(obj, button)
    _DT_S9(obj, duration_ms)
    _DT_S10(obj, timeout_ms)
    _DT_S11(obj, poll_ms)
    _DT_S12(obj, from_regex)
    _DT_S13(obj, to_regex)
    return obj


@dataclass(slots=True)
class DragTextOutcome:
    matched: bool
    from_source: str = ""
    from_name: str = ""
    from_norm: tuple[int, int] = (0, 0)
    to_source: str = ""
    to_name: str = ""
    to_norm: tuple[int, int] = (0, 0)
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    reason: str = ""
    last_uia: Any = None


@dataclass(frozen=True, slots=True)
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


_TI_S0 = TypeIntoSpec.target.__set__
_TI_S1 = TypeIntoSpec.text.__set__
_TI_S2 = TypeIntoSpec.clear_first.__set__
_TI_S3 = TypeIntoSpec.submit.__set__
_TI_S4 = TypeIntoSpec.source.__set__
_TI_S5 = TypeIntoSpec.match_mode.__set__
_TI_S6 = TypeIntoSpec.index.__set__
_TI_S7 = TypeIntoSpec.timeout_ms.__set__
_TI_S8 = TypeIntoSpec.poll_ms.__set__
_TI_S9 = TypeIntoSpec.compiled_regex.__set__


def _new_type_into_spec(
    target: str,
    text: str,
    clear_first: bool = True,
    submit: bool = False,
    source: str = "auto",
    match_mode: str = "contains",
    index: int = 0,
    timeout_ms: int = 2000,
    poll_ms: int = 60,
    compiled_regex: re.Pattern[str] | None = None,
) -> TypeIntoSpec:
    obj = _OBJ_NEW(TypeIntoSpec)
    _TI_S0(obj, target)
    _TI_S1(obj, text)
    _TI_S2(obj, clear_first)
    _TI_S3(obj, submit)
    _TI_S4(obj, source)
    _TI_S5(obj, match_mode)
    _TI_S6(obj, index)
    _TI_S7(obj, timeout_ms)
    _TI_S8(obj, poll_ms)
    _TI_S9(obj, compiled_regex)
    return obj


@dataclass(slots=True)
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


@dataclass(frozen=True, slots=True)
class ScrollUntilSpec:
    value: str
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    direction: str = "down"  # "down" | "up"
    delta_y: int = 420
    max_scrolls: int = 12
    step_wait_ms: int = 180
    x: int | None = None
    y: int | None = None
    stop_on_unchanged: bool = True
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_SU_S0 = ScrollUntilSpec.value.__set__
_SU_S1 = ScrollUntilSpec.source.__set__
_SU_S2 = ScrollUntilSpec.match_mode.__set__
_SU_S3 = ScrollUntilSpec.direction.__set__
_SU_S4 = ScrollUntilSpec.delta_y.__set__
_SU_S5 = ScrollUntilSpec.max_scrolls.__set__
_SU_S6 = ScrollUntilSpec.step_wait_ms.__set__
_SU_S7 = ScrollUntilSpec.x.__set__
_SU_S8 = ScrollUntilSpec.y.__set__
_SU_S9 = ScrollUntilSpec.stop_on_unchanged.__set__
_SU_S10 = ScrollUntilSpec.compiled_regex.__set__


def _new_scroll_until_spec(
    value: str,
    source: str = "auto",
    match_mode: str = "contains",
    direction: str = "down",
    delta_y: int = 420,
    max_scrolls: int = 12,
    step_wait_ms: int = 180,
    x: int | None = None,
    y: int | None = None,
    stop_on_unchanged: bool = True,
    compiled_regex: re.Pattern[str] | None = None,
) -> ScrollUntilSpec:
    obj = _OBJ_NEW(ScrollUntilSpec)
    _SU_S0(obj, value)
    _SU_S1(obj, source)
    _SU_S2(obj, match_mode)
    _SU_S3(obj, direction)
    _SU_S4(obj, delta_y)
    _SU_S5(obj, max_scrolls)
    _SU_S6(obj, step_wait_ms)
    _SU_S7(obj, x)
    _SU_S8(obj, y)
    _SU_S9(obj, stop_on_unchanged)
    _SU_S10(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ScrollUntilOutcome:
    matched: bool
    source: str = ""
    matched_text: str = ""
    control_type: str = ""
    bbox_norm: tuple[int, int, int, int] = (0, 0, 0, 0)
    center_norm: tuple[int, int] = (0, 0)
    scrolls_performed: int = 0
    reached_end: bool = False
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    denied_by_gatekeeper: bool = False
    gate_verdict: str = ""
    gate_tier: str = ""
    gate_rule_id: str = ""
    reason: str = ""
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "source": self.source,
            "matched_text": self.matched_text,
            "control_type": self.control_type,
            "bbox_norm": list(self.bbox_norm),
            "center_norm": list(self.center_norm),
            "scrolls_performed": self.scrolls_performed,
            "reached_end": self.reached_end,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True, slots=True)
class ReadTextSpec:
    source: str = "auto"  # "auto" | "uia" | "ocr"
    filter: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    max_items: int = 40
    require_match: bool = False
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_RT_S0 = ReadTextSpec.source.__set__
_RT_S1 = ReadTextSpec.filter.__set__
_RT_S2 = ReadTextSpec.match_mode.__set__
_RT_S3 = ReadTextSpec.max_items.__set__
_RT_S4 = ReadTextSpec.require_match.__set__
_RT_S5 = ReadTextSpec.compiled_regex.__set__


def _new_read_text_spec(
    source: str = "auto",
    filter_s: str = "",
    match_mode: str = "contains",
    max_items: int = 40,
    require_match: bool = False,
    compiled_regex: re.Pattern[str] | None = None,
) -> ReadTextSpec:
    obj = _OBJ_NEW(ReadTextSpec)
    _RT_S0(obj, source)
    _RT_S1(obj, filter_s)
    _RT_S2(obj, match_mode)
    _RT_S3(obj, max_items)
    _RT_S4(obj, require_match)
    _RT_S5(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ReadTextOutcome:
    ok: bool
    source: str = ""
    foreground_process: str = ""
    foreground_title: str = ""
    texts: list[str] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    denied_by_tier3: bool = False
    rule_id: str = ""
    reason: str = ""
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "foreground_process": self.foreground_process,
            "foreground_title": self.foreground_title,
            "count": len(self.texts),
            "texts": self.texts,
            "items": self.items,
            "elapsed_ms": self.elapsed_ms,
        }


_CLICK_TEXT_ALLOWED = frozenset(
    {"kind", "text", "source", "match_mode", "index", "button", "clicks", "timeout_ms", "poll_ms"}
)
_TYPE_INTO_ALLOWED = frozenset(
    {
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
)


def _check_spec_int(raw: dict[str, Any], index: int, name: str, default: int, lo: int, hi: int) -> int:
    v = raw.get(name, default)
    if type(v) is int:
        if lo <= v <= hi:
            return v
    elif isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
        return int(v)
    raise ValueError(
        f"Validation failed at 'actions[{index}].{name}': must be integer in [{lo}, {hi}], got {v!r}"
    )


def parse_click_text_spec(raw: dict[str, Any], *, index: int = 0) -> ClickTextSpec:
    """Strictly validates a `click_text` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _CLICK_TEXT_ALLOWED):
        extra = sorted(raw.keys() - _CLICK_TEXT_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    text = raw.get("text")
    if type(text) is not str:
        if not isinstance(text, str):
            raise ValueError(f"Validation failed at 'actions[{index}].text': non-empty string required")
    text_s = text.strip()
    if not text_s:
        raise ValueError(f"Validation failed at 'actions[{index}].text': non-empty string required")

    if len(raw) == 2 and "kind" in raw:
        return _new_click_text_spec(text_s)

    source = raw.get("source", "auto")
    if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
        if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
            )

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(text, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].text': invalid regex ({exc})") from exc

    button = raw.get("button", "left")
    if type(button) is not str or button not in VALID_BUTTONS:
        if not isinstance(button, str) or button not in VALID_BUTTONS:
            raise ValueError(
                f"Validation failed at 'actions[{index}].button': must be one of {sorted(VALID_BUTTONS)}, got {button!r}"
            )

    return _new_click_text_spec(
        text_s,
        source,
        match_mode,
        _check_spec_int(raw, index, "index", 0, 0, 50) if "index" in raw else 0,
        button,
        _check_spec_int(raw, index, "clicks", 1, 1, 3) if "clicks" in raw else 1,
        _check_spec_int(raw, index, "timeout_ms", 2000, 0, 15000) if "timeout_ms" in raw else 2000,
        _check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60,
        compiled_re,
    )


def parse_type_into_spec(raw: dict[str, Any], *, index: int = 0) -> TypeIntoSpec:
    """Strictly validates a `type_into` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _TYPE_INTO_ALLOWED):
        extra = sorted(raw.keys() - _TYPE_INTO_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = raw.get("target")
    if type(target) is not str:
        if not isinstance(target, str):
            raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty string required")
    target_s = target.strip()
    if not target_s:
        raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty string required")

    text = raw.get("text")
    if type(text) is not str and not isinstance(text, str):
        raise ValueError(f"Validation failed at 'actions[{index}].text': string required")

    if len(raw) == 3 and "kind" in raw:
        return _new_type_into_spec(target_s, text)

    clear_first = raw.get("clear_first", True)
    if type(clear_first) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].clear_first': boolean required")

    submit = raw.get("submit", False)
    if type(submit) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].submit': boolean required")

    if not text and not clear_first and not submit:
        raise ValueError(
            f"Validation failed at 'actions[{index}].text': empty text requires clear_first=true or submit=true"
        )

    source = raw.get("source", "auto")
    if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
        if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
            )

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(target, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex ({exc})") from exc

    return TypeIntoSpec(
        target=target_s,
        text=text,
        clear_first=clear_first,
        submit=submit,
        source=source,
        match_mode=match_mode,
        index=_check_spec_int(raw, index, "index", 0, 0, 50) if "index" in raw else 0,
        timeout_ms=_check_spec_int(raw, index, "timeout_ms", 2000, 0, 15000) if "timeout_ms" in raw else 2000,
        poll_ms=_check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60,
        compiled_regex=compiled_re,
    )


def _matches_text(
    candidate: str,
    needle: str,
    match_mode: str,
    compiled_regex: re.Pattern[str] | None,
) -> tuple[bool, bool]:
    """Returns `(matched, is_exact)` for `candidate` against `needle` (with OCR kerning-space tolerance)."""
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
        if low_c == low_t:
            return (True, True)
        if " " in low_c or " " in low_t or "\t" in low_c or "\t" in low_t:
            ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t) else "".join(low_t.split())
            if len(ct) >= 2 and len(low_c) >= len(ct):
                cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                if cc == ct:
                    return (True, False)
        return (False, False)
    if low_t in low_c:
        return (True, low_c == low_t)
    # Real-world OCR kerning resilience (e.g. zh-Hans-CN WinRT OCR reading 'DRAG ITEM' as 'D RAG ITEM')
    if " " in low_c or " " in low_t or "\t" in low_c or "\t" in low_t:
        ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t) else "".join(low_t.split())
        if len(ct) >= 4 and len(low_c) >= len(ct):
            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
            if ct in cc:
                return (True, False)
    return (False, False)


def _matches(candidate: str, spec: ClickTextSpec) -> tuple[bool, bool]:
    """Returns `(matched, is_exact)` for `candidate` against `spec`."""
    return _matches_text(candidate, spec.text, spec.match_mode, spec.compiled_regex)


def _matches_precomputed(
    candidate: str,
    match_mode: str,
    low_t: str,
    ct: str,
    ct_len: int,
    has_space_t: bool,
    compiled_regex: re.Pattern[str] | None,
) -> tuple[bool, bool]:
    """Fast precomputed matcher with 100% parity to `_matches_text` (hoists needle prep outside loops)."""
    cand = candidate.strip()
    if not cand:
        return (False, False)
    if match_mode == "contains":
        low_c = cand.lower()
        if low_t in low_c:
            return (True, low_c == low_t)
        if ct_len >= 4 and len(low_c) >= ct_len and (has_space_t or " " in low_c or "\t" in low_c):
            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
            if ct in cc:
                return (True, False)
        return (False, False)
    if match_mode == "exact":
        low_c = cand.lower()
        if low_c == low_t:
            return (True, True)
        if ct_len >= 2 and len(low_c) >= ct_len and (has_space_t or " " in low_c or "\t" in low_c):
            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
            if cc == ct:
                return (True, False)
        return (False, False)
    if compiled_regex is None:
        return (False, False)
    m = compiled_regex.search(cand)
    return (bool(m), bool(m and m.span() == (0, len(cand))))


def select_best_uia_match(
    elements: list[UiaElementInfo], spec: ClickTextSpec
) -> tuple[UiaElementInfo | None, int]:
    """Ranks matching UIA elements (exact + interactive first, then reading order) and picks `spec.index`."""
    if not elements:
        return (None, 0)
    mode = spec.match_mode
    rx = spec.compiled_regex
    low_t = spec.text.lower()
    low_t_len = len(low_t)
    ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t and "\r" not in low_t) else "".join(low_t.split())
    ct_len = len(ct)
    has_space_t = ct != low_t
    interactive = _INTERACTIVE_UIA

    matches: list[tuple[int, int, int, int, UiaElementInfo]] = []
    if mode == "contains":
        # Lossless zero-allocation Unicode probe + deferred-bbox hot path for `contains` (>90% of calls)
        do_compact = ct_len >= 4
        min_len = ct_len if do_compact else low_t_len
        p_lo, p_hi = _pick_contains_probe(ct) if ct_len else ("", "")
        if p_lo and not p_hi:
            for idx, el in enumerate(elements):
                ok = False
                is_exact = False
                nm = el.name
                if nm and p_lo in nm and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and p_lo in aid and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                if not ok:
                    continue
                x1, y1, x2, y2 = el.bbox_norm
                if (x2 - x1) < 2 or (y2 - y1) < 2:
                    continue
                is_inter = el.is_enabled and el.control_type in interactive
                prio = (0 if is_exact else 1) if is_inter else (2 if is_exact else 3)
                matches.append((prio, int(y1), int(x1), idx, el))
        elif p_lo:
            for idx, el in enumerate(elements):
                ok = False
                is_exact = False
                nm = el.name
                if nm and (p_lo in nm or p_hi in nm) and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and (p_lo in aid or p_hi in aid) and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                if not ok:
                    continue
                x1, y1, x2, y2 = el.bbox_norm
                if (x2 - x1) < 2 or (y2 - y1) < 2:
                    continue
                is_inter = el.is_enabled and el.control_type in interactive
                prio = (0 if is_exact else 1) if is_inter else (2 if is_exact else 3)
                matches.append((prio, int(y1), int(x1), idx, el))
        else:
            for idx, el in enumerate(elements):
                ok = False
                is_exact = False
                nm = el.name
                if nm and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                if not ok:
                    continue
                x1, y1, x2, y2 = el.bbox_norm
                if (x2 - x1) < 2 or (y2 - y1) < 2:
                    continue
                is_inter = el.is_enabled and el.control_type in interactive
                prio = (0 if is_exact else 1) if is_inter else (2 if is_exact else 3)
                matches.append((prio, int(y1), int(x1), idx, el))
    else:
        for idx, el in enumerate(elements):
            ok = False
            is_exact = False
            nm = el.name
            if nm:
                ok, is_exact = _matches_precomputed(nm, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok:
                aid = el.automation_id
                if aid:
                    ok, is_exact = _matches_precomputed(aid, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok:
                continue
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            is_inter = el.is_enabled and el.control_type in interactive
            prio = (0 if is_exact else 1) if is_inter else (2 if is_exact else 3)
            matches.append((prio, int(y1), int(x1), idx, el))

    if not matches:
        return (None, 0)
    if len(matches) > 1:
        matches.sort()
    if spec.index >= len(matches):
        return (None, len(matches))
    return (matches[spec.index][4], len(matches))


def select_best_ocr_match(boxes: list[Any], spec: ClickTextSpec) -> tuple[Any | None, int]:
    """Ranks matching OCR text boxes (exact first, then reading order) and picks `spec.index`."""
    if not boxes:
        return (None, 0)
    mode = spec.match_mode
    rx = spec.compiled_regex
    low_t = spec.text.lower()
    low_t_len = len(low_t)
    ct = (
        (low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t and "\r" not in low_t) else "".join(low_t.split()))
        if mode != "regex"
        else ""
    )
    ct_len = len(ct)
    has_space_t = ct != low_t

    matches: list[tuple[int, int, int, int, Any]] = []
    if mode == "contains":
        do_compact = ct_len >= 4
        min_len = ct_len if do_compact else low_t_len
        p_lo, p_hi = _pick_contains_probe(ct) if ct_len else ("", "")
        if p_lo and not p_hi:
            for idx, b in enumerate(boxes):
                raw_txt = b.text
                if not raw_txt:
                    continue
                txt = raw_txt if type(raw_txt) is str else str(raw_txt)
                if p_lo not in txt or len(txt) < min_len:
                    continue
                low_c = txt.lower()
                ok = False
                is_exact = False
                if low_t in low_c:
                    ok = True
                    is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                    if ct in cc:
                        ok = True
                if not ok:
                    continue
                bbox = b.bbox_norm
                if len(bbox) != 4 or (bbox[2] - bbox[0]) < 2 or (bbox[3] - bbox[1]) < 2:
                    continue
                matches.append((0 if is_exact else 1, int(bbox[1]), int(bbox[0]), idx, b))
        elif p_lo:
            for idx, b in enumerate(boxes):
                raw_txt = b.text
                if not raw_txt:
                    continue
                txt = raw_txt if type(raw_txt) is str else str(raw_txt)
                if (p_lo not in txt and p_hi not in txt) or len(txt) < min_len:
                    continue
                low_c = txt.lower()
                ok = False
                is_exact = False
                if low_t in low_c:
                    ok = True
                    is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                    if ct in cc:
                        ok = True
                if not ok:
                    continue
                bbox = b.bbox_norm
                if len(bbox) != 4 or (bbox[2] - bbox[0]) < 2 or (bbox[3] - bbox[1]) < 2:
                    continue
                matches.append((0 if is_exact else 1, int(bbox[1]), int(bbox[0]), idx, b))
        else:
            for idx, b in enumerate(boxes):
                raw_txt = b.text
                if not raw_txt:
                    continue
                txt = raw_txt if type(raw_txt) is str else str(raw_txt)
                if len(txt) < min_len:
                    continue
                low_c = txt.lower()
                ok = False
                is_exact = False
                if low_t in low_c:
                    ok = True
                    is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                    if ct in cc:
                        ok = True
                if not ok:
                    continue
                bbox = b.bbox_norm
                if len(bbox) != 4 or (bbox[2] - bbox[0]) < 2 or (bbox[3] - bbox[1]) < 2:
                    continue
                matches.append((0 if is_exact else 1, int(bbox[1]), int(bbox[0]), idx, b))
    else:
        for idx, b in enumerate(boxes):
            txt = str(getattr(b, "text", "") or "")
            if not txt:
                continue
            ok, is_exact = _matches_precomputed(txt, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok:
                continue
            bbox = getattr(b, "bbox_norm", (0, 0, 0, 0))
            if len(bbox) != 4 or (bbox[2] - bbox[0]) < 2 or (bbox[3] - bbox[1]) < 2:
                continue
            matches.append((0 if is_exact else 1, int(bbox[1]), int(bbox[0]), idx, b))

    if not matches:
        return (None, 0)
    if len(matches) > 1:
        matches.sort()
    if spec.index >= len(matches):
        return (None, len(matches))
    return (matches[spec.index][4], len(matches))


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
    if not elements:
        return (None, "", "", 0)

    mode = spec.match_mode
    rx = spec.compiled_regex
    low_t = spec.target.lower()
    ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t and "\r" not in low_t) else "".join(low_t.split())
    ct_len = len(ct)
    has_space_t = ct != low_t
    do_compact = ct_len >= 4
    input_types = _INPUT_UIA_TYPES
    fallback_types = _DIRECT_FALLBACK_UIA_TYPES

    # Map box_key -> best (prio, y, x, target_elem, strategy, label_text) so direct_input
    # always wins over adjacent_input when both resolve to the exact same Edit control!
    best_by_box: dict[tuple[int, int, int, int], tuple[int, int, int, UiaElementInfo, str, str]] = {}

    if mode == "contains":
        low_t_len = len(low_t)
        min_len = ct_len if do_compact else low_t_len
        p_lo, p_hi = _pick_contains_probe(ct) if ct_len else ("", "")
        matched_hits: list[tuple[UiaElementInfo, bool, str]] = []
        if p_lo and not p_hi:
            for el in elements:
                ok = False
                is_exact = False
                nm = el.name
                matched_label = nm or ""
                if nm and p_lo in nm and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and p_lo in aid and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                            matched_label = nm or aid
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                                matched_label = nm or aid
                if ok:
                    matched_hits.append((el, is_exact, matched_label))
        elif p_lo:
            for el in elements:
                ok = False
                is_exact = False
                nm = el.name
                matched_label = nm or ""
                if nm and (p_lo in nm or p_hi in nm) and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and (p_lo in aid or p_hi in aid) and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                            matched_label = nm or aid
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                                matched_label = nm or aid
                if ok:
                    matched_hits.append((el, is_exact, matched_label))
        else:
            for el in elements:
                ok = False
                is_exact = False
                nm = el.name
                matched_label = nm or ""
                if nm and len(nm) >= min_len:
                    low_c = nm.lower()
                    if low_t in low_c:
                        ok = True
                        is_exact = (len(low_c) == low_t_len and low_c == low_t) or low_c.strip() == low_t
                    elif do_compact and (has_space_t or " " in low_c or "\t" in low_c or "\n" in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c and "\r" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
                if not ok:
                    aid = el.automation_id
                    if aid and len(aid) >= min_len:
                        low_a = aid.lower()
                        if low_t in low_a:
                            ok = True
                            is_exact = (len(low_a) == low_t_len and low_a == low_t) or low_a.strip() == low_t
                            matched_label = nm or aid
                        elif do_compact and (has_space_t or " " in low_a or "\t" in low_a or "\n" in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a and "\r" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
                                matched_label = nm or aid
                if ok:
                    matched_hits.append((el, is_exact, matched_label))

        for el, is_exact, matched_label in matched_hits:
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue

            if el.is_enabled and el.control_type in input_types:
                prio = 0 if is_exact else 1
                box_key = (int(x1), int(y1), int(x2), int(y2))
                prev = best_by_box.get(box_key)
                if prev is None or prio < prev[0]:
                    best_by_box[box_key] = (prio, int(y1), int(x1), el, "direct_input", matched_label)
            else:
                adj = _find_adjacent_input_control((int(x1), int(y1), int(x2), int(y2)), elements, exclude_elem=el)
                if adj is not None:
                    prio = 2 if is_exact else 3
                    ax1, ay1, ax2, ay2 = adj.bbox_norm
                    box_key = (int(ax1), int(ay1), int(ax2), int(ay2))
                    prev = best_by_box.get(box_key)
                    if prev is None or prio < prev[0]:
                        best_by_box[box_key] = (prio, int(ay1), int(ax1), adj, "adjacent_input", matched_label)
                elif el.is_enabled and el.control_type in fallback_types:
                    prio = 4 if is_exact else 5
                    box_key = (int(x1), int(y1), int(x2), int(y2))
                    prev = best_by_box.get(box_key)
                    if prev is None or prio < prev[0]:
                        best_by_box[box_key] = (prio, int(y1), int(x1), el, "direct_fallback", matched_label)
    else:
        for el in elements:
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            ok = False
            is_exact = False
            nm = el.name
            matched_label = nm or ""
            if nm:
                ok, is_exact = _matches_precomputed(nm, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok and el.automation_id:
                ok, is_exact = _matches_precomputed(el.automation_id, mode, low_t, ct, ct_len, has_space_t, rx)
                if ok:
                    matched_label = nm or el.automation_id
            if not ok:
                continue

            if el.is_enabled and el.control_type in input_types:
                prio = 0 if is_exact else 1
                box_key = (int(x1), int(y1), int(x2), int(y2))
                prev = best_by_box.get(box_key)
                if prev is None or prio < prev[0]:
                    best_by_box[box_key] = (prio, int(y1), int(x1), el, "direct_input", matched_label)
            else:
                adj = _find_adjacent_input_control((int(x1), int(y1), int(x2), int(y2)), elements, exclude_elem=el)
                if adj is not None:
                    prio = 2 if is_exact else 3
                    ax1, ay1, ax2, ay2 = adj.bbox_norm
                    box_key = (int(ax1), int(ay1), int(ax2), int(ay2))
                    prev = best_by_box.get(box_key)
                    if prev is None or prio < prev[0]:
                        best_by_box[box_key] = (prio, int(ay1), int(ax1), adj, "adjacent_input", matched_label)
                elif el.is_enabled and el.control_type in fallback_types:
                    prio = 4 if is_exact else 5
                    box_key = (int(x1), int(y1), int(x2), int(y2))
                    prev = best_by_box.get(box_key)
                    if prev is None or prio < prev[0]:
                        best_by_box[box_key] = (prio, int(y1), int(x1), el, "direct_fallback", matched_label)

    if not best_by_box:
        return (None, "", "", 0)
    candidates = list(best_by_box.values())
    if len(candidates) > 1:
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


_SCROLL_UNTIL_ALLOWED = frozenset(
    {
        "kind",
        "value",
        "source",
        "match_mode",
        "direction",
        "delta_y",
        "max_scrolls",
        "step_wait_ms",
        "x",
        "y",
        "stop_on_unchanged",
    }
)
_READ_TEXT_ALLOWED = frozenset({"kind", "source", "filter", "match_mode", "max_items", "require_match"})
_HOVER_TEXT_ALLOWED = frozenset({"kind", "text", "source", "match_mode", "index", "timeout_ms", "poll_ms", "dwell_ms"})
_SET_TOGGLE_ALLOWED = frozenset({"kind", "target", "state", "match_mode", "index", "timeout_ms", "poll_ms", "verify_state"})
_SELECT_OPTION_ALLOWED = frozenset(
    {"kind", "target", "option", "match_mode", "index", "timeout_ms", "poll_ms", "verify_value"}
)


def _check_opt_coord(raw: dict[str, Any], index: int, name: str) -> int | None:
    v = raw.get(name)
    if v is None:
        return None
    if type(v) is int:
        if 0 <= v <= 1000:
            return v
    elif isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 1000:
        return int(v)
    raise ValueError(f"Validation failed at 'actions[{index}].{name}': must be integer in [0, 1000], got {v!r}")


def parse_scroll_until_spec(raw: dict[str, Any], *, index: int = 0) -> ScrollUntilSpec:
    """Strictly validates a `scroll_until` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _SCROLL_UNTIL_ALLOWED):
        extra = sorted(raw.keys() - _SCROLL_UNTIL_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    value = raw.get("value")
    if type(value) is not str and not isinstance(value, str):
        raise ValueError(f"Validation failed at 'actions[{index}].value': non-empty string required")
    value_s = value.strip()
    if not value_s:
        raise ValueError(f"Validation failed at 'actions[{index}].value': non-empty string required")

    if len(raw) == 2 and "kind" in raw:
        return _new_scroll_until_spec(value_s)

    source = raw.get("source", "auto")
    if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
        if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
            )

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(value, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].value': invalid regex ({exc})") from exc

    direction = raw.get("direction", "down")
    if type(direction) is not str or direction not in VALID_SCROLL_DIRECTIONS:
        if not isinstance(direction, str) or direction not in VALID_SCROLL_DIRECTIONS:
            raise ValueError(
                f"Validation failed at 'actions[{index}].direction': must be 'down' or 'up', got {direction!r}"
            )

    stop_on_unchanged = raw.get("stop_on_unchanged", True)
    if type(stop_on_unchanged) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].stop_on_unchanged': boolean required")

    return ScrollUntilSpec(
        value=value_s,
        source=source,
        match_mode=match_mode,
        direction=direction,
        delta_y=_check_spec_int(raw, index, "delta_y", 420, 60, 2400) if "delta_y" in raw else 420,
        max_scrolls=_check_spec_int(raw, index, "max_scrolls", 12, 1, 40) if "max_scrolls" in raw else 12,
        step_wait_ms=_check_spec_int(raw, index, "step_wait_ms", 180, 50, 2000) if "step_wait_ms" in raw else 180,
        x=_check_opt_coord(raw, index, "x") if "x" in raw else None,
        y=_check_opt_coord(raw, index, "y") if "y" in raw else None,
        stop_on_unchanged=stop_on_unchanged,
        compiled_regex=compiled_re,
    )


def parse_read_text_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTextSpec:
    """Strictly validates a `read_text` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_TEXT_ALLOWED):
        extra = sorted(raw.keys() - _READ_TEXT_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) == 1 and "kind" in raw:
        return _new_read_text_spec()

    source = "auto"
    if "source" in raw:
        source = raw["source"]
        if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
            if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
                )

    flt_s = ""
    if "filter" in raw:
        flt = raw["filter"]
        if type(flt) is not str and not isinstance(flt, str):
            raise ValueError(f"Validation failed at 'actions[{index}].filter': string required")
        flt_s = flt.strip() if flt else ""
        if len(raw) == 2 and "kind" in raw:
            return _new_read_text_spec("auto", flt_s)

    match_mode = "contains"
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
            if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
                )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex" and flt_s:
        try:
            compiled_re = re.compile(flt_s, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].filter': invalid regex ({exc})") from exc

    max_items = _check_spec_int(raw, index, "max_items", 40, 1, 120) if "max_items" in raw else 40

    require_match = False
    if "require_match" in raw:
        require_match = raw["require_match"]
        if type(require_match) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_match': boolean required")

    return _new_read_text_spec(source, flt_s, match_mode, max_items, require_match, compiled_re)


def _compute_scroll_anchor(spec: ScrollUntilSpec, uia: Any, mon_info: Any) -> tuple[int, int]:
    """Resolves normalized [0,1000] scroll coordinates (explicit or center of foreground window)."""
    if spec.x is not None and spec.y is not None:
        return (spec.x, spec.y)
    # Try physical rect of foreground window on Windows so non-maximized windows scroll reliably!
    fg = getattr(uia, "foreground", None)
    if fg is not None and getattr(fg, "hwnd", 0) and mon_info is not None:
        try:
            from veripane_core_py.dpi import physical_to_norm
            from veripane_core_py.uia import get_window_rect

            rc = get_window_rect(int(fg.hwnd))
            if rc is not None and (rc[2] - rc[0]) >= 60 and (rc[3] - rc[1]) >= 60:
                cx, cy = physical_to_norm((rc[0] + rc[2]) // 2, (rc[1] + rc[3]) // 2, mon_info)
                return (spec.x if spec.x is not None else cx, spec.y if spec.y is not None else cy)
        except Exception:
            pass
    # Fallback: centroid of visible UIA elements, else screen center (500, 500)
    els = getattr(uia, "elements", None) or []
    if els:
        xs = [(e.bbox_norm[0] + e.bbox_norm[2]) // 2 for e in els]
        ys = [(e.bbox_norm[1] + e.bbox_norm[3]) // 2 for e in els]
        cx = max(50, min(950, sum(xs) // len(xs)))
        cy = max(50, min(950, sum(ys) // len(ys)))
        return (spec.x if spec.x is not None else cx, spec.y if spec.y is not None else cy)
    return (spec.x if spec.x is not None else 500, spec.y if spec.y is not None else 500)


async def execute_scroll_until(
    spec: ScrollUntilSpec,
    *,
    ipc: Any,
    gatekeeper: Any,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 80,
) -> ScrollUntilOutcome:
    """Scrolls until `spec.value` becomes visible via COM UIA or Windows OCR, stopping at page end or E-Stop."""
    from veripane_brain.gatekeeper import GateVerdict
    from veripane_brain.protocol import ScrollAction

    t0 = time.perf_counter()
    proxy_click = ClickTextSpec(
        text=spec.value,
        source=spec.source,
        match_mode=spec.match_mode,
        compiled_regex=spec.compiled_regex,
    )
    signed_dy = -abs(spec.delta_y) if spec.direction == "down" else abs(spec.delta_y)
    scrolls = 0
    unchanged_streak = 0
    prev_uia_sig: tuple[str, ...] | None = None
    prev_ocr_sig: tuple[str, ...] | None = None
    prev_b64: str | None = None
    last_uia: Any = None

    while True:
        if is_emergency_stopped():
            return ScrollUntilOutcome(
                matched=False,
                scrolls_performed=scrolls,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                reason="Aborted scroll_until: EMERGENCY_STOP is active",
                last_uia=last_uia,
            )

        uia = await ipc.request_uia(max_elements=max_uia if spec.source != "ocr" else 20)
        last_uia = uia

        # 1. Check COM UIA first when source in ("auto", "uia")
        if spec.source in ("auto", "uia"):
            el, _ = select_best_uia_match(uia.elements, proxy_click)
            if el is not None:
                x1, y1, x2, y2 = el.bbox_norm
                cx, cy = (int(x1) + int(x2)) // 2, (int(y1) + int(y2)) // 2
                elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                return ScrollUntilOutcome(
                    matched=True,
                    source="com_uia",
                    matched_text=el.name or el.automation_id or spec.value,
                    control_type=el.control_type,
                    bbox_norm=(int(x1), int(y1), int(x2), int(y2)),
                    center_norm=(cx, cy),
                    scrolls_performed=scrolls,
                    elapsed_ms=elapsed,
                    reason=f"Found {spec.value!r} via COM UIA after {scrolls} scroll(s) in {elapsed:.1f} ms",
                    last_uia=uia,
                )

        # 2. Check Windows OCR when source in ("auto", "ocr")
        cur_b64: str | None = None
        cur_ocr_sig: tuple[str, ...] | None = None
        if spec.source in ("auto", "ocr") and ocr_fn is not None:
            prev_f = ipc.frames.peek()
            prev_fid = prev_f.frame_id if prev_f is not None else 0
            await ipc.request_frame()
            frame = await ipc.frames.wait_next(timeout=0.8, min_frame_id=prev_fid)
            if frame is None:
                frame = ipc.frames.peek()
            cur_b64 = frame.image_base64 if frame is not None else ""
            fg_hwnd = int(uia.foreground.hwnd) if uia.foreground else 0
            mon_info = ipc.hello.monitor if ipc.hello else None
            if cur_b64 or fg_hwnd:
                ocr_res = await asyncio.to_thread(ocr_fn, cur_b64 or "", fg_hwnd, mon_info)
                boxes = getattr(ocr_res, "boxes", None) or []
                cur_ocr_sig = tuple(
                    f"{getattr(b, 'text', '')}|{int(getattr(b, 'bbox_norm', (0, 0, 0, 0))[1])}"
                    for b in boxes[:40]
                )
                box, _ = select_best_ocr_match(boxes, proxy_click)
                if box is not None:
                    x1, y1, x2, y2 = (int(v) for v in box.bbox_norm)
                    cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                    return ScrollUntilOutcome(
                        matched=True,
                        source="win_ocr",
                        matched_text=str(box.text),
                        control_type="OcrText",
                        bbox_norm=(x1, y1, x2, y2),
                        center_norm=(cx, cy),
                        scrolls_performed=scrolls,
                        elapsed_ms=elapsed,
                        reason=f"Found {spec.value!r} via Windows OCR after {scrolls} scroll(s) in {elapsed:.1f} ms",
                        last_uia=uia,
                    )

        # Detect end-of-scroll early (2 consecutive unchanged scroll states) so we never spin forever!
        # Scale-independent: when OCR ran, compare OCR text+position signature directly; otherwise compare UIA + tight pixel delta!
        cur_uia_sig = tuple(
            f"{e.name}|{e.bbox_norm[1]}" for e in (uia.elements or [])[:40]
        )
        if scrolls > 0 and spec.stop_on_unchanged and is_live:
            uia_same = (prev_uia_sig is not None and cur_uia_sig == prev_uia_sig)
            if cur_ocr_sig is not None and prev_ocr_sig is not None:
                content_same = (cur_ocr_sig == prev_ocr_sig)
            else:
                if cur_b64 is None:
                    prev_f2 = ipc.frames.peek()
                    prev_fid2 = prev_f2.frame_id if prev_f2 is not None else 0
                    await ipc.request_frame()
                    f2 = await ipc.frames.wait_next(timeout=0.5, min_frame_id=prev_fid2)
                    cur_b64 = f2.image_base64 if f2 is not None else None
                if prev_b64 and cur_b64:
                    diff = analyze_frame_change(prev_b64, cur_b64)
                    content_same = (not diff.get("invalid_image")) and float(diff.get("changed_pixel_ratio", 1.0)) < 0.0005
                else:
                    content_same = uia_same
            if uia_same and content_same:
                unchanged_streak += 1
                if unchanged_streak >= 2:
                    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
                    return ScrollUntilOutcome(
                        matched=False,
                        scrolls_performed=scrolls,
                        reached_end=True,
                        elapsed_ms=elapsed,
                        reason=(
                            f"scroll_until({spec.value!r}) reached end of scrollable area after "
                            f"{scrolls} scroll(s) ({elapsed:.1f} ms): screen & UIA stopped changing"
                        ),
                        last_uia=uia,
                    )
            else:
                unchanged_streak = 0
        prev_uia_sig = cur_uia_sig
        prev_ocr_sig = cur_ocr_sig
        if cur_b64 is None and cur_ocr_sig is None and spec.stop_on_unchanged and is_live:
            prev_f0 = ipc.frames.peek()
            prev_fid0 = prev_f0.frame_id if prev_f0 is not None else 0
            await ipc.request_frame()
            f0 = await ipc.frames.wait_next(timeout=0.5, min_frame_id=prev_fid0)
            prev_b64 = f0.image_base64 if f0 is not None else None
        else:
            prev_b64 = cur_b64

        if scrolls >= spec.max_scrolls:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return ScrollUntilOutcome(
                matched=False,
                scrolls_performed=scrolls,
                reached_end=False,
                elapsed_ms=elapsed,
                reason=f"scroll_until({spec.value!r}) not found after max_scrolls={spec.max_scrolls} ({elapsed:.1f} ms)",
                last_uia=uia,
            )

        # Gatekeeper check before every wheel scroll!
        sx, sy = _compute_scroll_anchor(spec, uia, ipc.hello.monitor if ipc.hello else None)
        scroll_act = ScrollAction(x=sx, y=sy, delta_y=signed_dy)
        dec = gatekeeper.evaluate(
            action=scroll_act,
            foreground=uia.foreground,
            session_id=session_id,
            screen_uia=uia.elements,
        )
        if dec.verdict != GateVerdict.ALLOW:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return ScrollUntilOutcome(
                matched=False,
                scrolls_performed=scrolls,
                elapsed_ms=elapsed,
                denied_by_gatekeeper=True,
                gate_verdict=dec.verdict.value,
                gate_tier=dec.tier.value,
                gate_rule_id=dec.rule_id,
                reason=dec.reason,
                last_uia=uia,
            )

        exec_res = await ipc.execute_action(scroll_act)
        if exec_res.blocked_by_emergency_stop or not exec_res.ok:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return ScrollUntilOutcome(
                matched=False,
                scrolls_performed=scrolls,
                elapsed_ms=elapsed,
                blocked_by_emergency_stop=bool(exec_res.blocked_by_emergency_stop),
                reason=exec_res.message or "Scroll execution failed",
                last_uia=uia,
            )
        scrolls += 1
        if is_live:
            await asyncio.sleep(spec.step_wait_ms / 1000.0)


async def execute_read_text(
    spec: ReadTextSpec,
    *,
    ipc: Any,
    gatekeeper: Any,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 100,
) -> ReadTextOutcome:
    """Reads visible text from foreground via COM UIA or Dual-Polarity Windows OCR with Tier-3 redaction."""
    from veripane_brain.auth import AuthTier
    from veripane_brain.gatekeeper import GateVerdict
    from veripane_brain.protocol import WaitAction

    t0 = time.perf_counter()
    if is_emergency_stopped():
        return ReadTextOutcome(
            ok=False,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
            reason="Aborted read_text: EMERGENCY_STOP is active",
        )

    uia = await ipc.request_uia(max_elements=max_uia if spec.source != "ocr" else 0)
    fg = uia.foreground
    fg_proc = fg.process_name if fg else ""
    fg_title = fg.window_title if fg else ""

    # Tier-3 privacy guard: NEVER read or leak text from password managers, banking, UAC, or VeriPane HUD/consent!
    if fg is not None:
        dec = gatekeeper.evaluate(action=WaitAction(ms=0), foreground=fg, screen_uia=uia.elements)
        if dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH:
            return ReadTextOutcome(
                ok=False,
                foreground_process=fg_proc,
                foreground_title="[REDACTED Tier-3 Window]",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                denied_by_tier3=True,
                rule_id=dec.rule_id,
                reason=dec.reason,
                last_uia=uia,
            )

    def _keep(txt: str) -> bool:
        if not spec.filter:
            return True
        ok, _ = _matches_text(txt, spec.filter, spec.match_mode, spec.compiled_regex)
        return ok

    # Extract non-chrome UIA text items
    uia_items: list[dict[str, Any]] = []
    seen_txt: set[str] = set()
    content_uia_count = 0
    for el in uia.elements or []:
        t = (el.name or "").strip()
        if not t:
            continue
        if t.lower() not in _CHROME_NAMES_LOW:
            content_uia_count += 1
        if not _keep(t):
            continue
        if t in seen_txt:
            continue
        seen_txt.add(t)
        uia_items.append(
            {
                "text": t,
                "control_type": el.control_type,
                "bbox_norm": [int(v) for v in el.bbox_norm],
            }
        )
        if len(uia_items) >= spec.max_items:
            break

    use_ocr = spec.source == "ocr" or (
        spec.source == "auto" and ocr_fn is not None and (content_uia_count < 2 or (spec.filter and not uia_items))
    )

    if not use_ocr:
        texts = [it["text"] for it in uia_items]
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        if spec.require_match and not texts:
            return ReadTextOutcome(
                ok=False,
                source="com_uia",
                foreground_process=fg_proc,
                foreground_title=fg_title,
                texts=[],
                items=[],
                elapsed_ms=elapsed,
                reason=f"read_text(filter={spec.filter!r}) matched 0 UIA items on '{fg_proc}'",
                last_uia=uia,
            )
        return ReadTextOutcome(
            ok=True,
            source="com_uia",
            foreground_process=fg_proc,
            foreground_title=fg_title,
            texts=texts,
            items=uia_items,
            elapsed_ms=elapsed,
            reason=f"Read {len(texts)} text item(s) via COM UIA in {elapsed:.1f} ms",
            last_uia=uia,
        )

    # OCR path (zero-UIA Canvas/Web or explicit source="ocr")
    ocr_items: list[dict[str, Any]] = []
    if ocr_fn is not None:
        prev_f = ipc.frames.peek()
        prev_fid = prev_f.frame_id if prev_f is not None else 0
        await ipc.request_frame()
        frame = await ipc.frames.wait_next(timeout=0.8, min_frame_id=prev_fid)
        if frame is None:
            frame = ipc.frames.peek()
        b64 = frame.image_base64 if frame is not None else ""
        fg_hwnd = int(fg.hwnd) if fg else 0
        mon_info = ipc.hello.monitor if ipc.hello else None
        if b64 or fg_hwnd:
            ocr_res = await asyncio.to_thread(ocr_fn, b64, fg_hwnd, mon_info)
            seen_ocr: set[str] = set()
            for box in getattr(ocr_res, "boxes", None) or []:
                t = str(getattr(box, "text", "") or "").strip()
                if not t or not _keep(t) or t in seen_ocr:
                    continue
                seen_ocr.add(t)
                ocr_items.append(
                    {
                        "text": t,
                        "control_type": "OcrText",
                        "bbox_norm": [int(v) for v in getattr(box, "bbox_norm", (0, 0, 0, 0))],
                    }
                )
                if len(ocr_items) >= spec.max_items:
                    break

    texts = [it["text"] for it in ocr_items]
    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    if spec.require_match and not texts:
        return ReadTextOutcome(
            ok=False,
            source="win_ocr",
            foreground_process=fg_proc,
            foreground_title=fg_title,
            texts=[],
            items=[],
            elapsed_ms=elapsed,
            reason=f"read_text(filter={spec.filter!r}) matched 0 OCR items on '{fg_proc}'",
            last_uia=uia,
        )
    return ReadTextOutcome(
        ok=True,
        source="win_ocr",
        foreground_process=fg_proc,
        foreground_title=fg_title,
        texts=texts,
        items=ocr_items,
        elapsed_ms=elapsed,
        reason=f"Read {len(texts)} text item(s) via Windows OCR in {elapsed:.1f} ms",
        last_uia=uia,
    )


def parse_hover_text_spec(raw: dict[str, Any], *, index: int = 0) -> HoverTextSpec:
    """Strictly validates a `hover_text` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _HOVER_TEXT_ALLOWED):
        extra = sorted(raw.keys() - _HOVER_TEXT_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    text = raw.get("text")
    if type(text) is not str and not isinstance(text, str):
        raise ValueError(f"Validation failed at 'actions[{index}].text': non-empty string required")
    text_s = text.strip()
    if not text_s:
        raise ValueError(f"Validation failed at 'actions[{index}].text': non-empty string required")

    if len(raw) == 2 and "kind" in raw:
        return _new_hover_text_spec(text_s)

    source = raw.get("source", "auto")
    if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
        if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
            )

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(text, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].text': invalid regex ({exc})") from exc

    return HoverTextSpec(
        text=text_s,
        source=source,
        match_mode=match_mode,
        index=_check_spec_int(raw, index, "index", 0, 0, 50) if "index" in raw else 0,
        timeout_ms=_check_spec_int(raw, index, "timeout_ms", 2000, 0, 15000) if "timeout_ms" in raw else 2000,
        poll_ms=_check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60,
        dwell_ms=_check_spec_int(raw, index, "dwell_ms", 0, 0, 3000) if "dwell_ms" in raw else 0,
        compiled_regex=compiled_re,
    )


async def resolve_hover_text_target(
    spec: HoverTextSpec,
    *,
    ipc: Any,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 80,
) -> TextTargetOutcome:
    """Resolves a visible UIA/OCR target center coordinate for zero-coordinate `hover_text`."""
    proxy = ClickTextSpec(
        text=spec.text,
        source=spec.source,
        match_mode=spec.match_mode,
        index=spec.index,
        timeout_ms=spec.timeout_ms,
        poll_ms=spec.poll_ms,
        compiled_regex=spec.compiled_regex,
    )
    out = await resolve_click_text_target(
        proxy,
        ipc=ipc,
        is_emergency_stopped=is_emergency_stopped,
        ocr_fn=ocr_fn,
        max_uia=max_uia,
    )
    if out.matched:
        out.reason = (
            f"Resolved hover_text({spec.text!r}) via {out.source} to '{out.name}' "
            f"at {out.center_norm} in {out.elapsed_ms:.1f} ms"
        )
    elif not out.blocked_by_emergency_stop:
        out.reason = out.reason.replace("click_text(", "hover_text(", 1)
    return out


_DRAG_TEXT_ALLOWED = frozenset(
    (
        "kind",
        "from_text",
        "to_text",
        "dx_norm",
        "dy_norm",
        "source",
        "match_mode",
        "from_index",
        "to_index",
        "button",
        "duration_ms",
        "timeout_ms",
        "poll_ms",
    )
)


def parse_drag_text_spec(raw: dict[str, Any], *, index: int = 0) -> DragTextSpec:
    """Strictly validates a `drag_text` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")
    if not (raw.keys() <= _DRAG_TEXT_ALLOWED):
        extra = sorted(raw.keys() - _DRAG_TEXT_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    from_text = raw.get("from_text")
    if type(from_text) is not str and not isinstance(from_text, str):
        raise ValueError(f"Validation failed at 'actions[{index}].from_text': non-empty string required")
    from_s = from_text.strip()
    if not from_s:
        raise ValueError(f"Validation failed at 'actions[{index}].from_text': non-empty string required")

    to_text = ""
    if "to_text" in raw:
        v = raw["to_text"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].to_text': string required")
            to_text = v.strip()

    if len(raw) == 3 and to_text and "kind" in raw:
        return _new_drag_text_spec(from_s, to_text)

    dx_norm = _check_spec_int(raw, index, "dx_norm", 0, -1000, 1000) if "dx_norm" in raw else 0
    dy_norm = _check_spec_int(raw, index, "dy_norm", 0, -1000, 1000) if "dy_norm" in raw else 0
    if not to_text and dx_norm == 0 and dy_norm == 0:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': provide either 'to_text' or non-zero 'dx_norm'/'dy_norm'"
        )

    source = "auto"
    if "source" in raw:
        source = raw["source"]
        if type(source) is not str or source not in VALID_CLICK_TEXT_SOURCES:
            if not isinstance(source, str) or source not in VALID_CLICK_TEXT_SOURCES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}, got {source!r}"
                )

    match_mode = "contains"
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
            if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
                )

    button = "left"
    if "button" in raw:
        button = raw["button"]
        if type(button) is not str or button not in VALID_BUTTONS:
            if not isinstance(button, str) or button not in VALID_BUTTONS:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].button': must be one of {sorted(VALID_BUTTONS)}, got {button!r}"
                )

    from_re: re.Pattern[str] | None = None
    to_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            from_re = re.compile(from_text, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].from_text': invalid regex ({exc})") from exc
        if to_text:
            try:
                to_re = re.compile(to_text, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].to_text': invalid regex ({exc})") from exc

    return _new_drag_text_spec(
        from_s,
        to_text,
        dx_norm,
        dy_norm,
        source,
        match_mode,
        _check_spec_int(raw, index, "from_index", 0, 0, 50) if "from_index" in raw else 0,
        _check_spec_int(raw, index, "to_index", 0, 0, 50) if "to_index" in raw else 0,
        button,
        _check_spec_int(raw, index, "duration_ms", 250, 50, 5000) if "duration_ms" in raw else 250,
        _check_spec_int(raw, index, "timeout_ms", 2000, 0, 15000) if "timeout_ms" in raw else 2000,
        _check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60,
        from_re,
        to_re,
    )


async def resolve_drag_text_targets(
    spec: DragTextSpec,
    *,
    ipc: Any,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    max_uia: int = 80,
) -> DragTextOutcome:
    """Resolves start (`from_text`) and destination (`to_text` or `dx_norm`/`dy_norm`) for `drag_text`."""
    t0 = time.perf_counter()
    from_out = await resolve_click_text_target(
        ClickTextSpec(
            text=spec.from_text,
            source=spec.source,
            match_mode=spec.match_mode,
            index=spec.from_index,
            timeout_ms=spec.timeout_ms,
            poll_ms=spec.poll_ms,
            compiled_regex=spec.from_regex,
        ),
        ipc=ipc,
        is_emergency_stopped=is_emergency_stopped,
        ocr_fn=ocr_fn,
        max_uia=max_uia,
    )
    if not from_out.matched:
        return DragTextOutcome(
            matched=False,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=from_out.blocked_by_emergency_stop,
            reason=from_out.reason.replace("click_text(", "drag_text(from_text=", 1),
            last_uia=from_out.last_uia,
        )

    fx, fy = from_out.center_norm
    if spec.to_text:
        to_out = await resolve_click_text_target(
            ClickTextSpec(
                text=spec.to_text,
                source=spec.source,
                match_mode=spec.match_mode,
                index=spec.to_index,
                timeout_ms=spec.timeout_ms,
                poll_ms=spec.poll_ms,
                compiled_regex=spec.to_regex,
            ),
            ipc=ipc,
            is_emergency_stopped=is_emergency_stopped,
            ocr_fn=ocr_fn,
            max_uia=max_uia,
        )
        if not to_out.matched:
            return DragTextOutcome(
                matched=False,
                from_source=from_out.source,
                from_name=from_out.name,
                from_norm=(fx, fy),
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=to_out.blocked_by_emergency_stop,
                reason=to_out.reason.replace("click_text(", "drag_text(to_text=", 1),
                last_uia=to_out.last_uia or from_out.last_uia,
            )
        tx = max(0, min(1000, int(to_out.center_norm[0]) + spec.dx_norm))
        ty = max(0, min(1000, int(to_out.center_norm[1]) + spec.dy_norm))
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return DragTextOutcome(
            matched=True,
            from_source=from_out.source,
            from_name=from_out.name,
            from_norm=(fx, fy),
            to_source=to_out.source,
            to_name=to_out.name,
            to_norm=(tx, ty),
            elapsed_ms=elapsed,
            reason=f"Resolved drag_text('{from_out.name}' {(fx, fy)} -> '{to_out.name}' {(tx, ty)}) in {elapsed:.1f} ms",
            last_uia=to_out.last_uia or from_out.last_uia,
        )

    tx = max(0, min(1000, fx + spec.dx_norm))
    ty = max(0, min(1000, fy + spec.dy_norm))
    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    return DragTextOutcome(
        matched=True,
        from_source=from_out.source,
        from_name=from_out.name,
        from_norm=(fx, fy),
        to_source="relative_offset",
        to_name=f"offset({spec.dx_norm:+d},{spec.dy_norm:+d})",
        to_norm=(tx, ty),
        elapsed_ms=elapsed,
        reason=f"Resolved drag_text('{from_out.name}' {(fx, fy)} -> {(tx, ty)}) in {elapsed:.1f} ms",
        last_uia=from_out.last_uia,
    )


def parse_set_toggle_spec(raw: dict[str, Any], *, index: int = 0) -> SetToggleSpec:
    """Strictly validates a `set_toggle` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _SET_TOGGLE_ALLOWED):
        extra = sorted(raw.keys() - _SET_TOGGLE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = raw.get("target")
    if type(target) is not str and not isinstance(target, str):
        raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty string required")
    target_s = target.strip()
    if not target_s:
        raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty string required")

    state_raw = raw.get("state")
    if type(state_raw) is bool:
        state = "on" if state_raw else "off"
    elif type(state_raw) is str and state_raw in VALID_TOGGLE_STATES:
        state = state_raw
    elif (type(state_raw) is str or isinstance(state_raw, str)) and state_raw.strip().lower() in VALID_TOGGLE_STATES:
        state = state_raw.strip().lower()
    else:
        raise ValueError(
            f"Validation failed at 'actions[{index}].state': must be 'on', 'off', or boolean, got {state_raw!r}"
        )

    if len(raw) == 3 and "kind" in raw:
        return _new_set_toggle_spec(target_s, state)

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(target, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex ({exc})") from exc

    verify_state = raw.get("verify_state", True)
    if type(verify_state) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].verify_state': boolean required")

    return SetToggleSpec(
        target=target_s,
        state=state,
        match_mode=match_mode,
        index=_check_spec_int(raw, index, "index", 0, 0, 50) if "index" in raw else 0,
        timeout_ms=_check_spec_int(raw, index, "timeout_ms", 2000, 0, 15000) if "timeout_ms" in raw else 2000,
        poll_ms=_check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60,
        verify_state=verify_state,
        compiled_regex=compiled_re,
    )


def select_best_toggle_uia_match(
    elements: list[UiaElementInfo], spec: SetToggleSpec
) -> tuple[UiaElementInfo | None, int]:
    """Ranks toggleable UIA controls (`CheckBox`, `RadioButton`, toggle `Button`) matching `spec`."""
    if not elements:
        return (None, 0)
    mode = spec.match_mode
    rx = spec.compiled_regex
    low_t = spec.target.lower()
    ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t and "\r" not in low_t) else "".join(low_t.split())
    ct_len = len(ct)
    has_space_t = ct != low_t
    do_compact = ct_len >= 4
    toggle_types = _TOGGLE_UIA_TYPES
    known_states = _TOGGLE_STATES_KNOWN

    matches: list[tuple[int, int, int, UiaElementInfo]] = []
    if mode == "contains":
        for el in elements:
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            ok = False
            is_exact = False
            nm = el.name
            if nm:
                low_c = nm.strip().lower()
                if low_c:
                    if low_t in low_c:
                        ok = True
                        is_exact = low_c == low_t
                    elif do_compact and len(low_c) >= ct_len and (has_space_t or " " in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
            if not ok:
                aid = el.automation_id
                if aid:
                    low_a = aid.strip().lower()
                    if low_a:
                        if low_t in low_a:
                            ok = True
                            is_exact = low_a == low_t
                        elif do_compact and len(low_a) >= ct_len and (has_space_t or " " in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
            if not ok:
                continue
            has_state = el.toggle_state in known_states
            is_toggle_type = el.control_type in toggle_types
            if has_state and is_toggle_type:
                prio = 0 if is_exact else 1
            elif has_state:
                prio = 2
            elif is_toggle_type:
                prio = 3
            else:
                prio = 4
            matches.append((prio, int(y1), int(x1), el))
    else:
        for el in elements:
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            ok = False
            is_exact = False
            if el.name:
                ok, is_exact = _matches_precomputed(el.name, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok and el.automation_id:
                ok, is_exact = _matches_precomputed(el.automation_id, mode, low_t, ct, ct_len, has_space_t, rx)
            if not ok:
                continue
            has_state = el.toggle_state in known_states
            is_toggle_type = el.control_type in toggle_types
            if has_state and is_toggle_type:
                prio = 0 if is_exact else 1
            elif has_state:
                prio = 2
            elif is_toggle_type:
                prio = 3
            else:
                prio = 4
            matches.append((prio, int(y1), int(x1), el))

    if not matches:
        return (None, 0)
    if len(matches) > 1:
        matches.sort(key=lambda item: (item[0], item[1], item[2]))
    if spec.index >= len(matches):
        return (None, len(matches))
    return (matches[spec.index][3], len(matches))


async def execute_set_toggle(
    spec: SetToggleSpec,
    *,
    ipc: Any,
    gatekeeper: Any,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    max_uia: int = 80,
) -> SetToggleOutcome:
    """Idempotently sets a Windows COM UIA CheckBox / ToggleSwitch / RadioButton to `'on'` or `'off'`."""
    from veripane_brain.auth import AuthTier
    from veripane_brain.gatekeeper import GateVerdict
    from veripane_brain.protocol import ClickAction

    t0 = time.perf_counter()
    if is_emergency_stopped():
        return SetToggleOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
            reason="Blocked set_toggle: EMERGENCY_STOP is active",
        )

    deadline = t0 + (spec.timeout_ms / 1000.0)
    poll_sec = spec.poll_ms / 1000.0
    matched_el: UiaElementInfo | None = None
    uia: Any = None
    while True:
        if is_emergency_stopped():
            return SetToggleOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                reason="Aborted set_toggle poll: EMERGENCY_STOP activated",
                last_uia=uia,
            )
        uia = await ipc.request_uia(max_elements=max_uia)
        el, _cnt = select_best_toggle_uia_match(uia.elements, spec)
        if el is not None:
            matched_el = el
            break
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        await asyncio.sleep(min(poll_sec, remaining))

    if matched_el is None:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        fg_proc = uia.foreground.process_name if (uia and uia.foreground) else "<none>"
        return SetToggleOutcome(
            ok=False,
            status="target_not_found",
            error_code="set_toggle_target_not_found",
            tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            elapsed_ms=elapsed,
            reason=f"set_toggle({spec.target!r}) found no matching UIA toggle control on '{fg_proc}'",
            last_uia=uia,
        )

    x1, y1, x2, y2 = matched_el.bbox_norm
    cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
    cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
    click_act = ClickAction(x=cx, y=cy, button="left", clicks=1)

    # Full 4-Tier Gatekeeper check BEFORE reading/changing any UI state!
    dec = gatekeeper.evaluate(
        action=click_act,
        foreground=uia.foreground,
        target_text=matched_el.name or spec.target,
        session_id=session_id,
        screen_uia=uia.elements,
    )
    if dec.verdict != GateVerdict.ALLOW:
        is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return SetToggleOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            error_code="tier2_confirmation_required" if is_confirm else (dec.rule_id or "gatekeeper_denied"),
            tier=dec.tier.value,
            rule_id=dec.rule_id,
            countdown_ms=dec.countdown_ms,
            target_name=matched_el.name,
            control_type=matched_el.control_type,
            center_norm=(cx, cy),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            reason=dec.reason,
            last_uia=uia,
        )

    cur_state = getattr(matched_el, "toggle_state", None)
    if cur_state not in ("on", "off", "indeterminate"):
        return SetToggleOutcome(
            ok=False,
            status="toggle_state_unavailable",
            error_code="toggle_state_unavailable",
            tier=dec.tier.value,
            target_name=matched_el.name,
            control_type=matched_el.control_type,
            before_state=cur_state,
            center_norm=(cx, cy),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            reason=(
                f"Control '{matched_el.name}' ({matched_el.control_type}) does not expose COM UIA "
                "TogglePattern/SelectionItem state; use click_text instead."
            ),
            last_uia=uia,
        )

    # Idempotent fast-path: ALREADY in requested state -> ZERO clicks!
    if cur_state == spec.state:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return SetToggleOutcome(
            ok=True,
            status="already_in_state",
            tier=dec.tier.value,
            target_name=matched_el.name,
            control_type=matched_el.control_type,
            before_state=cur_state,
            after_state=cur_state,
            clicks_performed=0,
            center_norm=(cx, cy),
            elapsed_ms=elapsed,
            reason=f"Toggle '{matched_el.name}' is already '{cur_state}' (0 clicks performed, {elapsed:.1f} ms)",
            last_uia=uia,
        )

    if not is_live:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return SetToggleOutcome(
            ok=True,
            status="dry_run",
            tier=dec.tier.value,
            target_name=matched_el.name,
            control_type=matched_el.control_type,
            before_state=cur_state,
            after_state=spec.state,
            clicks_performed=0,
            center_norm=(cx, cy),
            elapsed_ms=elapsed,
            reason=f"[dry-run] Would toggle '{matched_el.name}' from '{cur_state}' -> '{spec.state}'",
            last_uia=uia,
        )

    exec_res = await ipc.execute_action(click_act)
    if not exec_res.ok:
        return SetToggleOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if exec_res.blocked_by_emergency_stop else "execution_failed",
            error_code="emergency_stop_active" if exec_res.blocked_by_emergency_stop else "core_execution_failed",
            tier=dec.tier.value,
            target_name=matched_el.name,
            control_type=matched_el.control_type,
            before_state=cur_state,
            after_state=cur_state,
            clicks_performed=0,
            center_norm=(cx, cy),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=exec_res.blocked_by_emergency_stop,
            reason=exec_res.message,
            last_uia=uia,
        )

    after_state: str | None = spec.state
    if spec.verify_state:
        verify_dl = time.perf_counter() + 0.8
        after_state = cur_state
        while time.perf_counter() < verify_dl:
            if is_emergency_stopped():
                break
            await asyncio.sleep(0.06)
            uia = await ipc.request_uia(max_elements=max_uia)
            el2, _ = select_best_toggle_uia_match(uia.elements, spec)
            if el2 is not None:
                after_state = getattr(el2, "toggle_state", None)
                if after_state == spec.state:
                    break
        if after_state != spec.state:
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return SetToggleOutcome(
                ok=False,
                status="toggle_verify_failed",
                error_code="toggle_state_mismatch",
                tier=dec.tier.value,
                target_name=matched_el.name,
                control_type=matched_el.control_type,
                before_state=cur_state,
                after_state=after_state,
                clicks_performed=1,
                center_norm=(cx, cy),
                elapsed_ms=elapsed,
                reason=(
                    f"Clicked '{matched_el.name}' expecting state '{spec.state}', "
                    f"but live COM UIA still reports '{after_state}'"
                ),
                last_uia=uia,
            )

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    return SetToggleOutcome(
        ok=True,
        status="toggled",
        tier=dec.tier.value,
        target_name=matched_el.name,
        control_type=matched_el.control_type,
        before_state=cur_state,
        after_state=after_state,
        clicks_performed=1,
        center_norm=(cx, cy),
        elapsed_ms=elapsed,
        reason=f"Toggled '{matched_el.name}' from '{cur_state}' -> '{after_state}' in {elapsed:.1f} ms",
        last_uia=uia,
    )


# ---------------------------------------------------------------------------
# 13th Zero-Coordinate Primitive: Idempotent COM UIA Dropdown (`select_option`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SelectOptionSpec:
    target: str
    option: str
    match_mode: Literal["contains", "exact", "regex"] = "contains"
    index: int = 0
    timeout_ms: int = 2500
    poll_ms: int = 60
    verify_value: bool = True
    compiled_target_regex: re.Pattern[str] | None = None
    compiled_option_regex: re.Pattern[str] | None = None


_SO_S0 = SelectOptionSpec.target.__set__
_SO_S1 = SelectOptionSpec.option.__set__
_SO_S2 = SelectOptionSpec.match_mode.__set__
_SO_S3 = SelectOptionSpec.index.__set__
_SO_S4 = SelectOptionSpec.timeout_ms.__set__
_SO_S5 = SelectOptionSpec.poll_ms.__set__
_SO_S6 = SelectOptionSpec.verify_value.__set__
_SO_S7 = SelectOptionSpec.compiled_target_regex.__set__
_SO_S8 = SelectOptionSpec.compiled_option_regex.__set__


def _new_select_option_spec(
    target: str,
    option: str,
    match_mode: Literal["contains", "exact", "regex"] = "contains",
    index: int = 0,
    timeout_ms: int = 2500,
    poll_ms: int = 60,
    verify_value: bool = True,
    compiled_target_regex: re.Pattern[str] | None = None,
    compiled_option_regex: re.Pattern[str] | None = None,
) -> SelectOptionSpec:
    obj = _OBJ_NEW(SelectOptionSpec)
    _SO_S0(obj, target)
    _SO_S1(obj, option)
    _SO_S2(obj, match_mode)
    _SO_S3(obj, index)
    _SO_S4(obj, timeout_ms)
    _SO_S5(obj, poll_ms)
    _SO_S6(obj, verify_value)
    _SO_S7(obj, compiled_target_regex)
    _SO_S8(obj, compiled_option_regex)
    return obj


@dataclass(slots=True)
class SelectOptionOutcome:
    ok: bool
    status: str  # "selected" | "already_selected" | "dry_run" | "target_not_found" | "option_not_found" | "select_verify_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "execution_failed"
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    target_name: str = ""
    control_type: str = ""
    before_value: str = ""
    after_value: str = ""
    strategy: str = ""  # "already_selected" | "uia_list_item" | "combobox_type_enter"
    clicks_performed: int = 0
    center_norm: tuple[int, int] = (0, 0)
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    reason: str = ""
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "target_name": self.target_name,
            "control_type": self.control_type,
            "before_value": self.before_value,
            "after_value": self.after_value,
            "strategy": self.strategy,
            "clicks_performed": self.clicks_performed,
            "center_norm": list(self.center_norm),
            "elapsed_ms": self.elapsed_ms,
        }


def parse_select_option_spec(raw: dict[str, Any], *, index: int = 0) -> SelectOptionSpec:
    """Strictly validates a `select_option` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _SELECT_OPTION_ALLOWED):
        extra = sorted(raw.keys() - _SELECT_OPTION_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = raw.get("target")
    if type(target) is not str and not isinstance(target, str):
        raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty dropdown target name required")
    target_s = target.strip()
    if not target_s:
        raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty dropdown target name required")

    option = raw.get("option")
    if type(option) is not str and not isinstance(option, str):
        raise ValueError(f"Validation failed at 'actions[{index}].option': non-empty option label required")
    option_s = option.strip()
    if not option_s:
        raise ValueError(f"Validation failed at 'actions[{index}].option': non-empty option label required")

    if len(raw) == 3 and "kind" in raw:
        return _new_select_option_spec(target_s, option_s)

    match_mode = raw.get("match_mode", "contains")
    if match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at 'actions[{index}].match_mode': must be one of ['contains', 'exact', 'regex']"
        )

    compiled_t: re.Pattern[str] | None = None
    compiled_o: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_t = re.compile(target_s, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex ({exc})") from exc
        try:
            compiled_o = re.compile(option_s, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].option': invalid regex ({exc})") from exc

    occ_index = _check_spec_int(raw, index, "index", 0, 0, 50) if "index" in raw else 0
    timeout_ms = _check_spec_int(raw, index, "timeout_ms", 2500, 0, 15000) if "timeout_ms" in raw else 2500
    poll_ms = _check_spec_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60

    verify_value = raw.get("verify_value", True)
    if type(verify_value) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].verify_value': boolean required")

    return SelectOptionSpec(
        target=target_s,
        option=option_s,
        match_mode=match_mode,
        index=occ_index,
        timeout_ms=timeout_ms,
        poll_ms=poll_ms,
        verify_value=verify_value,
        compiled_target_regex=compiled_t,
        compiled_option_regex=compiled_o,
    )


def select_best_combobox_uia_match(
    elements: list[UiaElementInfo], spec: SelectOptionSpec
) -> tuple[UiaElementInfo | None, int]:
    """Finds the best enabled ComboBox (direct name/aid match OR ComboBox immediately right of a matching label)."""
    if not elements:
        return (None, 0)

    mode = spec.match_mode
    rx = spec.compiled_target_regex
    low_t = spec.target.lower()
    ct = low_t.replace(" ", "") if ("\t" not in low_t and "\n" not in low_t and "\r" not in low_t) else "".join(low_t.split())
    ct_len = len(ct)
    has_space_t = ct != low_t
    do_compact = ct_len >= 4

    direct: list[tuple[int, int, int, UiaElementInfo]] = []
    combos: list[UiaElementInfo] = []

    if mode == "contains":
        for el in elements:
            if el.control_type != "ComboBox":
                continue
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            combos.append(el)
            ok = False
            exact_name = False
            nm = el.name
            if nm:
                low_c = nm.strip().lower()
                if low_c:
                    if low_t in low_c:
                        ok = True
                        exact_name = low_c == low_t
                    elif do_compact and len(low_c) >= ct_len and (has_space_t or " " in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            ok = True
            if not ok:
                aid = el.automation_id
                if aid:
                    low_a = aid.strip().lower()
                    if low_a:
                        if low_t in low_a:
                            ok = True
                        elif do_compact and len(low_a) >= ct_len and (has_space_t or " " in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                ok = True
            if not ok:
                continue
            direct.append((0 if el.is_enabled else 1, 0 if exact_name else 1, y1 * 1000 + x1, el))
    else:
        for el in elements:
            if el.control_type != "ComboBox":
                continue
            x1, y1, x2, y2 = el.bbox_norm
            if (x2 - x1) < 2 or (y2 - y1) < 2:
                continue
            combos.append(el)
            nm = el.name
            ok = False
            if nm:
                ok = _matches_precomputed(nm, mode, low_t, ct, ct_len, has_space_t, rx)[0]
            if not ok and el.automation_id:
                ok = _matches_precomputed(el.automation_id, mode, low_t, ct, ct_len, has_space_t, rx)[0]
            if not ok:
                continue
            exact_rank = 0 if ((nm or "").strip().lower() == low_t) else 1
            direct.append((0 if el.is_enabled else 1, exact_rank, y1 * 1000 + x1, el))

    if direct:
        if len(direct) > 1:
            direct.sort(key=lambda item: (item[0], item[1], item[2]))
        chosen = direct[min(spec.index, len(direct) - 1)][3]
        return (chosen, len(direct))

    # Fallback: ComboBox adjacent to a matching Text label (reuses `combos` collected above!)
    if combos:
        adjacent: list[tuple[int, int, UiaElementInfo]] = []
        if mode == "contains":
            for lbl in elements:
                if lbl.control_type == "ComboBox":
                    continue
                nm = lbl.name
                if not nm:
                    continue
                low_c = nm.strip().lower()
                if not low_c:
                    continue
                if low_t not in low_c:
                    if not (do_compact and len(low_c) >= ct_len and (has_space_t or " " in low_c)):
                        continue
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                    if ct not in cc:
                        continue
                lx1, ly1, lx2, ly2 = lbl.bbox_norm
                lcy = (ly1 + ly2) // 2
                for cb in combos:
                    cx1, cy1, cx2, cy2 = cb.bbox_norm
                    ccy = (cy1 + cy2) // 2
                    if abs(ccy - lcy) <= 45 and cx1 >= lx1 - 10:
                        dist = max(0, cx1 - lx2) + abs(ccy - lcy) * 2
                        adjacent.append((0 if cb.is_enabled else 1, dist, cb))
        else:
            for lbl in elements:
                if lbl.control_type == "ComboBox" or not lbl.name:
                    continue
                if not _matches_precomputed(lbl.name, mode, low_t, ct, ct_len, has_space_t, rx)[0]:
                    continue
                lx1, ly1, lx2, ly2 = lbl.bbox_norm
                lcy = (ly1 + ly2) // 2
                for cb in combos:
                    cx1, cy1, cx2, cy2 = cb.bbox_norm
                    ccy = (cy1 + cy2) // 2
                    if abs(ccy - lcy) <= 45 and cx1 >= lx1 - 10:
                        dist = max(0, cx1 - lx2) + abs(ccy - lcy) * 2
                        adjacent.append((0 if cb.is_enabled else 1, dist, cb))
        if adjacent:
            if len(adjacent) > 1:
                adjacent.sort(key=lambda item: (item[0], item[1]))
            chosen = adjacent[min(spec.index, len(adjacent) - 1)][2]
            return (chosen, len(adjacent))

    return (None, 0)


async def execute_select_option(
    spec: SelectOptionSpec,
    *,
    ipc: Any,
    gatekeeper: Any,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    max_uia: int = 100,
) -> SelectOptionOutcome:
    """Idempotently selects an option in a Windows ComboBox / dropdown with COM UIA ValuePattern verification."""
    from veripane_brain.auth import AuthTier
    from veripane_brain.gatekeeper import GateVerdict
    from veripane_brain.protocol import ClickAction, HotkeyAction, KeyPressAction, TypeTextAction

    t0 = time.perf_counter()
    deadline = t0 + (spec.timeout_ms / 1000.0)
    poll_sec = max(0.03, spec.poll_ms / 1000.0)
    uia: Any = None
    matched_cb: UiaElementInfo | None = None

    while True:
        if is_emergency_stopped():
            return SelectOptionOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                reason="Aborted select_option: EMERGENCY_STOP is active",
                last_uia=uia,
            )
        uia = await ipc.request_uia(max_elements=max_uia)
        matched_cb, _ = select_best_combobox_uia_match(uia.elements, spec)
        if matched_cb is not None:
            break
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            break
        await asyncio.sleep(min(poll_sec, remaining))

    if matched_cb is None:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        fg_proc = uia.foreground.process_name if (uia and uia.foreground) else "<none>"
        return SelectOptionOutcome(
            ok=False,
            status="target_not_found",
            error_code="select_option_target_not_found",
            tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            elapsed_ms=elapsed,
            reason=f"select_option({spec.target!r} -> {spec.option!r}) found no matching UIA ComboBox on '{fg_proc}'",
            last_uia=uia,
        )

    x1, y1, x2, y2 = matched_cb.bbox_norm
    cx = max(0, min(1000, (int(x1) + int(x2)) // 2))
    cy = max(0, min(1000, (int(y1) + int(y2)) // 2))
    click_act = ClickAction(x=cx, y=cy, button="left", clicks=1)

    # Audit ComboBox click + desired option text through Gatekeeper BEFORE touching OS input!
    dec = gatekeeper.evaluate(
        action=click_act,
        foreground=uia.foreground,
        matched_uia=matched_cb,
        target_text=f"{matched_cb.name or spec.target} {spec.option}".strip(),
        session_id=session_id,
        screen_uia=uia.elements,
    )
    if dec.verdict != GateVerdict.ALLOW:
        is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return SelectOptionOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            error_code="tier2_confirmation_required" if is_confirm else (dec.rule_id or "gatekeeper_denied"),
            tier=dec.tier.value,
            rule_id=dec.rule_id,
            danger_category=getattr(dec, "danger_category", ""),
            countdown_ms=dec.countdown_ms,
            target_name=matched_cb.name,
            control_type=matched_cb.control_type,
            center_norm=(cx, cy),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            reason=dec.reason,
            last_uia=uia,
        )

    cur_val = str(getattr(matched_cb, "value", "") or "").strip()

    # Idempotent fast-path: ALREADY showing desired option -> ZERO clicks!
    if cur_val and _matches_text(cur_val, spec.option, spec.match_mode, spec.compiled_option_regex)[0]:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return SelectOptionOutcome(
            ok=True,
            status="already_selected",
            tier=dec.tier.value,
            target_name=matched_cb.name,
            control_type=matched_cb.control_type,
            before_value=cur_val,
            after_value=cur_val,
            strategy="already_selected",
            clicks_performed=0,
            center_norm=(cx, cy),
            elapsed_ms=elapsed,
            reason=f"ComboBox '{matched_cb.name}' already has '{cur_val}' selected (0 clicks performed, {elapsed:.1f} ms)",
            last_uia=uia,
        )

    if not is_live:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return SelectOptionOutcome(
            ok=True,
            status="dry_run",
            tier=dec.tier.value,
            target_name=matched_cb.name,
            control_type=matched_cb.control_type,
            before_value=cur_val,
            after_value=spec.option,
            strategy="dry_run",
            clicks_performed=0,
            center_norm=(cx, cy),
            elapsed_ms=elapsed,
            reason=f"[dry-run] Would select '{spec.option}' in ComboBox '{matched_cb.name}' (current: '{cur_val}')",
            last_uia=uia,
        )

    # 1. Click ComboBox to focus/expand dropdown
    clicks = 0
    exec_open = await ipc.execute_action(click_act)
    if not exec_open.ok:
        return SelectOptionOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if exec_open.blocked_by_emergency_stop else "execution_failed",
            error_code="emergency_stop_active" if exec_open.blocked_by_emergency_stop else "core_execution_failed",
            tier=dec.tier.value,
            target_name=matched_cb.name,
            control_type=matched_cb.control_type,
            before_value=cur_val,
            center_norm=(cx, cy),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=exec_open.blocked_by_emergency_stop,
            reason=exec_open.message,
            last_uia=uia,
        )
    clicks += 1
    await asyncio.sleep(0.10)

    # 2. Check if matching ListItem / MenuItem is visible in expanded dropdown popup
    uia_open = await ipc.request_uia(max_elements=max(max_uia, 120))
    list_match: UiaElementInfo | None = None
    for el in uia_open.elements:
        if el.control_type in ("ListItem", "MenuItem"):
            if _matches_text((el.name or "").strip(), spec.option, spec.match_mode, spec.compiled_option_regex)[0]:
                list_match = el
                break

    strategy = "uia_list_item"
    if list_match is not None:
        lx1, ly1, lx2, ly2 = list_match.bbox_norm
        lcx = max(0, min(1000, (int(lx1) + int(lx2)) // 2))
        lcy = max(0, min(1000, (int(ly1) + int(ly2)) // 2))
        exec_pick = await ipc.execute_action(ClickAction(x=lcx, y=lcy, button="left", clicks=1))
        if not exec_pick.ok:
            return SelectOptionOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if exec_pick.blocked_by_emergency_stop else "execution_failed",
                error_code="emergency_stop_active" if exec_pick.blocked_by_emergency_stop else "core_execution_failed",
                tier=dec.tier.value,
                target_name=matched_cb.name,
                control_type=matched_cb.control_type,
                before_value=cur_val,
                clicks_performed=clicks,
                center_norm=(cx, cy),
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=exec_pick.blocked_by_emergency_stop,
                reason=exec_pick.message,
                last_uia=uia_open,
            )
        clicks += 1
    else:
        # Strategy B: Win32 scrolled/owner-drawn ComboBox (e.g. 200-font picker):
        # Close popup if open (Esc), then type option prefix via KEYEVENTF_UNICODE / Enter!
        strategy = "combobox_type_enter"
        if is_emergency_stopped():
            return SelectOptionOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=dec.tier.value,
                target_name=matched_cb.name,
                control_type=matched_cb.control_type,
                before_value=cur_val,
                clicks_performed=clicks,
                center_norm=(cx, cy),
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                reason="Aborted select_option: EMERGENCY_STOP active",
                last_uia=uia_open,
            )
        # Incremental prefix navigation in focused ComboBox (type characters cleanly + Enter)
        type_prefix = spec.option[:32]
        # Send short prefix via KeyPress for ASCII letters/digits or TypeText so CBS_DROPDOWNLIST incremental search jumps straight to the item!
        if type_prefix.isascii() and all(ch.isalnum() or ch == " " for ch in type_prefix):
            for ch in type_prefix[:12]:
                if is_emergency_stopped():
                    break
                kname = "space" if ch == " " else ch.lower()
                await ipc.execute_action(KeyPressAction(key=kname))
                await asyncio.sleep(0.015)
        else:
            await ipc.execute_action(TypeTextAction(text=type_prefix))
        await asyncio.sleep(0.04)
        await ipc.execute_action(HotkeyAction(keys=["enter"]))

    # 3. Re-read COM UIA ValuePattern to verify selection took effect!
    after_val = spec.option
    if spec.verify_value:
        verify_dl = time.perf_counter() + 0.9
        after_val = cur_val
        while time.perf_counter() < verify_dl:
            if is_emergency_stopped():
                break
            await asyncio.sleep(0.07)
            uia = await ipc.request_uia(max_elements=max_uia)
            cb2, _ = select_best_combobox_uia_match(uia.elements, spec)
            if cb2 is not None:
                after_val = str(getattr(cb2, "value", "") or "").strip()
                if after_val and _matches_text(after_val, spec.option, spec.match_mode, spec.compiled_option_regex)[0]:
                    break
        if not (after_val and _matches_text(after_val, spec.option, spec.match_mode, spec.compiled_option_regex)[0]):
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return SelectOptionOutcome(
                ok=False,
                status="select_verify_failed",
                error_code="select_option_value_mismatch",
                tier=dec.tier.value,
                target_name=matched_cb.name,
                control_type=matched_cb.control_type,
                before_value=cur_val,
                after_value=after_val,
                strategy=strategy,
                clicks_performed=clicks,
                center_norm=(cx, cy),
                elapsed_ms=elapsed,
                reason=(
                    f"select_option({spec.target!r} -> {spec.option!r}) failed verification: "
                    f"live COM UIA value is {after_val!r}"
                ),
                last_uia=uia,
            )

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    return SelectOptionOutcome(
        ok=True,
        status="selected",
        tier=dec.tier.value,
        target_name=matched_cb.name,
        control_type=matched_cb.control_type,
        before_value=cur_val,
        after_value=after_val,
        strategy=strategy,
        clicks_performed=clicks,
        center_norm=(cx, cy),
        elapsed_ms=elapsed,
        reason=f"Selected '{after_val}' in ComboBox '{matched_cb.name}' (from '{cur_val}', {strategy}) in {elapsed:.1f} ms",
        last_uia=uia,
    )

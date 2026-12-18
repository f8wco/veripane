"""Conditional smart-wait primitives (`kind: "wait_until"`) for `desktop_perform_actions`.

Replaces brittle fixed sleeps (`{"kind": "wait", "ms": 2000}`) with deterministic polling
against live Windows UIA / foreground window / screen-change / screen-stability predicates
while checking hardware `EMERGENCY_STOP` on every poll tick.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np

from veripane_brain.image_codec import decode_image_base64_rgb, decode_image_bgra, decode_image_rgb
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.verifier import _decode_fast_3ch

VALID_WAIT_CONDITIONS = frozenset(
    {
        "window_title",
        "process_name",
        "uia_text",
        "ocr_text",
        "screen_changed",
        "screen_stable",
    }
)
VALID_ASSERT_CONDITIONS = frozenset(
    {
        "window_title",
        "process_name",
        "uia_text",
        "ocr_text",
        "window_open",
    }
)
VALID_MATCH_MODES = frozenset({"contains", "exact", "regex"})


@dataclass(frozen=True)
class WaitUntilSpec:
    condition: str
    value: str = ""
    match_mode: str = "contains"
    timeout_ms: int = 5000
    poll_ms: int = 60
    stable_ms: int = 250
    min_change_ratio: float = 0.005
    max_change_ratio: float = 0.003
    negate: bool = False
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class WaitUntilOutcome:
    matched: bool
    condition: str
    value: str
    negate: bool
    elapsed_ms: float
    polls: int
    blocked_by_emergency_stop: bool = False
    reason: str = ""
    observed: dict[str, Any] = field(default_factory=dict)
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "condition": self.condition,
            "value": self.value,
            "negate": self.negate,
            "elapsed_ms": self.elapsed_ms,
            "polls": self.polls,
            "blocked_by_emergency_stop": self.blocked_by_emergency_stop,
            "observed": self.observed,
        }


def parse_wait_until_spec(raw: dict[str, Any], *, index: int = 0) -> WaitUntilSpec:
    """Strictly validates a `wait_until` action dict before any batch step runs."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed_keys = {
        "kind",
        "condition",
        "value",
        "match_mode",
        "timeout_ms",
        "poll_ms",
        "stable_ms",
        "min_change_ratio",
        "max_change_ratio",
        "negate",
    }
    extra = sorted(set(raw.keys()) - allowed_keys)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    cond = raw.get("condition")
    if not isinstance(cond, str) or cond not in VALID_WAIT_CONDITIONS:
        raise ValueError(
            f"Validation failed at '{prefix}.condition': must be one of {sorted(VALID_WAIT_CONDITIONS)}, got {cond!r}"
        )

    value = raw.get("value", "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError(f"Validation failed at '{prefix}.value': must be a string")
    if cond in ("window_title", "process_name", "uia_text", "ocr_text") and not value.strip():
        raise ValueError(
            f"Validation failed at '{prefix}.value': non-empty string required for condition='{cond}'"
        )

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
        )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex" and value:
        try:
            compiled_re = re.compile(value, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at '{prefix}.value': invalid regex ({exc})") from exc

    def _check_int(name: str, default: int, lo: int, hi: int) -> int:
        v = raw.get(name, default)
        if not isinstance(v, int) or isinstance(v, bool) or v < lo or v > hi:
            raise ValueError(
                f"Validation failed at '{prefix}.{name}': must be integer in [{lo}, {hi}], got {v!r}"
            )
        return int(v)

    def _check_float(name: str, default: float, lo: float, hi: float) -> float:
        v = raw.get(name, default)
        if not isinstance(v, (int, float)) or isinstance(v, bool) or float(v) < lo or float(v) > hi:
            raise ValueError(
                f"Validation failed at '{prefix}.{name}': must be number in [{lo}, {hi}], got {v!r}"
            )
        return float(v)

    timeout_ms = _check_int("timeout_ms", 5000, 100, 30000)
    poll_ms = _check_int("poll_ms", 60, 30, 500)
    stable_ms = _check_int("stable_ms", 250, 50, 5000)
    min_change_ratio = _check_float("min_change_ratio", 0.005, 0.0005, 1.0)
    max_change_ratio = _check_float("max_change_ratio", 0.003, 0.0, 1.0)

    negate = raw.get("negate", False)
    if not isinstance(negate, bool):
        raise ValueError(f"Validation failed at '{prefix}.negate': must be boolean")

    return WaitUntilSpec(
        condition=cond,
        value=value,
        match_mode=match_mode,
        timeout_ms=timeout_ms,
        poll_ms=poll_ms,
        stable_ms=stable_ms,
        min_change_ratio=min_change_ratio,
        max_change_ratio=max_change_ratio,
        negate=negate,
        compiled_regex=compiled_re,
    )


def _text_matches(candidate: str, spec: WaitUntilSpec) -> bool:
    cand = candidate or ""
    if spec.match_mode == "regex":
        if spec.compiled_regex is None:
            return False
        return bool(spec.compiled_regex.search(cand))
    low_c = cand.strip().lower()
    low_v = spec.value.strip().lower()
    if spec.match_mode == "exact":
        if low_c == low_v:
            return True
        ct = "".join(low_v.split())
        return len(ct) >= 2 and "".join(low_c.split()) == ct
    if low_v in low_c:
        return True
    ct = "".join(low_v.split())
    return len(ct) >= 4 and ct in "".join(low_c.split())


def _process_matches(fg: ForegroundWindowInfo | None, spec: WaitUntilSpec) -> bool:
    if fg is None or not fg.process_name:
        return False
    proc = fg.process_name.strip()
    if spec.match_mode == "regex":
        return bool(spec.compiled_regex and spec.compiled_regex.search(proc))
    want = spec.value.strip().lower()
    have = proc.lower()
    have_stem = have[:-4] if have.endswith(".exe") else have
    want_stem = want[:-4] if want.endswith(".exe") else want
    if spec.match_mode == "exact":
        return have == want or have_stem == want_stem
    return want in have or want_stem in have_stem


def _match_uia_elements(elements: list[UiaElementInfo], spec: WaitUntilSpec) -> str | None:
    for el in elements:
        if el.name and _text_matches(el.name, spec):
            return el.name
        if el.automation_id and _text_matches(el.automation_id, spec):
            return el.automation_id
    return None


def _diff_ratio_3ch(arr_a: np.ndarray, arr_b: np.ndarray, *, stride: int = 4, channel_tol: int = 12) -> float:
    if arr_a.shape != arr_b.shape or arr_a.size == 0:
        return 1.0
    sub_a = arr_a[::stride, ::stride, :3]
    sub_b = arr_b[::stride, ::stride, :3]
    if np.array_equal(sub_a, sub_b):
        return 0.0
    a0, a1, a2 = sub_a[:, :, 0], sub_a[:, :, 1], sub_a[:, :, 2]
    b0, b1, b2 = sub_b[:, :, 0], sub_b[:, :, 1], sub_b[:, :, 2]
    changed = (
        ((np.maximum(a0, b0) - np.minimum(a0, b0)) > channel_tol)
        | ((np.maximum(a1, b1) - np.minimum(a1, b1)) > channel_tol)
        | ((np.maximum(a2, b2) - np.minimum(a2, b2)) > channel_tol)
    )
    return float(np.count_nonzero(changed) / max(1, changed.size))


def compute_frame_diff_ratio_b64(
    b64_a: str,
    b64_b: str,
    *,
    stride: int = 4,
    channel_tol: int = 12,
    _arr_a: np.ndarray | None = None,
    _arr_b: np.ndarray | None = None,
) -> float:
    """Fast zero-swizzle pure-uint8 sampled pixel change ratio between two base64 frames (0.0 .. 1.0)."""
    if b64_a == b64_b:
        return 0.0
    arr_a = _arr_a if _arr_a is not None else _decode_fast_3ch(b64_a)
    arr_b = _arr_b if _arr_b is not None else _decode_fast_3ch(b64_b)
    return _diff_ratio_3ch(arr_a, arr_b, stride=stride, channel_tol=channel_tol)


async def _capture_fresh_frame_b64(ipc: Any, *, timeout_sec: float = 1.2) -> tuple[int, str | None]:
    prev = ipc.frames.peek()
    prev_fid = prev.frame_id if prev is not None else 0
    await ipc.request_frame()
    frame = await ipc.frames.wait_next(timeout=timeout_sec, min_frame_id=prev_fid)
    if frame is None:
        frame = ipc.frames.peek()
    if frame is None:
        return (prev_fid, None)
    return (int(frame.frame_id), frame.image_base64)


async def execute_wait_until(
    spec: WaitUntilSpec,
    *,
    ipc: Any,
    is_emergency_stopped: Callable[[], bool],
    max_uia: int = 80,
    ocr_fn: Callable[[str], Any] | None = None,
) -> WaitUntilOutcome:
    """Polls `spec` until matched, timeout, or immediate `EMERGENCY_STOP`."""
    t0 = time.perf_counter()
    deadline = t0 + (spec.timeout_ms / 1000.0)
    poll_sec = spec.poll_ms / 1000.0
    polls = 0
    last_uia: Any = None
    last_observed: dict[str, Any] = {}

    # Frame state for screen_changed / screen_stable (cache decoded BGRA arrays across poll ticks!)
    baseline_b64: str | None = None
    baseline_arr: np.ndarray | None = None
    prev_b64: str | None = None
    prev_arr: np.ndarray | None = None
    stable_since: float | None = None

    if is_emergency_stopped():
        return WaitUntilOutcome(
            matched=False,
            condition=spec.condition,
            value=spec.value,
            negate=spec.negate,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            polls=0,
            blocked_by_emergency_stop=True,
            reason="Aborted wait_until immediately: EMERGENCY_STOP is active",
        )

    if spec.condition in ("screen_changed", "screen_stable"):
        fid, baseline_b64 = await _capture_fresh_frame_b64(ipc, timeout_sec=min(1.2, max(0.3, spec.timeout_ms / 1000.0)))
        prev_b64 = baseline_b64
        last_observed["baseline_frame_id"] = fid
        if spec.condition == "screen_stable" and baseline_b64 is not None:
            stable_since = time.perf_counter()

    while True:
        if is_emergency_stopped():
            return WaitUntilOutcome(
                matched=False,
                condition=spec.condition,
                value=spec.value,
                negate=spec.negate,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                polls=polls,
                blocked_by_emergency_stop=True,
                reason="Aborted wait_until mid-poll: EMERGENCY_STOP activated",
                observed=last_observed,
                last_uia=last_uia,
            )

        polls += 1
        raw_match = False

        if spec.condition in ("window_title", "process_name", "uia_text"):
            req_limit = max_uia if spec.condition == "uia_text" else 0
            uia = await ipc.request_uia(max_elements=req_limit)
            last_uia = uia
            fg = uia.foreground
            last_observed = {
                "process_name": fg.process_name if fg else "",
                "window_title": fg.window_title if fg else "",
                "hwnd": int(fg.hwnd) if fg else 0,
            }
            if spec.condition == "window_title":
                raw_match = bool(fg and _text_matches(fg.window_title, spec))
            elif spec.condition == "process_name":
                raw_match = _process_matches(fg, spec)
            else:
                matched_text = _match_uia_elements(uia.elements, spec)
                last_observed["uia_count"] = len(uia.elements)
                if matched_text is not None:
                    raw_match = True
                    last_observed["matched_element"] = matched_text
        elif spec.condition == "ocr_text":
            fid, cur_b64 = await _capture_fresh_frame_b64(ipc, timeout_sec=0.8)
            last_observed = {"frame_id": fid, "ocr_box_count": 0}
            if cur_b64 and ocr_fn is not None:
                ocr_res = await asyncio.to_thread(ocr_fn, cur_b64)
                boxes = getattr(ocr_res, "boxes", None) or []
                last_observed["ocr_ok"] = bool(getattr(ocr_res, "ok", False))
                last_observed["ocr_box_count"] = len(boxes)
                last_observed["ocr_ms"] = getattr(ocr_res, "elapsed_ms", 0.0)
                if getattr(ocr_res, "error", ""):
                    last_observed["ocr_error"] = str(ocr_res.error)
                for b in boxes:
                    txt = str(getattr(b, "text", "") or "")
                    if txt and _text_matches(txt, spec):
                        raw_match = True
                        last_observed["matched_ocr_text"] = txt
                        last_observed["matched_bbox_norm"] = list(getattr(b, "bbox_norm", ()))
                        break
        elif spec.condition == "screen_changed":
            fid, cur_b64 = await _capture_fresh_frame_b64(ipc, timeout_sec=0.8)
            ratio = 0.0
            if baseline_b64 is not None and cur_b64 is not None:
                if cur_b64 != baseline_b64:
                    if baseline_arr is None:
                        baseline_arr = await asyncio.to_thread(_decode_fast_3ch, baseline_b64)
                    cur_arr = await asyncio.to_thread(_decode_fast_3ch, cur_b64)
                    ratio = _diff_ratio_3ch(baseline_arr, cur_arr)
            elif baseline_b64 is None and cur_b64 is not None:
                baseline_b64 = cur_b64
                baseline_arr = None
            last_observed = {
                "frame_id": fid,
                "change_ratio": round(ratio, 5),
                "min_change_ratio": spec.min_change_ratio,
            }
            raw_match = ratio >= spec.min_change_ratio
        elif spec.condition == "screen_stable":
            fid, cur_b64 = await _capture_fresh_frame_b64(ipc, timeout_sec=0.8)
            now = time.perf_counter()
            ratio = 0.0
            cur_arr_s: np.ndarray | None = None
            if prev_b64 is not None and cur_b64 is not None:
                if cur_b64 != prev_b64:
                    if prev_arr is None:
                        prev_arr = await asyncio.to_thread(_decode_fast_3ch, prev_b64)
                    cur_arr_s = await asyncio.to_thread(_decode_fast_3ch, cur_b64)
                    ratio = _diff_ratio_3ch(prev_arr, cur_arr_s)
                else:
                    cur_arr_s = prev_arr
            if cur_b64 is not None:
                prev_b64 = cur_b64
                prev_arr = cur_arr_s
            if ratio <= spec.max_change_ratio:
                if stable_since is None:
                    stable_since = now
            else:
                stable_since = now
            settled_ms = round((now - stable_since) * 1000.0, 1) if stable_since is not None else 0.0
            last_observed = {
                "frame_id": fid,
                "last_change_ratio": round(ratio, 5),
                "max_change_ratio": spec.max_change_ratio,
                "settled_ms": settled_ms,
                "target_stable_ms": spec.stable_ms,
            }
            raw_match = settled_ms >= spec.stable_ms

        effective_match = (not raw_match) if spec.negate else raw_match
        if effective_match:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            neg_lbl = "not " if spec.negate else ""
            val_lbl = f"={spec.value!r}" if spec.value else ""
            return WaitUntilOutcome(
                matched=True,
                condition=spec.condition,
                value=spec.value,
                negate=spec.negate,
                elapsed_ms=elapsed_ms,
                polls=polls,
                reason=f"wait_until({neg_lbl}{spec.condition}{val_lbl}) matched in {elapsed_ms:.1f} ms ({polls} polls)",
                observed=last_observed,
                last_uia=last_uia,
            )

        now = time.perf_counter()
        remaining = deadline - now
        if remaining <= 0:
            elapsed_ms = round((now - t0) * 1000.0, 1)
            neg_lbl = "not " if spec.negate else ""
            val_lbl = f"={spec.value!r}" if spec.value else ""
            return WaitUntilOutcome(
                matched=False,
                condition=spec.condition,
                value=spec.value,
                negate=spec.negate,
                elapsed_ms=elapsed_ms,
                polls=polls,
                reason=(
                    f"wait_until({neg_lbl}{spec.condition}{val_lbl}) timed out after "
                    f"{elapsed_ms:.1f} ms ({polls} polls); last_observed={last_observed}"
                ),
                observed=last_observed,
                last_uia=last_uia,
            )

        await asyncio.sleep(min(poll_sec, remaining))


@dataclass(frozen=True)
class AssertScreenSpec:
    condition: str  # "window_title" | "process_name" | "uia_text" | "ocr_text" | "window_open"
    value: str
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    negate: bool = False
    message: str = ""
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class AssertScreenOutcome:
    passed: bool
    condition: str
    value: str
    negate: bool
    elapsed_ms: float
    blocked_by_emergency_stop: bool = False
    denied_by_tier3: bool = False
    rule_id: str = ""
    reason: str = ""
    observed: dict[str, Any] = field(default_factory=dict)
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "condition": self.condition,
            "value": self.value,
            "negate": self.negate,
            "elapsed_ms": self.elapsed_ms,
            "blocked_by_emergency_stop": self.blocked_by_emergency_stop,
            "observed": self.observed,
        }


def parse_assert_screen_spec(raw: dict[str, Any], *, index: int = 0) -> AssertScreenSpec:
    """Strictly validates an `assert_screen` action dict before batch step 1 runs."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed_keys = {"kind", "condition", "value", "match_mode", "negate", "message"}
    extra = sorted(set(raw.keys()) - allowed_keys)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    cond = raw.get("condition")
    if not isinstance(cond, str) or cond not in VALID_ASSERT_CONDITIONS:
        raise ValueError(
            f"Validation failed at '{prefix}.condition': must be one of {sorted(VALID_ASSERT_CONDITIONS)}, got {cond!r}"
        )

    value = raw.get("value")
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Validation failed at '{prefix}.value': non-empty string required")

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
        )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex":
        try:
            compiled_re = re.compile(value, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at '{prefix}.value': invalid regex ({exc})") from exc

    negate = raw.get("negate", False)
    if not isinstance(negate, bool):
        raise ValueError(f"Validation failed at '{prefix}.negate': must be boolean")

    msg = raw.get("message", "")
    if msg is None:
        msg = ""
    if not isinstance(msg, str):
        raise ValueError(f"Validation failed at '{prefix}.message': must be string")

    return AssertScreenSpec(
        condition=cond,
        value=value.strip(),
        match_mode=match_mode,
        negate=negate,
        message=msg.strip(),
        compiled_regex=compiled_re,
    )


async def execute_assert_screen(
    spec: AssertScreenSpec,
    *,
    ipc: Any,
    gatekeeper: Any,
    is_emergency_stopped: Callable[[], bool],
    max_uia: int = 80,
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    list_windows_fn: Callable[[], Any] | None = None,
) -> AssertScreenOutcome:
    """Evaluates an instant Playwright-style desktop assertion with Tier-3 redaction & E-Stop check."""
    from veripane_brain.auth import AuthTier
    from veripane_brain.gatekeeper import GateVerdict
    from veripane_brain.protocol import ClickAction

    t0 = time.perf_counter()
    if is_emergency_stopped():
        return AssertScreenOutcome(
            passed=False,
            condition=spec.condition,
            value=spec.value,
            negate=spec.negate,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
            reason="Aborted assert_screen: EMERGENCY_STOP is active",
        )

    proxy = WaitUntilSpec(
        condition=spec.condition if spec.condition in VALID_WAIT_CONDITIONS else "window_title",
        value=spec.value,
        match_mode=spec.match_mode,
        negate=spec.negate,
        compiled_regex=spec.compiled_regex,
    )
    last_uia: Any = None
    observed: dict[str, Any] = {}
    raw_match = False

    if spec.condition == "window_open":
        wins = await list_windows_fn() if list_windows_fn is not None else []
        matched_wins: list[dict[str, Any]] = []
        for w in wins:
            # Never inspect raw_title of Tier-3 windows (already redacted in window_title!)
            proc = str(getattr(w, "process_name", "") or "")
            pub_title = str(getattr(w, "window_title", "") or "")
            fake_fg = ForegroundWindowInfo(
                hwnd=int(getattr(w, "hwnd", 0)),
                pid=int(getattr(w, "pid", 0)),
                process_name=proc,
                window_title=pub_title,
            )
            if _process_matches(fake_fg, proxy) or _text_matches(pub_title, proxy):
                matched_wins.append(
                    {
                        "hwnd": fake_fg.hwnd,
                        "process_name": proc,
                        "window_title": pub_title,
                    }
                )
        raw_match = len(matched_wins) > 0
        observed = {
            "open_windows_checked": len(wins),
            "matched_count": len(matched_wins),
            "matched_windows": matched_wins[:5],
        }
    else:
        req_limit = max_uia if spec.condition == "uia_text" else 0
        uia = await ipc.request_uia(max_elements=req_limit)
        last_uia = uia
        fg = uia.foreground

        # Privacy redaction: NEVER read or leak text/titles from Tier-3 protected windows!
        if fg is not None and gatekeeper is not None:
            dec = gatekeeper.evaluate(action=ClickAction(x=500, y=500), foreground=fg, session_id="")
            if dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH:
                return AssertScreenOutcome(
                    passed=False,
                    condition=spec.condition,
                    value=spec.value,
                    negate=spec.negate,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    denied_by_tier3=True,
                    rule_id=dec.rule_id,
                    reason=f"Blocked assert_screen on Tier-3 protected window: {dec.reason}",
                    observed={"redacted": True},
                    last_uia=uia,
                )

        observed = {
            "process_name": fg.process_name if fg else "",
            "window_title": fg.window_title if fg else "",
            "hwnd": int(fg.hwnd) if fg else 0,
        }
        if spec.condition == "window_title":
            raw_match = bool(fg and _text_matches(fg.window_title, proxy))
        elif spec.condition == "process_name":
            raw_match = _process_matches(fg, proxy)
        elif spec.condition == "uia_text":
            matched_el = _match_uia_elements(uia.elements, proxy)
            observed["uia_count"] = len(uia.elements)
            if matched_el is not None:
                raw_match = True
                observed["matched_element"] = matched_el
        elif spec.condition == "ocr_text":
            fid, cur_b64 = await _capture_fresh_frame_b64(ipc, timeout_sec=0.8)
            observed["frame_id"] = fid
            observed["ocr_box_count"] = 0
            if ocr_fn is not None and (cur_b64 or (fg and fg.hwnd)):
                fg_h = int(fg.hwnd) if fg else 0
                mon_i = ipc.hello.monitor if ipc.hello else None
                ocr_res = await asyncio.to_thread(ocr_fn, cur_b64 or "", fg_h, mon_i)
                boxes = getattr(ocr_res, "boxes", None) or []
                observed["ocr_ok"] = bool(getattr(ocr_res, "ok", False))
                observed["ocr_box_count"] = len(boxes)
                observed["ocr_ms"] = getattr(ocr_res, "elapsed_ms", 0.0)
                for b in boxes:
                    txt = str(getattr(b, "text", "") or "")
                    if txt and _text_matches(txt, proxy):
                        raw_match = True
                        observed["matched_ocr_text"] = txt
                        observed["matched_bbox_norm"] = list(getattr(b, "bbox_norm", ()))
                        break

    passed = (not raw_match) if spec.negate else raw_match
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    neg_lbl = "not " if spec.negate else ""
    msg_prefix = f"[{spec.message}] " if spec.message else ""
    if passed:
        reason = f"{msg_prefix}assert_screen({neg_lbl}{spec.condition}={spec.value!r}) passed in {elapsed_ms:.1f} ms"
    else:
        reason = (
            f"{msg_prefix}assert_screen({neg_lbl}{spec.condition}={spec.value!r}) FAILED "
            f"in {elapsed_ms:.1f} ms; observed={observed}"
        )
    return AssertScreenOutcome(
        passed=passed,
        condition=spec.condition,
        value=spec.value,
        negate=spec.negate,
        elapsed_ms=elapsed_ms,
        reason=reason,
        observed=observed,
        last_uia=last_uia,
    )

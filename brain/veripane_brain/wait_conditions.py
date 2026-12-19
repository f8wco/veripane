"""Conditional smart-wait primitives (`kind: "wait_until"`) for `desktop_perform_actions`.

Replaces brittle fixed sleeps (`{"kind": "wait", "ms": 2000}`) with deterministic polling
against live Windows UIA / foreground window / screen-change / screen-stability predicates
while checking hardware `EMERGENCY_STOP` on every poll tick.
"""

from __future__ import annotations

import asyncio
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import numpy as np

from veripane_brain.image_codec import decode_image_base64_rgb, decode_image_bgra, decode_image_rgb
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo
from veripane_brain.verifier import _decode_fast_3ch, _decode_fast_native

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

_WAIT_ALLOWED_KEYS = frozenset(
    {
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
)
_ASSERT_ALLOWED_KEYS = frozenset({"kind", "condition", "value", "match_mode", "negate", "message"})
_U32_RGB_MASK = np.uint32(0x00FFFFFF)
_WC_SCRATCH_PX = 65536
_WC_TLS = threading.local()


def _get_wc_scratch(n_px: int) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    bufs = getattr(_WC_TLS, "bufs", None)
    if bufs is None or bufs[0].size < n_px:
        cap = max(_WC_SCRATCH_PX, n_px)
        bufs = (
            np.empty(cap, dtype=np.uint32),
            np.empty(cap, dtype=np.uint32),
            np.empty(cap * 4, dtype=np.uint8),
            np.empty(cap * 4, dtype=np.uint8),
            np.empty(cap * 4, dtype=np.bool_),
        )
        _WC_TLS.bufs = bufs
    return bufs
_SAFE_ASCII_PROBE_RANK: dict[str, int] = {
    ch: rank for rank, ch in enumerate("zqxjvbpfgwymucldrhsnoate")
}


def _pick_wait_probe(compact_lower: str) -> tuple[str, str]:
    """Mathematically lossless zero-allocation prefilter probe `(p_lo, p_hi)` for `compact_lower`.

    Only 'i' (from U+0130 'İ') and 'k' (from U+212A 'K') can arise from `.lower()` of non-ASCII chars;
    all other 24 ASCII letters satisfy `(c in s.lower()) <=> (c in s or c.upper() in s)` and all CJK
    ideographs / ASCII non-letters are strictly `.lower()`-invariant.
    """
    if not compact_lower:
        return ("", "")
    inv_char = ""
    best_letter = ""
    best_rank = 999
    for ch in compact_lower:
        o = ord(ch)
        if ("\u4e00" <= ch <= "\u9fff") or (o < 128 and not (97 <= o <= 122)):
            inv_char = ch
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


_OBJ_NEW = object.__new__
_WU_S0 = WaitUntilSpec.condition.__set__
_WU_S1 = WaitUntilSpec.value.__set__
_WU_S2 = WaitUntilSpec.match_mode.__set__
_WU_S3 = WaitUntilSpec.timeout_ms.__set__
_WU_S4 = WaitUntilSpec.poll_ms.__set__
_WU_S5 = WaitUntilSpec.stable_ms.__set__
_WU_S6 = WaitUntilSpec.min_change_ratio.__set__
_WU_S7 = WaitUntilSpec.max_change_ratio.__set__
_WU_S8 = WaitUntilSpec.negate.__set__
_WU_S9 = WaitUntilSpec.compiled_regex.__set__


def _new_wait_until_spec(
    condition: str,
    value: str = "",
    match_mode: str = "contains",
    timeout_ms: int = 5000,
    poll_ms: int = 60,
    stable_ms: int = 250,
    min_change_ratio: float = 0.005,
    max_change_ratio: float = 0.003,
    negate: bool = False,
    compiled_regex: re.Pattern[str] | None = None,
) -> WaitUntilSpec:
    obj = _OBJ_NEW(WaitUntilSpec)
    _WU_S0(obj, condition)
    _WU_S1(obj, value)
    _WU_S2(obj, match_mode)
    _WU_S3(obj, timeout_ms)
    _WU_S4(obj, poll_ms)
    _WU_S5(obj, stable_ms)
    _WU_S6(obj, min_change_ratio)
    _WU_S7(obj, max_change_ratio)
    _WU_S8(obj, negate)
    _WU_S9(obj, compiled_regex)
    return obj


@dataclass(slots=True)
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


_WAIT_VALUE_REQUIRED_CONDS = frozenset({"window_title", "process_name", "uia_text", "ocr_text"})


def _check_wait_int(raw: dict[str, Any], index: int, name: str, default: int, lo: int, hi: int) -> int:
    v = raw.get(name, default)
    if type(v) is int:
        if lo <= v <= hi:
            return v
    elif isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi:
        return int(v)
    raise ValueError(
        f"Validation failed at 'actions[{index}].{name}': must be integer in [{lo}, {hi}], got {v!r}"
    )


def _check_wait_float(raw: dict[str, Any], index: int, name: str, default: float, lo: float, hi: float) -> float:
    v = raw.get(name, default)
    vt = type(v)
    if vt is float or vt is int:
        fv = float(v)
        if lo <= fv <= hi:
            return fv
    elif isinstance(v, (int, float)) and not isinstance(v, bool):
        fv = float(v)
        if lo <= fv <= hi:
            return fv
    raise ValueError(
        f"Validation failed at 'actions[{index}].{name}': must be number in [{lo}, {hi}], got {v!r}"
    )


def parse_wait_until_spec(raw: dict[str, Any], *, index: int = 0) -> WaitUntilSpec:
    """Strictly validates a `wait_until` action dict before any batch step runs."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _WAIT_ALLOWED_KEYS):
        extra = sorted(raw.keys() - _WAIT_ALLOWED_KEYS)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    cond = raw.get("condition")
    if type(cond) is not str or cond not in VALID_WAIT_CONDITIONS:
        if not isinstance(cond, str) or cond not in VALID_WAIT_CONDITIONS:
            raise ValueError(
                f"Validation failed at 'actions[{index}].condition': must be one of {sorted(VALID_WAIT_CONDITIONS)}, got {cond!r}"
            )

    value = raw.get("value", "")
    if value is None:
        value = ""
    elif type(value) is not str and not isinstance(value, str):
        raise ValueError(f"Validation failed at 'actions[{index}].value': must be a string")
    if cond in _WAIT_VALUE_REQUIRED_CONDS and not value.strip():
        raise ValueError(
            f"Validation failed at 'actions[{index}].value': non-empty string required for condition='{cond}'"
        )

    nkeys = len(raw)
    if (nkeys == 3 and "kind" in raw and "value" in raw) or (nkeys == 2 and "kind" in raw and cond not in _WAIT_VALUE_REQUIRED_CONDS):
        return _new_wait_until_spec(cond, value)

    match_mode = raw.get("match_mode", "contains")
    if type(match_mode) is not str or match_mode not in VALID_MATCH_MODES:
        if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}, got {match_mode!r}"
            )

    compiled_re: re.Pattern[str] | None = None
    if match_mode == "regex" and value:
        try:
            compiled_re = re.compile(value, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].value': invalid regex ({exc})") from exc

    timeout_ms = _check_wait_int(raw, index, "timeout_ms", 5000, 100, 30000) if "timeout_ms" in raw else 5000
    poll_ms = _check_wait_int(raw, index, "poll_ms", 60, 30, 500) if "poll_ms" in raw else 60
    stable_ms = _check_wait_int(raw, index, "stable_ms", 250, 50, 5000) if "stable_ms" in raw else 250
    min_change_ratio = (
        _check_wait_float(raw, index, "min_change_ratio", 0.005, 0.0005, 1.0)
        if "min_change_ratio" in raw
        else 0.005
    )
    max_change_ratio = (
        _check_wait_float(raw, index, "max_change_ratio", 0.003, 0.0, 1.0)
        if "max_change_ratio" in raw
        else 0.003
    )

    negate = raw.get("negate", False)
    if type(negate) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].negate': must be boolean")

    return _new_wait_until_spec(
        cond,
        value,
        match_mode,
        timeout_ms,
        poll_ms,
        stable_ms,
        min_change_ratio,
        max_change_ratio,
        negate,
        compiled_re,
    )


def _text_matches(candidate: str, spec: WaitUntilSpec) -> bool:
    cand = candidate or ""
    if spec.match_mode == "regex":
        if spec.compiled_regex is None:
            return False
        return bool(spec.compiled_regex.search(cand))
    low_c = cand.strip().lower()
    if not low_c:
        return False
    low_v = spec.value.strip().lower()
    if spec.match_mode == "exact":
        if low_c == low_v:
            return True
        if " " in low_c or " " in low_v or "\t" in low_c or "\t" in low_v:
            ct = low_v.replace(" ", "") if ("\t" not in low_v and "\n" not in low_v) else "".join(low_v.split())
            if len(ct) >= 2 and len(low_c) >= len(ct):
                cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                return cc == ct
        return False
    if low_v in low_c:
        return True
    if " " in low_c or " " in low_v or "\t" in low_c or "\t" in low_v:
        ct = low_v.replace(" ", "") if ("\t" not in low_v and "\n" not in low_v) else "".join(low_v.split())
        if len(ct) >= 4 and len(low_c) >= len(ct):
            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
            return ct in cc
    return False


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
    if not elements:
        return None
    mode = spec.match_mode
    if mode == "regex":
        rx = spec.compiled_regex
        if rx is None:
            return None
        _search = rx.search
        for el in elements:
            if el.name and _search(el.name):
                return el.name
            if el.automation_id and _search(el.automation_id):
                return el.automation_id
        return None

    low_v = spec.value.strip().lower()
    low_v_len = len(low_v)
    ct = low_v.replace(" ", "") if ("\t" not in low_v and "\n" not in low_v and "\r" not in low_v) else "".join(low_v.split())
    ct_len = len(ct)
    has_space_v = ct != low_v
    p_lo, p_hi = _pick_wait_probe(ct) if ct_len else ("", "")

    if mode == "contains":
        do_compact = ct_len >= 4
        min_len = ct_len if do_compact else low_v_len
        if p_lo and not p_hi:
            for el in elements:
                nm = el.name
                if nm and p_lo in nm and len(nm) >= min_len:
                    low_c = nm.strip().lower()
                    if low_c:
                        if low_v in low_c:
                            return nm
                        if do_compact and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                            if ct in cc:
                                return nm
                aid = el.automation_id
                if aid and p_lo in aid and len(aid) >= min_len:
                    low_a = aid.strip().lower()
                    if low_a:
                        if low_v in low_a:
                            return aid
                        if do_compact and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                return aid
            return None
        if p_lo:
            for el in elements:
                nm = el.name
                if nm and (p_lo in nm or p_hi in nm) and len(nm) >= min_len:
                    low_c = nm.strip().lower()
                    if low_c:
                        if low_v in low_c:
                            return nm
                        if do_compact and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                            cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                            if ct in cc:
                                return nm
                aid = el.automation_id
                if aid and (p_lo in aid or p_hi in aid) and len(aid) >= min_len:
                    low_a = aid.strip().lower()
                    if low_a:
                        if low_v in low_a:
                            return aid
                        if do_compact and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                            ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                            if ct in ca:
                                return aid
            return None
        for el in elements:
            nm = el.name
            if nm:
                low_c = nm.strip().lower()
                if low_c:
                    if low_v in low_c:
                        return nm
                    if do_compact and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                        cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                        if ct in cc:
                            return nm
            aid = el.automation_id
            if aid:
                low_a = aid.strip().lower()
                if low_a:
                    if low_v in low_a:
                        return aid
                    if do_compact and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                        ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                        if ct in ca:
                            return aid
        return None

    # mode == "exact"
    do_compact_ex = ct_len >= 2
    min_len_ex = ct_len if do_compact_ex else low_v_len
    if p_lo and not p_hi:
        for el in elements:
            nm = el.name
            if nm and p_lo in nm and len(nm) >= min_len_ex:
                low_c = nm.strip().lower()
                if low_c == low_v:
                    return nm
                if do_compact_ex and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                    if cc == ct:
                        return nm
            aid = el.automation_id
            if aid and p_lo in aid and len(aid) >= min_len_ex:
                low_a = aid.strip().lower()
                if low_a == low_v:
                    return aid
                if do_compact_ex and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                    ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                    if ca == ct:
                        return aid
        return None
    if p_lo:
        for el in elements:
            nm = el.name
            if nm and (p_lo in nm or p_hi in nm) and len(nm) >= min_len_ex:
                low_c = nm.strip().lower()
                if low_c == low_v:
                    return nm
                if do_compact_ex and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                    cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                    if cc == ct:
                        return nm
            aid = el.automation_id
            if aid and (p_lo in aid or p_hi in aid) and len(aid) >= min_len_ex:
                low_a = aid.strip().lower()
                if low_a == low_v:
                    return aid
                if do_compact_ex and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                    ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                    if ca == ct:
                        return aid
        return None
    for el in elements:
        nm = el.name
        if nm:
            low_c = nm.strip().lower()
            if low_c == low_v:
                return nm
            if do_compact_ex and len(low_c) >= ct_len and (has_space_v or " " in low_c):
                cc = low_c.replace(" ", "") if ("\t" not in low_c and "\n" not in low_c) else "".join(low_c.split())
                if cc == ct:
                    return nm
        aid = el.automation_id
        if aid:
            low_a = aid.strip().lower()
            if low_a == low_v:
                return aid
            if do_compact_ex and len(low_a) >= ct_len and (has_space_v or " " in low_a):
                ca = low_a.replace(" ", "") if ("\t" not in low_a and "\n" not in low_a) else "".join(low_a.split())
                if ca == ct:
                    return aid
    return None


def _diff_ratio_3ch(arr_a: np.ndarray, arr_b: np.ndarray, *, stride: int = 4, channel_tol: int = 12) -> float:
    if arr_a.shape != arr_b.shape or arr_a.size == 0:
        return 1.0
    if (
        arr_a.ndim == 3
        and arr_a.shape[2] == 4
        and arr_a.strides[2] == 1
        and arr_a.strides[1] == 4
        and arr_b.strides[2] == 1
        and arr_b.strides[1] == 4
        and (arr_a.ctypes.data & 3) == 0
        and (arr_b.ctypes.data & 3) == 0
    ):
        # Single-instruction uint32 SIMD inequality + L2-cache-resident TLS scratch AVX2 uint8 diff!
        au = arr_a.view(np.uint32)[::stride, ::stride, 0]
        bu = arr_b.view(np.uint32)[::stride, ::stride, 0]
        total = max(1, au.size)
        sh, sw = au.shape
        t_au, t_bu, t_hi, t_lo, t_gt = _get_wc_scratch(total)
        # Exact 3-point density hint (zero approximation: both branches compute exact diff over all pixels!)
        q1h, q2h, q3h = sh >> 2, sh >> 1, (sh * 3) >> 2
        q1w, q2w, q3w = sw >> 2, sw >> 1, (sw * 3) >> 2
        dense_hint = (
            (au[q2h, q2w] != bu[q2h, q2w])
            and ((au[q1h, q1w] != bu[q1h, q1w]) or (au[q3h, q3w] != bu[q3h, q3w]))
        )
        if dense_hint:
            au_c = t_au[:total].reshape(sh, sw)
            bu_c = t_bu[:total].reshape(sh, sw)
            np.copyto(au_c, au)
            np.copyto(bu_c, bu)
            m = total * 4
            av = au_c.view(np.uint8).ravel()
            bv = bu_c.view(np.uint8).ravel()
        else:
            neq = au != bu
            neq_cnt = int(np.count_nonzero(neq))
            if neq_cnt == 0:
                return 0.0
            if neq_cnt < (total // 3):
                av = au[neq].view(np.uint8)
                bv = bu[neq].view(np.uint8)
                m = av.size
            else:
                au_c = t_au[:total].reshape(sh, sw)
                bu_c = t_bu[:total].reshape(sh, sw)
                np.copyto(au_c, au)
                np.copyto(bu_c, bu)
                m = total * 4
                av = au_c.view(np.uint8).ravel()
                bv = bu_c.view(np.uint8).ravel()
        hi = t_hi[:m]
        lo = t_lo[:m]
        gt = t_gt[:m]
        np.maximum(av, bv, out=hi)
        np.minimum(av, bv, out=lo)
        hi -= lo
        np.greater(hi, channel_tol, out=gt)
        gt32 = gt.view(np.uint32)
        gt32 &= _U32_RGB_MASK
        return float(np.count_nonzero(gt32) / total)

    sub_a = arr_a[::stride, ::stride, :3]
    sub_b = arr_b[::stride, ::stride, :3]
    mh, mw = sub_a.shape[0] >> 1, sub_a.shape[1] >> 1
    if (
        sub_a[mh, mw, 0] == sub_b[mh, mw, 0]
        and sub_a[0, 0, 0] == sub_b[0, 0, 0]
        and np.array_equal(sub_a, sub_b)
    ):
        return 0.0
    a_c = np.ascontiguousarray(sub_a)
    b_c = np.ascontiguousarray(sub_b)
    hi = np.maximum(a_c, b_c)
    hi -= np.minimum(a_c, b_c)
    dm = hi > channel_tol
    return float(
        np.count_nonzero(dm[:, :, 0] | dm[:, :, 1] | dm[:, :, 2])
        / max(1, dm.shape[0] * dm.shape[1])
    )


def compute_frame_diff_ratio_b64(
    b64_a: str,
    b64_b: str,
    *,
    stride: int = 4,
    channel_tol: int = 12,
    _arr_a: np.ndarray | None = None,
    _arr_b: np.ndarray | None = None,
) -> float:
    """Fast zero-swizzle pure-uint8/uint32 sampled pixel change ratio between two base64 frames (0.0 .. 1.0)."""
    if b64_a == b64_b:
        return 0.0
    arr_a = _arr_a if _arr_a is not None else _decode_fast_native(b64_a)
    arr_b = _arr_b if _arr_b is not None else _decode_fast_native(b64_b)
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
                        baseline_arr = await asyncio.to_thread(_decode_fast_native, baseline_b64)
                    cur_arr = await asyncio.to_thread(_decode_fast_native, cur_b64)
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
                        prev_arr = await asyncio.to_thread(_decode_fast_native, prev_b64)
                    cur_arr_s = await asyncio.to_thread(_decode_fast_native, cur_b64)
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


@dataclass(frozen=True, slots=True)
class AssertScreenSpec:
    condition: str  # "window_title" | "process_name" | "uia_text" | "ocr_text" | "window_open"
    value: str
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    negate: bool = False
    message: str = ""
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_AS_S0 = AssertScreenSpec.condition.__set__
_AS_S1 = AssertScreenSpec.value.__set__
_AS_S2 = AssertScreenSpec.match_mode.__set__
_AS_S3 = AssertScreenSpec.negate.__set__
_AS_S4 = AssertScreenSpec.message.__set__
_AS_S5 = AssertScreenSpec.compiled_regex.__set__


def _new_assert_screen_spec(
    condition: str,
    value: str,
    match_mode: str = "contains",
    negate: bool = False,
    message: str = "",
    compiled_regex: re.Pattern[str] | None = None,
) -> AssertScreenSpec:
    obj = _OBJ_NEW(AssertScreenSpec)
    _AS_S0(obj, condition)
    _AS_S1(obj, value)
    _AS_S2(obj, match_mode)
    _AS_S3(obj, negate)
    _AS_S4(obj, message)
    _AS_S5(obj, compiled_regex)
    return obj


@dataclass(slots=True)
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
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _ASSERT_ALLOWED_KEYS):
        extra = sorted(raw.keys() - _ASSERT_ALLOWED_KEYS)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    cond = raw.get("condition")
    if type(cond) is not str or cond not in VALID_ASSERT_CONDITIONS:
        if not isinstance(cond, str) or cond not in VALID_ASSERT_CONDITIONS:
            raise ValueError(
                f"Validation failed at 'actions[{index}].condition': must be one of {sorted(VALID_ASSERT_CONDITIONS)}, got {cond!r}"
            )

    value = raw.get("value")
    if type(value) is not str and not isinstance(value, str):
        raise ValueError(f"Validation failed at 'actions[{index}].value': non-empty string required")
    value_s = value.strip()
    if not value_s:
        raise ValueError(f"Validation failed at 'actions[{index}].value': non-empty string required")

    if len(raw) == 3 and "kind" in raw:
        return _new_assert_screen_spec(cond, value_s)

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

    negate = raw.get("negate", False)
    if type(negate) is not bool:
        raise ValueError(f"Validation failed at 'actions[{index}].negate': must be boolean")

    msg = raw.get("message", "")
    if msg is None:
        msg = ""
    elif type(msg) is not str and not isinstance(msg, str):
        raise ValueError(f"Validation failed at 'actions[{index}].message': must be string")

    return _new_assert_screen_spec(
        cond,
        value_s,
        match_mode,
        negate,
        msg.strip() if msg else "",
        compiled_re,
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

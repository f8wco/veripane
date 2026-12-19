"""23rd Zero-Coordinate Semantic Primitive: `read_control_state` (Live UIA Multi-Pattern Control Inspector).

Zero-screenshot, read-only control state inspection that works EVEN in `read_only_mode`!
Queries any named or typed Windows control across all 5 native COM UIA patterns in a single call:
- Core properties: `is_enabled`, `is_offscreen`, `bbox_norm`, `center_norm`, `control_type`, `automation_id`
- `ValuePattern` (`10002`): `value`, `is_read_only`
- `RangeValuePattern` (`10003`): `range_value`, `range_min`, `range_max`
- `ExpandCollapsePattern` (`10005`): `expand_state` (`collapsed` / `expanded` / `partially_expanded` / `leaf`)
- `SelectionItemPattern` (`10010`): `is_selected`
- `TogglePattern` (`10015`): `toggle_state` (`on` / `off` / `indeterminate`)

Supports optional inline state assertions (`expect_enabled`, `expect_toggle`, `expect_selected`,
`expect_expand_state`, `expect_value_contains`, `expect_range_min`, `expect_range_max`) so AI
agents can branch conditionally or assert post-action state with zero screenshots and zero guesses!

Privacy & safety invariants:
- Immediate `EMERGENCY_STOP` abort.
- Tier-3 sensitive windows (password managers, UAC, banking, CAPTCHAs) are hard-denied & redacted.
- `PasswordBox` / password-labeled controls and high-confidence secrets in `value` are strictly
  masked to `"[REDACTED]"`.
"""

from __future__ import annotations

import asyncio
import bisect
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, UiaElementInfo
from veripane_brain.text_grounding import VALID_MATCH_MODES

_VALID_TOGGLE_EXPECT = frozenset({"on", "off", "indeterminate"})
_VALID_EXPAND_EXPECT = frozenset({"collapsed", "expanded", "partially_expanded", "leaf"})
_CS_SAFE_PROBE_RANK: dict[str, int] = {
    ch: rank for rank, ch in enumerate("zqxjvbpfgwymucldrhsnoate")
}


def _pick_cs_probes(needle_low: str) -> tuple[str, str, str, str]:
    """Selects up to two lossless zero-allocation prefilter probes `(p1_lo, p1_hi, p2_lo, p2_hi)`.

    Using two distinct rare probes prevents single-character collisions (e.g. `'m'` hitting `'Item'`)
    from forcing `.strip().lower()` allocations across all UIA elements.
    """
    if not needle_low:
        return ("", "", "", "")
    inv1 = ""
    inv2 = ""
    b1 = ""
    r1 = 999
    b2 = ""
    r2 = 999
    for ch in needle_low:
        o = ord(ch)
        if ("\u4e00" <= ch <= "\u9fff") or (32 < o < 128 and not (97 <= o <= 122)):
            if ch != inv1:
                inv2 = inv1
                inv1 = ch
        else:
            r = _CS_SAFE_PROBE_RANK.get(ch)
            if r is not None and ch != b1 and ch != b2:
                if r < r1:
                    b2, r2 = b1, r1
                    b1, r1 = ch, r
                elif r < r2:
                    b2, r2 = ch, r
    p1_lo = inv1 or b1
    p1_hi = "" if inv1 else (b1.upper() if b1 else "")
    p2_lo = inv2 or (b1 if (inv1 and b1) else b2)
    p2_hi = "" if inv2 else (p2_lo.upper() if p2_lo else "")
    return (p1_lo, p1_hi, p2_lo, p2_hi)


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class ReadControlStateSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    require_match: bool = True
    expect_enabled: bool | None = None
    expect_toggle: str | None = None
    expect_selected: bool | None = None
    expect_expand_state: str | None = None
    expect_value_contains: str | None = None
    expect_range_min: float | None = None
    expect_range_max: float | None = None
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_RCS_S0 = ReadControlStateSpec.target.__set__
_RCS_S1 = ReadControlStateSpec.control_type.__set__
_RCS_S2 = ReadControlStateSpec.automation_id.__set__
_RCS_S3 = ReadControlStateSpec.match_mode.__set__
_RCS_S4 = ReadControlStateSpec.index.__set__
_RCS_S5 = ReadControlStateSpec.require_match.__set__
_RCS_S6 = ReadControlStateSpec.expect_enabled.__set__
_RCS_S7 = ReadControlStateSpec.expect_toggle.__set__
_RCS_S8 = ReadControlStateSpec.expect_selected.__set__
_RCS_S9 = ReadControlStateSpec.expect_expand_state.__set__
_RCS_S10 = ReadControlStateSpec.expect_value_contains.__set__
_RCS_S11 = ReadControlStateSpec.expect_range_min.__set__
_RCS_S12 = ReadControlStateSpec.expect_range_max.__set__
_RCS_S13 = ReadControlStateSpec.compiled_regex.__set__


def _new_read_control_state_spec(
    target: str,
    control_type: str,
    automation_id: str,
    match_mode: str,
    index: int,
    require_match: bool,
    expect_enabled: bool | None,
    expect_toggle: str | None,
    expect_selected: bool | None,
    expect_expand_state: str | None,
    expect_value_contains: str | None,
    expect_range_min: float | None,
    expect_range_max: float | None,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadControlStateSpec,
    _s0: Any = _RCS_S0,
    _s1: Any = _RCS_S1,
    _s2: Any = _RCS_S2,
    _s3: Any = _RCS_S3,
    _s4: Any = _RCS_S4,
    _s5: Any = _RCS_S5,
    _s6: Any = _RCS_S6,
    _s7: Any = _RCS_S7,
    _s8: Any = _RCS_S8,
    _s9: Any = _RCS_S9,
    _s10: Any = _RCS_S10,
    _s11: Any = _RCS_S11,
    _s12: Any = _RCS_S12,
    _s13: Any = _RCS_S13,
) -> ReadControlStateSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, control_type)
    _s2(obj, automation_id)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, require_match)
    _s6(obj, expect_enabled)
    _s7(obj, expect_toggle)
    _s8(obj, expect_selected)
    _s9(obj, expect_expand_state)
    _s10(obj, expect_value_contains)
    _s11(obj, expect_range_min)
    _s12(obj, expect_range_max)
    _s13(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ReadControlStateOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    control_state: dict[str, Any] = field(default_factory=dict)
    assertion_failures: list[str] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "control_state": self.control_state,
            "assertion_failures": self.assertion_failures,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_CONTROL_STATE_ALLOWED = frozenset(
    (
        "kind",
        "target",
        "control_type",
        "automation_id",
        "match_mode",
        "index",
        "require_match",
        "expect_enabled",
        "expect_toggle",
        "expect_selected",
        "expect_expand_state",
        "expect_value_contains",
        "expect_range_min",
        "expect_range_max",
    )
)


def parse_read_control_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadControlStateSpec:
    """Strictly validates a `read_control_state` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_CONTROL_STATE_ALLOWED):
        extra = sorted(raw.keys() - _READ_CONTROL_STATE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = ""
    if "target" in raw:
        v = raw["target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                target = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    control_type = ""
    if "control_type" in raw:
        v = raw["control_type"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                control_type = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].control_type': string required")

    automation_id = ""
    if "automation_id" in raw:
        v = raw["automation_id"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                automation_id = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].automation_id': string required")

    if not target and not control_type and not automation_id:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': specify at least one of 'target', 'control_type', or 'automation_id'"
        )

    n_keys = len(raw)
    if (
        (n_keys == 2 and "kind" in raw)
        or (n_keys == 3 and "kind" in raw and ("target" in raw) + ("control_type" in raw) + ("automation_id" in raw) == 2)
    ):
        return _new_read_control_state_spec(
            target, control_type, automation_id, "contains", 0, True, None, None, None, None, None, None, None, None
        )

    match_mode = "contains"
    compiled_rx: re.Pattern[str] | None = None
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if (type(match_mode) is not str and not isinstance(match_mode, str)) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if match_mode == "regex":
            pattern_src = target or automation_id
            if pattern_src:
                try:
                    compiled_rx = re.compile(pattern_src, re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(f"Validation failed at 'actions[{index}]': invalid regex ({exc})") from exc

    idx_val = 0
    if "index" in raw:
        iv = raw["index"]
        if (type(iv) is not int and (isinstance(iv, bool) or not isinstance(iv, int))) or iv < 0 or iv > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_val = iv if type(iv) is int else int(iv)

    req_match = True
    if "require_match" in raw:
        req_match = raw["require_match"]
        if type(req_match) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_match': boolean required")

    exp_enabled: bool | None = None
    if "expect_enabled" in raw:
        v = raw["expect_enabled"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_enabled': boolean required")
            exp_enabled = v

    exp_toggle: str | None = None
    if "expect_toggle" in raw:
        v = raw["expect_toggle"]
        if v is not None:
            if (type(v) is not str and not isinstance(v, str)) or (et := v.strip().lower()) not in _VALID_TOGGLE_EXPECT:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_toggle': must be one of {sorted(_VALID_TOGGLE_EXPECT)}"
                )
            exp_toggle = et

    exp_selected: bool | None = None
    if "expect_selected" in raw:
        v = raw["expect_selected"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_selected': boolean required")
            exp_selected = v

    exp_expand: str | None = None
    if "expect_expand_state" in raw:
        v = raw["expect_expand_state"]
        if v is not None:
            if (type(v) is not str and not isinstance(v, str)) or (ee := v.strip().lower()) not in _VALID_EXPAND_EXPECT:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_expand_state': must be one of {sorted(_VALID_EXPAND_EXPECT)}"
                )
            exp_expand = ee

    exp_val_contains: str | None = None
    if "expect_value_contains" in raw:
        v = raw["expect_value_contains"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_value_contains': string required")
            exp_val_contains = v

    exp_rmin: float | None = None
    if "expect_range_min" in raw:
        v = raw["expect_range_min"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                exp_rmin = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_range_min': number required")
            else:
                exp_rmin = float(v)

    exp_rmax: float | None = None
    if "expect_range_max" in raw:
        v = raw["expect_range_max"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                exp_rmax = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_range_max': number required")
            else:
                exp_rmax = float(v)

    if exp_rmin is not None and exp_rmax is not None and exp_rmin > exp_rmax:
        raise ValueError(f"Validation failed at 'actions[{index}]': expect_range_min cannot exceed expect_range_max")

    return _new_read_control_state_spec(
        target,
        control_type,
        automation_id,
        match_mode,
        idx_val,
        req_match,
        exp_enabled,
        exp_toggle,
        exp_selected,
        exp_expand,
        exp_val_contains,
        exp_rmin,
        exp_rmax,
        compiled_rx,
    )


def _match_snapshot_elements(
    elements: list[UiaElementInfo],
    spec: ReadControlStateSpec,
) -> dict[str, Any] | None:
    """Fallback control-state extraction from cached `UiaSnapshotEvent.elements`."""
    if not elements:
        return None

    mode = spec.match_mode
    rx = spec.compiled_regex
    ct_raw = spec.control_type
    ct_low = ct_raw.lower() if ct_raw else ""
    aid_needle = spec.automation_id
    aid_low = aid_needle.lower() if aid_needle else ""
    tgt_needle = spec.target
    tgt_low = tgt_needle.lower() if tgt_needle else ""

    matched: list[UiaElementInfo] = []
    if mode == "contains" and not aid_needle and tgt_low:
        p1_lo, p1_hi, p2_lo, p2_hi = _pick_cs_probes(tgt_low)
        min_len = len(tgt_low)
        if p1_lo and not p1_hi and not p2_lo:
            for el in elements:
                if ct_low:
                    ect = el.control_type
                    if ect != ct_raw and (not ect or ect.lower() != ct_low):
                        continue
                nm = el.name
                hit = bool(nm and p1_lo in nm and len(nm) >= min_len and tgt_low in nm.strip().lower())
                if not hit:
                    aid = el.automation_id
                    hit = bool(aid and p1_lo in aid and len(aid) >= min_len and tgt_low in aid.strip().lower())
                if hit:
                    matched.append(el)
        elif p1_lo and not p1_hi and p2_lo and not p2_hi:
            for el in elements:
                if ct_low:
                    ect = el.control_type
                    if ect != ct_raw and (not ect or ect.lower() != ct_low):
                        continue
                nm = el.name
                hit = bool(
                    nm and p1_lo in nm and p2_lo in nm and len(nm) >= min_len and tgt_low in nm.strip().lower()
                )
                if not hit:
                    aid = el.automation_id
                    hit = bool(
                        aid and p1_lo in aid and p2_lo in aid and len(aid) >= min_len and tgt_low in aid.strip().lower()
                    )
                if hit:
                    matched.append(el)
        elif p1_lo and p2_lo:
            for el in elements:
                if ct_low:
                    ect = el.control_type
                    if ect != ct_raw and (not ect or ect.lower() != ct_low):
                        continue
                nm = el.name
                hit = bool(
                    nm
                    and (p1_lo in nm or (p1_hi and p1_hi in nm))
                    and (p2_lo in nm or (p2_hi and p2_hi in nm))
                    and len(nm) >= min_len
                    and tgt_low in nm.strip().lower()
                )
                if not hit:
                    aid = el.automation_id
                    hit = bool(
                        aid
                        and (p1_lo in aid or (p1_hi and p1_hi in aid))
                        and (p2_lo in aid or (p2_hi and p2_hi in aid))
                        and len(aid) >= min_len
                        and tgt_low in aid.strip().lower()
                    )
                if hit:
                    matched.append(el)
        elif p1_lo:
            for el in elements:
                if ct_low:
                    ect = el.control_type
                    if ect != ct_raw and (not ect or ect.lower() != ct_low):
                        continue
                nm = el.name
                hit = bool(
                    nm and (p1_lo in nm or p1_hi in nm) and len(nm) >= min_len and tgt_low in nm.strip().lower()
                )
                if not hit:
                    aid = el.automation_id
                    hit = bool(
                        aid and (p1_lo in aid or p1_hi in aid) and len(aid) >= min_len and tgt_low in aid.strip().lower()
                    )
                if hit:
                    matched.append(el)
        else:
            for el in elements:
                if ct_low:
                    ect = el.control_type
                    if ect != ct_raw and (not ect or ect.lower() != ct_low):
                        continue
                nm = el.name
                hit = bool(nm and tgt_low in nm.strip().lower())
                if not hit:
                    aid = el.automation_id
                    hit = bool(aid and tgt_low in aid.strip().lower())
                if hit:
                    matched.append(el)
    elif mode == "exact" and not aid_needle and tgt_low:
        p1_lo, p1_hi, p2_lo, p2_hi = _pick_cs_probes(tgt_low)
        min_len = len(tgt_low)
        for el in elements:
            if ct_low:
                ect = el.control_type
                if ect != ct_raw and (not ect or ect.lower() != ct_low):
                    continue
            nm = el.name
            hit = False
            if (
                nm
                and (not p1_lo or (p1_lo in nm or (p1_hi and p1_hi in nm)))
                and (not p2_lo or (p2_lo in nm or (p2_hi and p2_hi in nm)))
                and (not p1_lo or len(nm) >= min_len)
            ):
                hit = nm.strip().lower() == tgt_low
            if not hit:
                aid = el.automation_id
                if (
                    aid
                    and (not p1_lo or (p1_lo in aid or (p1_hi and p1_hi in aid)))
                    and (not p2_lo or (p2_lo in aid or (p2_hi and p2_hi in aid)))
                    and (not p1_lo or len(aid) >= min_len)
                ):
                    hit = aid.strip().lower() == tgt_low
            if hit:
                matched.append(el)
    else:
        for el in elements:
            if ct_low:
                ect = el.control_type
                if ect != ct_raw and (not ect or ect.lower() != ct_low):
                    continue
            if aid_needle:
                aid_c = (el.automation_id or "").strip()
                if not aid_c:
                    continue
                if mode == "regex":
                    if rx is None or rx.search(aid_c) is None:
                        continue
                elif mode == "exact":
                    if aid_c.lower() != aid_low:
                        continue
                else:
                    if aid_low not in aid_c.lower():
                        continue
            if tgt_needle:
                nm_c = (el.name or "").strip()
                aid_c2 = (el.automation_id or "").strip()
                if mode == "regex":
                    ok_t = bool(
                        rx is not None
                        and ((nm_c and rx.search(nm_c) is not None) or (aid_c2 and rx.search(aid_c2) is not None))
                    )
                elif mode == "exact":
                    ok_t = (bool(nm_c) and nm_c.lower() == tgt_low) or (bool(aid_c2) and aid_c2.lower() == tgt_low)
                else:
                    ok_t = (bool(nm_c) and tgt_low in nm_c.lower()) or (bool(aid_c2) and tgt_low in aid_c2.lower())
                if not ok_t:
                    continue
            matched.append(el)

    if not matched or spec.index >= len(matched):
        return None

    el = matched[spec.index]
    x1, y1, x2, y2 = el.bbox_norm
    ect_final = el.control_type or ""
    is_pwd = ect_final == "PasswordBox" or (bool(ect_final) and ect_final[0] in "pP" and ect_final.lower() == "passwordbox")
    val = None if is_pwd else (el.value if el.value else None)
    return {
        "found": True,
        "source_used": "uia_snapshot",
        "matched_count": len(matched),
        "name": el.name,
        "control_type": el.control_type,
        "automation_id": el.automation_id,
        "bbox_norm": [int(x1), int(y1), int(x2), int(y2)],
        "center_norm": [(int(x1) + int(x2)) // 2, (int(y1) + int(y2)) // 2],
        "is_enabled": bool(el.is_enabled),
        "is_offscreen": False,
        "is_read_only": None,
        "value": val,
        "toggle_state": el.toggle_state,
        "is_selected": None,
        "expand_state": None,
        "range_value": None,
        "range_min": None,
        "range_max": None,
        "supported_patterns": [],
        "password_control_detected": is_pwd,
    }


def _default_native_inspect(hwnd: int, monitor: Any, spec: ReadControlStateSpec) -> dict[str, Any] | None:
    if hwnd <= 0 or monitor is None:
        return None
    try:
        from veripane_core_py.uia import inspect_com_uia_control_state

        return inspect_com_uia_control_state(
            hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
        )
    except Exception:
        return None


def _evaluate_assertions(state: dict[str, Any], spec: ReadControlStateSpec) -> list[str]:
    failures: list[str] = []
    if spec.expect_enabled is not None and bool(state.get("is_enabled")) != spec.expect_enabled:
        failures.append(f"is_enabled={state.get('is_enabled')!r}, expected {spec.expect_enabled!r}")
    if spec.expect_toggle is not None and state.get("toggle_state") != spec.expect_toggle:
        failures.append(f"toggle_state={state.get('toggle_state')!r}, expected {spec.expect_toggle!r}")
    if spec.expect_selected is not None and state.get("is_selected") != spec.expect_selected:
        failures.append(f"is_selected={state.get('is_selected')!r}, expected {spec.expect_selected!r}")
    if spec.expect_expand_state is not None and state.get("expand_state") != spec.expect_expand_state:
        failures.append(f"expand_state={state.get('expand_state')!r}, expected {spec.expect_expand_state!r}")
    if spec.expect_value_contains is not None:
        val_s = str(state.get("value") or "")
        if spec.expect_value_contains.lower() not in val_s.lower():
            failures.append(
                f"value={val_s[:80]!r} does not contain {spec.expect_value_contains!r}"
            )
    if spec.expect_range_min is not None:
        rv = state.get("range_value")
        if rv is None or float(rv) < spec.expect_range_min:
            failures.append(f"range_value={rv!r} < expect_range_min={spec.expect_range_min}")
    if spec.expect_range_max is not None:
        rv = state.get("range_value")
        if rv is None or float(rv) > spec.expect_range_max:
            failures.append(f"range_value={rv!r} > expect_range_max={spec.expect_range_max}")
    return failures


async def execute_read_control_state(
    spec: ReadControlStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_inspect_fn: Callable[[int, Any, ReadControlStateSpec], dict[str, Any] | None] | None = None,
) -> ReadControlStateOutcome:
    """Reads live UIA multi-pattern state of a control with Tier-3 privacy & secret redaction."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return ReadControlStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_control_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=120)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Tier-3 NEVER TOUCH privacy guard on foreground window (blocks password managers/UAC/banking/CAPTCHA!)
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=uia0.elements if uia0 is not None else None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadControlStateOutcome(
            ok=False,
            status="denied",
            found=False,
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_control_state blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    inspect_fn = native_inspect_fn if native_inspect_fn is not None else _default_native_inspect
    state: dict[str, Any] | None = None
    if fg_hwnd > 0 or native_inspect_fn is not None:
        state = await asyncio.to_thread(inspect_fn, fg_hwnd, mon_info, spec)
    if state is None and uia0 is not None and uia0.elements:
        state = _match_snapshot_elements(uia0.elements, spec)

    if state is None:
        elapsed = _ms()
        if not spec.require_match:
            return ReadControlStateOutcome(
                ok=True,
                status="not_found",
                found=False,
                reason=f"read_control_state: control not found (require_match=False) in {elapsed:.1f} ms",
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        return ReadControlStateOutcome(
            ok=False,
            status="not_found",
            found=False,
            error_code="control_not_found",
            reason=(
                f"read_control_state: no control matched target={spec.target!r}, "
                f"control_type={spec.control_type!r}, automation_id={spec.automation_id!r}"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    # Control-level password & secret redaction!
    redacted = False
    clean_state = dict(state)
    pwd_detected = bool(clean_state.pop("password_control_detected", False))
    ctrl_never = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=None,
        matched_uia=UiaElementInfo(
            name=str(clean_state.get("name") or ""),
            control_type=str(clean_state.get("control_type") or ""),
            automation_id=str(clean_state.get("automation_id") or ""),
            bbox_norm=tuple(clean_state.get("bbox_norm") or (0, 0, 0, 0)),  # type: ignore[arg-type]
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(clean_state.get("is_enabled", True)),
        ),
        target_text="",
        screen_uia=None,
    )
    if pwd_detected or (ctrl_never is not None and ctrl_never.verdict == GateVerdict.DENY):
        clean_state["value"] = "[REDACTED]"
        redacted = True
    elif isinstance(clean_state.get("value"), str) and contains_sensitive_secret(clean_state["value"]):
        clean_state["value"] = "[REDACTED]"
        redacted = True

    failures = _evaluate_assertions(clean_state, spec)
    elapsed = _ms()
    if failures:
        return ReadControlStateOutcome(
            ok=False,
            status="assertion_failed",
            found=True,
            control_state=clean_state,
            assertion_failures=failures,
            redacted=redacted,
            error_code="control_state_assertion_failed",
            reason=f"read_control_state assertion failed on '{clean_state.get('name') or clean_state.get('control_type')}': {'; '.join(failures)}",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    return ReadControlStateOutcome(
        ok=True,
        status="ok",
        found=True,
        control_state=clean_state,
        redacted=redacted,
        reason=(
            f"read_control_state inspected '{clean_state.get('name') or clean_state.get('control_type')}' "
            f"({clean_state.get('control_type')}, enabled={clean_state.get('is_enabled')}) "
            f"via {clean_state.get('source_used', 'com_uia_patterns')} in {elapsed:.1f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 31st Zero-Coordinate Primitive: `read_focused_control` (Read-Only COM UIA GetFocusedElement)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadFocusedControlSpec:
    include_value: bool = True
    require_focused: bool = True
    expect_control_type: str = ""
    expect_name_contains: str | None = None
    expect_automation_id: str = ""
    expect_value_contains: str | None = None


_RFC_S0 = ReadFocusedControlSpec.include_value.__set__
_RFC_S1 = ReadFocusedControlSpec.require_focused.__set__
_RFC_S2 = ReadFocusedControlSpec.expect_control_type.__set__
_RFC_S3 = ReadFocusedControlSpec.expect_name_contains.__set__
_RFC_S4 = ReadFocusedControlSpec.expect_automation_id.__set__
_RFC_S5 = ReadFocusedControlSpec.expect_value_contains.__set__


def _new_read_focused_control_spec(
    include_value: bool,
    require_focused: bool,
    expect_control_type: str,
    expect_name_contains: str | None,
    expect_automation_id: str,
    expect_value_contains: str | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadFocusedControlSpec,
    _s0: Any = _RFC_S0,
    _s1: Any = _RFC_S1,
    _s2: Any = _RFC_S2,
    _s3: Any = _RFC_S3,
    _s4: Any = _RFC_S4,
    _s5: Any = _RFC_S5,
) -> ReadFocusedControlSpec:
    obj = _new(_cls)
    _s0(obj, include_value)
    _s1(obj, require_focused)
    _s2(obj, expect_control_type)
    _s3(obj, expect_name_contains)
    _s4(obj, expect_automation_id)
    _s5(obj, expect_value_contains)
    return obj


@dataclass(slots=True)
class ReadFocusedControlOutcome:
    ok: bool
    status: str  # "ok" | "not_focused" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    focused_control: dict[str, Any] = field(default_factory=dict)
    foreground: dict[str, Any] = field(default_factory=dict)
    assertion_failures: list[str] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "focused_control": self.focused_control,
            "foreground": self.foreground,
            "assertion_failures": self.assertion_failures,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_FOCUSED_CONTROL_ALLOWED = frozenset(
    (
        "kind",
        "include_value",
        "require_focused",
        "expect_control_type",
        "expect_name_contains",
        "expect_automation_id",
        "expect_value_contains",
    )
)


def parse_read_focused_control_spec(raw: dict[str, Any], *, index: int = 0) -> ReadFocusedControlSpec:
    """Strictly validates a `read_focused_control` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_FOCUSED_CONTROL_ALLOWED):
        extra = sorted(raw.keys() - _READ_FOCUSED_CONTROL_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_focused_control_spec(True, True, "", None, "", None)

    inc_val = True
    if "include_value" in raw:
        inc_val = raw["include_value"]
        if type(inc_val) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_value': boolean required")

    req_f = True
    if "require_focused" in raw:
        req_f = raw["require_focused"]
        if type(req_f) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_focused': boolean required")

    exp_ct = ""
    if "expect_control_type" in raw:
        v = raw["expect_control_type"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp_ct = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_control_type': string required")

    exp_aid = ""
    if "expect_automation_id" in raw:
        v = raw["expect_automation_id"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp_aid = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_automation_id': string required")

    exp_name: str | None = None
    if "expect_name_contains" in raw:
        v = raw["expect_name_contains"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_name_contains': string required")
            exp_name = v

    exp_val: str | None = None
    if "expect_value_contains" in raw:
        v = raw["expect_value_contains"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_value_contains': string required")
            exp_val = v

    return _new_read_focused_control_spec(inc_val, req_f, exp_ct, exp_name, exp_aid, exp_val)


def _default_native_read_focused(monitor: Any, spec: ReadFocusedControlSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_com_uia_focused_control

        return read_com_uia_focused_control(monitor, include_value=spec.include_value)
    except Exception:
        return None


async def execute_read_focused_control(
    spec: ReadFocusedControlSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_focused_fn: Callable[[Any, ReadFocusedControlSpec], dict[str, Any] | None] | None = None,
) -> ReadFocusedControlOutcome:
    """Reads the currently keyboard-focused control via COM UIA `GetFocusedElement()` with strict Tier-3 redaction."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadFocusedControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_focused_control: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Strict Tier-3 NEVER TOUCH privacy guard on foreground window (blocks password managers/UAC/banking/HUD!)
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadFocusedControlOutcome(
            ok=False,
            status="denied",
            found=False,
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_focused_control blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": int(getattr(fg, "hwnd", 0) or 0),
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader_fn = native_focused_fn if native_focused_fn is not None else _default_native_read_focused
    state = await asyncio.to_thread(reader_fn, mon_info, spec)

    if state is None:
        elapsed = _ms()
        if not spec.require_focused:
            return ReadFocusedControlOutcome(
                ok=True,
                status="not_focused",
                found=False,
                foreground=fg_dict,
                reason=f"read_focused_control: no focused UIA control (require_focused=False) in {elapsed:.2f} ms",
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        return ReadFocusedControlOutcome(
            ok=False,
            status="not_focused",
            found=False,
            foreground=fg_dict,
            error_code="no_focused_control",
            reason=f"read_focused_control: GetFocusedElement() returned no element in {elapsed:.2f} ms",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    # Control-level Tier-3 PasswordBox & secret redaction!
    redacted = False
    clean_state = dict(state)
    pwd_detected = bool(clean_state.pop("password_control_detected", False))
    bbox_raw = clean_state.get("bbox_norm") or (0, 0, 0, 0)
    ctrl_never = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=None,
        matched_uia=UiaElementInfo(
            name=str(clean_state.get("name") or ""),
            control_type=str(clean_state.get("control_type") or ""),
            automation_id=str(clean_state.get("automation_id") or ""),
            bbox_norm=(int(bbox_raw[0]), int(bbox_raw[1]), int(bbox_raw[2]), int(bbox_raw[3]))
            if len(bbox_raw) == 4
            else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(clean_state.get("is_enabled", True)),
        ),
        target_text="",
        screen_uia=None,
    )
    if pwd_detected or (ctrl_never is not None and ctrl_never.verdict == GateVerdict.DENY):
        clean_state["value"] = "[REDACTED]"
        redacted = True
    elif isinstance(clean_state.get("value"), str) and contains_sensitive_secret(clean_state["value"]):
        clean_state["value"] = "[REDACTED]"
        redacted = True

    failures: list[str] = []
    if spec.expect_control_type:
        got_ct = str(clean_state.get("control_type") or "")
        if got_ct.lower() != spec.expect_control_type.lower():
            failures.append(f"control_type={got_ct!r}, expected {spec.expect_control_type!r}")
    if spec.expect_name_contains is not None:
        got_nm = str(clean_state.get("name") or "")
        if spec.expect_name_contains.lower() not in got_nm.lower():
            failures.append(f"name={got_nm!r} does not contain {spec.expect_name_contains!r}")
    if spec.expect_automation_id:
        got_aid = str(clean_state.get("automation_id") or "")
        if got_aid.lower() != spec.expect_automation_id.lower():
            failures.append(f"automation_id={got_aid!r}, expected {spec.expect_automation_id!r}")
    if spec.expect_value_contains is not None:
        got_val = str(clean_state.get("value") or "")
        if spec.expect_value_contains.lower() not in got_val.lower():
            failures.append(f"value={got_val[:80]!r} does not contain {spec.expect_value_contains!r}")

    elapsed = _ms()
    if failures:
        return ReadFocusedControlOutcome(
            ok=False,
            status="assertion_failed",
            found=True,
            focused_control=clean_state,
            foreground=fg_dict,
            assertion_failures=failures,
            redacted=redacted,
            error_code="focused_control_assertion_failed",
            reason=f"read_focused_control assertion failed: {'; '.join(failures)}",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    return ReadFocusedControlOutcome(
        ok=True,
        status="ok",
        found=True,
        focused_control=clean_state,
        foreground=fg_dict,
        redacted=redacted,
        reason=(
            f"read_focused_control: '{clean_state.get('name') or clean_state.get('control_type')}' "
            f"({clean_state.get('control_type')}, aid={clean_state.get('automation_id')!r}) "
            f"in {fg_dict.get('process_name', '') or 'desktop'} ({elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 33rd Zero-Coordinate Primitive: `read_text_selection` (Read-Only COM UIA TextPattern, Zero Clipboard)
# ---------------------------------------------------------------------------

VALID_TEXT_SELECTION_SCOPES = frozenset({"selection", "document", "both"})


@dataclass(frozen=True, slots=True)
class ReadTextSelectionSpec:
    scope: str = "selection"  # "selection" | "document" | "both"
    max_chars: int = 8000
    normalize_newlines: bool = True
    require_non_empty: bool = False
    expect_contains: str | None = None


_RTS_S0 = ReadTextSelectionSpec.scope.__set__
_RTS_S1 = ReadTextSelectionSpec.max_chars.__set__
_RTS_S2 = ReadTextSelectionSpec.normalize_newlines.__set__
_RTS_S3 = ReadTextSelectionSpec.require_non_empty.__set__
_RTS_S4 = ReadTextSelectionSpec.expect_contains.__set__


def _new_read_text_selection_spec(
    scope: str,
    max_chars: int,
    normalize_newlines: bool,
    require_non_empty: bool,
    expect_contains: str | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadTextSelectionSpec,
    _s0: Any = _RTS_S0,
    _s1: Any = _RTS_S1,
    _s2: Any = _RTS_S2,
    _s3: Any = _RTS_S3,
    _s4: Any = _RTS_S4,
) -> ReadTextSelectionSpec:
    obj = _new(_cls)
    _s0(obj, scope)
    _s1(obj, max_chars)
    _s2(obj, normalize_newlines)
    _s3(obj, require_non_empty)
    _s4(obj, expect_contains)
    return obj


@dataclass(slots=True)
class ReadTextSelectionOutcome:
    ok: bool
    status: str  # "ok" | "empty" | "pattern_unsupported" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    scope: str = "selection"
    text: str = ""
    selected_text: str = ""
    document_text: str = ""
    char_count: int = 0
    selection_count: int = 0
    control_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    source_used: str = ""
    foreground: dict[str, Any] = field(default_factory=dict)
    clipboard_touched: bool = False
    cursor_moved: bool = False
    redacted: bool = False
    assertion_failures: list[str] = field(default_factory=list)
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "scope": self.scope,
            "text": self.text,
            "selected_text": self.selected_text,
            "document_text": self.document_text,
            "char_count": self.char_count,
            "selection_count": self.selection_count,
            "control_name": self.control_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "source_used": self.source_used,
            "foreground": self.foreground,
            "clipboard_touched": self.clipboard_touched,
            "cursor_moved": self.cursor_moved,
            "redacted": self.redacted,
            "assertion_failures": self.assertion_failures,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_TEXT_SELECTION_ALLOWED = frozenset(
    ("kind", "scope", "max_chars", "normalize_newlines", "require_non_empty", "expect_contains")
)


def parse_read_text_selection_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTextSelectionSpec:
    """Strictly validates a `read_text_selection` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_TEXT_SELECTION_ALLOWED):
        extra = sorted(raw.keys() - _READ_TEXT_SELECTION_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_text_selection_spec("selection", 8000, True, False, None)

    scope = "selection"
    if "scope" in raw:
        sv = raw["scope"]
        if type(sv) is str or isinstance(sv, str):
            scope = sv if sv in VALID_TEXT_SELECTION_SCOPES else sv.strip().lower()
        else:
            scope = ""
        if scope not in VALID_TEXT_SELECTION_SCOPES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].scope': must be one of {sorted(VALID_TEXT_SELECTION_SCOPES)}"
            )

    max_chars = 8000
    if "max_chars" in raw:
        mc = raw["max_chars"]
        if (type(mc) is not int and (isinstance(mc, bool) or not isinstance(mc, int))) or mc < 1 or mc > 32000:
            raise ValueError(f"Validation failed at 'actions[{index}].max_chars': integer in [1, 32000] required")
        max_chars = mc if type(mc) is int else int(mc)

    norm_nl = True
    if "normalize_newlines" in raw:
        norm_nl = raw["normalize_newlines"]
        if type(norm_nl) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].normalize_newlines': boolean required")

    req_ne = False
    if "require_non_empty" in raw:
        req_ne = raw["require_non_empty"]
        if type(req_ne) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_non_empty': boolean required")

    exp_c: str | None = None
    if "expect_contains" in raw:
        v = raw["expect_contains"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_contains': string required")
            exp_c = v

    return _new_read_text_selection_spec(scope, max_chars, norm_nl, req_ne, exp_c)


def _default_native_read_text_pattern(hwnd: int, spec: ReadTextSelectionSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_com_uia_text_pattern

        return read_com_uia_text_pattern(
            hwnd,
            scope=spec.scope,
            max_chars=spec.max_chars,
            normalize_newlines=spec.normalize_newlines,
        )
    except Exception:
        return None


async def execute_read_text_selection(
    spec: ReadTextSelectionSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_text_fn: Callable[[int, ReadTextSelectionSpec], dict[str, Any] | None] | None = None,
) -> ReadTextSelectionOutcome:
    """Reads highlighted selection or full document text via COM UIA TextPattern with zero clipboard disturbance."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadTextSelectionOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            scope=spec.scope,
            error_code="emergency_stop_active",
            reason="Blocked read_text_selection: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0

    # Strict Tier-3 privacy shield on foreground window BEFORE calling COM TextPattern!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadTextSelectionOutcome(
            ok=False,
            status="denied",
            scope=spec.scope,
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_text_selection blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_text_fn if native_text_fn is not None else _default_native_read_text_pattern
    raw_res = await asyncio.to_thread(reader, fg_hwnd, spec)

    if raw_res is None:
        return ReadTextSelectionOutcome(
            ok=False,
            status="pattern_unsupported",
            scope=spec.scope,
            foreground=fg_dict,
            error_code="text_pattern_unsupported",
            reason=f"No control in {fg_dict.get('process_name', 'foreground') or 'foreground'} exposes COM UIA TextPattern.",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    ct_name = str(raw_res.get("control_type") or "")
    c_name = str(raw_res.get("control_name") or "")
    c_aid = str(raw_res.get("automation_id") or "")
    src_used = str(raw_res.get("source_used") or "com_uia_text_pattern")
    sel_cnt = int(raw_res.get("selection_count") or 0)
    pwd_detected = bool(raw_res.get("password_control_detected", False))

    ctrl_never = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=None,
        matched_uia=UiaElementInfo(
            name=c_name,
            control_type=ct_name,
            automation_id=c_aid,
            bbox_norm=(0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        ),
        target_text="",
        screen_uia=None,
    )
    if pwd_detected or (ctrl_never is not None and ctrl_never.verdict == GateVerdict.DENY):
        return ReadTextSelectionOutcome(
            ok=False,
            status="denied",
            scope=spec.scope,
            control_name=c_name,
            control_type=ct_name,
            automation_id=c_aid,
            source_used=src_used,
            foreground=fg_dict,
            redacted=True,
            error_code="tier3_password_control_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_box",
            reason="Tier-3 hard deny: read_text_selection never reads password controls.",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    sel_txt = str(raw_res.get("selected_text") or "")
    doc_txt = str(raw_res.get("document_text") or "")
    redacted = False
    if sel_txt and contains_sensitive_secret(sel_txt):
        sel_txt = "[REDACTED]"
        redacted = True
    if doc_txt and contains_sensitive_secret(doc_txt):
        doc_txt = "[REDACTED]"
        redacted = True

    primary_txt = doc_txt if spec.scope == "document" else (sel_txt if spec.scope == "selection" else (sel_txt or doc_txt))

    failures: list[str] = []
    if spec.require_non_empty and not primary_txt:
        failures.append(f"read_text_selection(scope={spec.scope!r}) returned empty text")
    if spec.expect_contains is not None:
        haystack = doc_txt if spec.scope == "document" else (sel_txt if spec.scope == "selection" else f"{sel_txt}\n{doc_txt}")
        if spec.expect_contains.lower() not in haystack.lower():
            failures.append(f"text does not contain {spec.expect_contains!r}")

    elapsed = _ms()
    if failures:
        return ReadTextSelectionOutcome(
            ok=False,
            status="empty" if (spec.require_non_empty and not primary_txt) else "assertion_failed",
            scope=spec.scope,
            text=primary_txt,
            selected_text=sel_txt,
            document_text=doc_txt,
            char_count=len(primary_txt),
            selection_count=sel_cnt,
            control_name=c_name,
            control_type=ct_name,
            automation_id=c_aid,
            source_used=src_used,
            foreground=fg_dict,
            redacted=redacted,
            assertion_failures=failures,
            error_code="text_selection_assertion_failed",
            reason=f"read_text_selection failed: {'; '.join(failures)}",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    return ReadTextSelectionOutcome(
        ok=True,
        status="ok" if primary_txt else "empty",
        scope=spec.scope,
        text=primary_txt,
        selected_text=sel_txt,
        document_text=doc_txt,
        char_count=len(primary_txt),
        selection_count=sel_cnt,
        control_name=c_name,
        control_type=ct_name,
        automation_id=c_aid,
        source_used=src_used,
        foreground=fg_dict,
        redacted=redacted,
        reason=(
            f"read_text_selection(scope={spec.scope!r}) read {len(primary_txt)} chars "
            f"from {ct_name or 'control'} in {fg_dict.get('process_name', '') or 'desktop'} "
            f"(zero clipboard, zero cursor, {elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 34th Zero-Coordinate Primitive: `read_control_tree` (Read-Only Nested COM UIA DOM Tree)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadControlTreeSpec:
    max_depth: int = 4
    max_nodes: int = 80
    include_offscreen: bool = False
    interactive_only: bool = False
    root_target: str = ""
    root_control_type: str = ""
    root_automation_id: str = ""


_RCT_S0 = ReadControlTreeSpec.max_depth.__set__
_RCT_S1 = ReadControlTreeSpec.max_nodes.__set__
_RCT_S2 = ReadControlTreeSpec.include_offscreen.__set__
_RCT_S3 = ReadControlTreeSpec.interactive_only.__set__
_RCT_S4 = ReadControlTreeSpec.root_target.__set__
_RCT_S5 = ReadControlTreeSpec.root_control_type.__set__
_RCT_S6 = ReadControlTreeSpec.root_automation_id.__set__


def _new_read_control_tree_spec(
    max_depth: int,
    max_nodes: int,
    include_offscreen: bool,
    interactive_only: bool,
    root_target: str,
    root_control_type: str,
    root_automation_id: str,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadControlTreeSpec,
    _s0: Any = _RCT_S0,
    _s1: Any = _RCT_S1,
    _s2: Any = _RCT_S2,
    _s3: Any = _RCT_S3,
    _s4: Any = _RCT_S4,
    _s5: Any = _RCT_S5,
    _s6: Any = _RCT_S6,
) -> ReadControlTreeSpec:
    obj = _new(_cls)
    _s0(obj, max_depth)
    _s1(obj, max_nodes)
    _s2(obj, include_offscreen)
    _s3(obj, interactive_only)
    _s4(obj, root_target)
    _s5(obj, root_control_type)
    _s6(obj, root_automation_id)
    return obj


@dataclass(slots=True)
class ReadControlTreeOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "denied" | "blocked_by_emergency_stop"
    tree: dict[str, Any] = field(default_factory=dict)
    node_count: int = 0
    max_depth_reached: int = 0
    truncated: bool = False
    source_used: str = "com_uia_cached_tree"
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "tree": self.tree,
            "node_count": self.node_count,
            "max_depth_reached": self.max_depth_reached,
            "truncated": self.truncated,
            "source_used": self.source_used,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_CONTROL_TREE_ALLOWED = frozenset(
    (
        "kind",
        "max_depth",
        "max_nodes",
        "include_offscreen",
        "interactive_only",
        "root_target",
        "root_control_type",
        "root_automation_id",
    )
)


def parse_read_control_tree_spec(raw: dict[str, Any], *, index: int = 0) -> ReadControlTreeSpec:
    """Strictly validates a `read_control_tree` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_CONTROL_TREE_ALLOWED):
        extra = sorted(raw.keys() - _READ_CONTROL_TREE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_control_tree_spec(4, 80, False, False, "", "", "")

    if len(raw) == 2 and "kind" in raw and "max_depth" in raw:
        v = raw["max_depth"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 8:
            raise ValueError(f"Validation failed at 'actions[{index}].max_depth': integer in [1, 8] required")
        return _new_read_control_tree_spec(v if type(v) is int else int(v), 80, False, False, "", "", "")

    max_depth = 4
    if "max_depth" in raw:
        v = raw["max_depth"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 8:
            raise ValueError(f"Validation failed at 'actions[{index}].max_depth': integer in [1, 8] required")
        max_depth = v if type(v) is int else int(v)

    max_nodes = 80
    if "max_nodes" in raw:
        v = raw["max_nodes"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_nodes': integer in [1, 200] required")
        max_nodes = v if type(v) is int else int(v)

    inc_off = False
    if "include_offscreen" in raw:
        inc_off = raw["include_offscreen"]
        if type(inc_off) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_offscreen': boolean required")

    inter_only = False
    if "interactive_only" in raw:
        inter_only = raw["interactive_only"]
        if type(inter_only) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].interactive_only': boolean required")

    root_target = ""
    if "root_target" in raw:
        v = raw["root_target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                root_target = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].root_target': string required")

    root_ct = ""
    if "root_control_type" in raw:
        v = raw["root_control_type"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                root_ct = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].root_control_type': string required")

    root_aid = ""
    if "root_automation_id" in raw:
        v = raw["root_automation_id"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                root_aid = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].root_automation_id': string required")

    return _new_read_control_tree_spec(max_depth, max_nodes, inc_off, inter_only, root_target, root_ct, root_aid)


def _default_native_read_control_tree(hwnd: int, monitor: Any, spec: ReadControlTreeSpec) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import read_com_uia_control_tree

        return read_com_uia_control_tree(
            hwnd,
            monitor,
            max_depth=spec.max_depth,
            max_nodes=spec.max_nodes,
            include_offscreen=spec.include_offscreen,
            interactive_only=spec.interactive_only,
            root_target=spec.root_target,
            root_control_type=spec.root_control_type,
            root_automation_id=spec.root_automation_id,
        )
    except Exception:
        return None


def _scrub_tree_secrets_inplace(node: dict[str, Any]) -> bool:
    """In-place per-node secret redaction on an already-copied tree (called only on secret hit)."""
    redacted = False
    stack: list[dict[str, Any]] = [node]
    while stack:
        cur = stack.pop()
        val = cur.get("value")
        if type(val) is str and val != "[REDACTED]" and len(val) >= 12 and contains_sensitive_secret(val):
            cur["value"] = "[REDACTED]"
            redacted = True
        nm = cur.get("name")
        if type(nm) is str and len(nm) >= 12 and contains_sensitive_secret(nm):
            cur["name"] = "[REDACTED]"
            redacted = True
        ch = cur.get("children")
        if ch:
            stack.extend(ch)
    return redacted


def _sanitize_tree_node(node: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Single-pass closure-free iterative PasswordBox copy + whole-tree secret pre-scan scrubber."""
    texts: list[str] = []
    texts_append = texts.append
    redacted = False

    root_clean = dict(node)
    if root_clean.pop("password_control_detected", False):
        root_clean["value"] = "[REDACTED]"
        redacted = True
    else:
        ct0 = root_clean.get("control_type")
        if type(ct0) is str and ct0 and (ct0 == "PasswordBox" or (ct0[0] in "pP" and ct0.lower() == "passwordbox")):
            root_clean["value"] = "[REDACTED]"
            redacted = True
        else:
            v0 = root_clean.get("value")
            if type(v0) is str and len(v0) >= 12:
                texts_append(v0)
    n0 = root_clean.get("name")
    if type(n0) is str and len(n0) >= 12:
        texts_append(n0)

    raw_root_ch = root_clean.get("children")
    if type(raw_root_ch) is list and raw_root_ch:
        work: list[tuple[dict[str, Any], list[dict[str, Any]]]] = [(root_clean, raw_root_ch)]
        work_pop = work.pop
        work_append = work.append
        while work:
            parent_clean, raw_ch = work_pop()
            out_ch: list[dict[str, Any]] = []
            append_out = out_ch.append
            for ch in raw_ch:
                cc = dict(ch)
                if cc.pop("password_control_detected", False):
                    cc["value"] = "[REDACTED]"
                    redacted = True
                else:
                    ct = cc.get("control_type")
                    if type(ct) is str and ct and (ct == "PasswordBox" or (ct[0] in "pP" and ct.lower() == "passwordbox")):
                        cc["value"] = "[REDACTED]"
                        redacted = True
                    else:
                        v = cc.get("value")
                        if type(v) is str and len(v) >= 12:
                            texts_append(v)
                nm = cc.get("name")
                if type(nm) is str and len(nm) >= 12:
                    texts_append(nm)
                sub_ch = cc.get("children")
                if type(sub_ch) is list and sub_ch:
                    work_append((cc, sub_ch))
                else:
                    cc["children"] = []
                append_out(cc)
            parent_clean["children"] = out_ch
    else:
        root_clean["children"] = []

    if texts and contains_sensitive_secret("\n".join(texts)):
        if _scrub_tree_secrets_inplace(root_clean):
            redacted = True
    return (root_clean, redacted)


async def execute_read_control_tree(
    spec: ReadControlTreeSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_tree_fn: Callable[[int, Any, ReadControlTreeSpec], dict[str, Any] | None] | None = None,
) -> ReadControlTreeOutcome:
    """Captures a hierarchical nested COM UIA control tree with Tier-3 foreground & secret redaction."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadControlTreeOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_control_tree: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadControlTreeOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_control_tree blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    walker = native_tree_fn if native_tree_fn is not None else _default_native_read_control_tree
    raw = await asyncio.to_thread(walker, fg_hwnd, mon_info, spec)
    if raw is None or not isinstance(raw.get("tree"), dict):
        return ReadControlTreeOutcome(
            ok=False,
            status="not_found",
            foreground=fg_dict,
            error_code="control_tree_not_found",
            reason=(
                f"read_control_tree could not locate root "
                f"(root_target={spec.root_target!r}, root_control_type={spec.root_control_type!r}) "
                f"in {fg_dict.get('process_name', 'foreground') or 'foreground'}."
            ),
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    clean_tree, redacted = _sanitize_tree_node(raw["tree"])
    elapsed = _ms()
    node_cnt = int(raw.get("node_count") or 1)
    depth_seen = int(raw.get("max_depth_reached") or 0)
    return ReadControlTreeOutcome(
        ok=True,
        status="ok",
        tree=clean_tree,
        node_count=node_cnt,
        max_depth_reached=depth_seen,
        truncated=bool(raw.get("truncated", False)),
        source_used=str(raw.get("source_used") or "com_uia_cached_tree"),
        foreground=fg_dict,
        redacted=redacted,
        reason=(
            f"read_control_tree captured {node_cnt} nodes (depth={depth_seen}) "
            f"in {fg_dict.get('process_name', '') or 'foreground'} ({elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 35th Zero-Coordinate Primitive: `read_active_dialog`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadActiveDialogSpec:
    include_inputs: bool = True
    include_in_window_dialogs: bool = True
    require_dialog: bool = False
    max_elements: int = 80


_RAD_S0 = ReadActiveDialogSpec.include_inputs.__set__
_RAD_S1 = ReadActiveDialogSpec.include_in_window_dialogs.__set__
_RAD_S2 = ReadActiveDialogSpec.require_dialog.__set__
_RAD_S3 = ReadActiveDialogSpec.max_elements.__set__


def _new_read_active_dialog_spec(
    include_inputs: bool,
    include_in_window_dialogs: bool,
    require_dialog: bool,
    max_elements: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadActiveDialogSpec,
    _s0: Any = _RAD_S0,
    _s1: Any = _RAD_S1,
    _s2: Any = _RAD_S2,
    _s3: Any = _RAD_S3,
) -> ReadActiveDialogSpec:
    obj = _new(_cls)
    _s0(obj, include_inputs)
    _s1(obj, include_in_window_dialogs)
    _s2(obj, require_dialog)
    _s3(obj, max_elements)
    return obj


@dataclass(slots=True)
class ReadActiveDialogOutcome:
    ok: bool
    status: str  # "dialog_detected" | "no_dialog" | "no_active_dialog" | "denied" | "blocked_by_emergency_stop"
    has_dialog: bool = False
    is_modal: bool = False
    dialog_kind: str = "none"  # "win32_dialog" | "owned_popup" | "uia_modal_window" | "content_dialog" | "none"
    dialog_hwnd: int = 0
    dialog_title: str = ""
    dialog_class: str = ""
    owner_hwnd: int = 0
    window_visual_state: str = "unknown"
    window_interaction_state: str = "unknown"
    can_maximize: bool = False
    can_minimize: bool = False
    is_topmost: bool = False
    message_texts: list[str] = field(default_factory=list)
    buttons: list[dict[str, Any]] = field(default_factory=list)
    inputs: list[dict[str, Any]] = field(default_factory=list)
    has_password_input: bool = False
    dangerous_buttons: list[str] = field(default_factory=list)
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    redacted_fields: int = 0
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "has_dialog": self.has_dialog,
            "is_modal": self.is_modal,
            "dialog_kind": self.dialog_kind,
            "dialog_hwnd": self.dialog_hwnd,
            "dialog_title": self.dialog_title,
            "dialog_class": self.dialog_class,
            "owner_hwnd": self.owner_hwnd,
            "window_visual_state": self.window_visual_state,
            "window_interaction_state": self.window_interaction_state,
            "can_maximize": self.can_maximize,
            "can_minimize": self.can_minimize,
            "is_topmost": self.is_topmost,
            "message_texts": self.message_texts,
            "buttons": self.buttons,
            "inputs": self.inputs,
            "has_password_input": self.has_password_input,
            "dangerous_buttons": self.dangerous_buttons,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "redacted_fields": self.redacted_fields,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_ACTIVE_DIALOG_ALLOWED = frozenset(
    ("kind", "include_inputs", "include_in_window_dialogs", "require_dialog", "max_elements")
)


def parse_read_active_dialog_spec(raw: dict[str, Any], *, index: int = 0) -> ReadActiveDialogSpec:
    """Strictly validates a `read_active_dialog` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_ACTIVE_DIALOG_ALLOWED):
        extra = sorted(raw.keys() - _READ_ACTIVE_DIALOG_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_active_dialog_spec(True, True, False, 80)

    inc_inputs = True
    if "include_inputs" in raw:
        inc_inputs = raw["include_inputs"]
        if type(inc_inputs) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_inputs': boolean required")

    inc_in_win = True
    if "include_in_window_dialogs" in raw:
        inc_in_win = raw["include_in_window_dialogs"]
        if type(inc_in_win) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_in_window_dialogs': boolean required")

    req_dlg = False
    if "require_dialog" in raw:
        req_dlg = raw["require_dialog"]
        if type(req_dlg) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_dialog': boolean required")

    max_els = 80
    if "max_elements" in raw:
        v = raw["max_elements"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 10 or v > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_elements': integer in [10, 200] required")
        max_els = v if type(v) is int else int(v)

    return _new_read_active_dialog_spec(inc_inputs, inc_in_win, req_dlg, max_els)


def _default_native_inspect_dialog(hwnd: int, monitor: Any, spec: ReadActiveDialogSpec) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import inspect_com_uia_active_dialog

        return inspect_com_uia_active_dialog(
            hwnd,
            monitor,
            include_inputs=spec.include_inputs,
            include_in_window_dialogs=spec.include_in_window_dialogs,
            max_elements=spec.max_elements,
        )
    except Exception:
        return None


async def execute_read_active_dialog(
    spec: ReadActiveDialogSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_dialog_fn: Callable[[int, Any, ReadActiveDialogSpec], dict[str, Any] | None] | None = None,
) -> ReadActiveDialogOutcome:
    """Zero-screenshot modal dialog & WindowPattern detector with Tier-3 shield & danger button flags."""
    from veripane_brain.protocol import ForegroundWindowInfo

    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadActiveDialogOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_active_dialog: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Hard-block Tier-3 foreground windows BEFORE reading COM dialog text!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadActiveDialogOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_active_dialog blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    inspector = native_dialog_fn if native_dialog_fn is not None else _default_native_inspect_dialog
    raw = await asyncio.to_thread(inspector, fg_hwnd, mon_info, spec)
    if raw is None:
        elapsed = _ms()
        if spec.require_dialog:
            return ReadActiveDialogOutcome(
                ok=False,
                status="no_active_dialog",
                foreground=fg_dict,
                error_code="active_dialog_not_found",
                reason=f"read_active_dialog could not inspect foreground window ({elapsed:.2f} ms)",
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        return ReadActiveDialogOutcome(
            ok=True,
            status="no_dialog",
            foreground=fg_dict,
            reason=f"read_active_dialog: no active dialog detected ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    has_dialog = bool(raw.get("has_dialog", False))
    dlg_title = str(raw.get("dialog_title") or "")

    # 2. Also audit owned dialog title against Tier-3 (catches VeriPane consent/UAC/password popups!)
    if has_dialog and dlg_title:
        dlg_fg = ForegroundWindowInfo(
            hwnd=int(raw.get("dialog_hwnd") or fg_hwnd),
            pid=int(fg_dict.get("pid") or 0),
            process_name=str(fg_dict.get("process_name") or ""),
            window_title=dlg_title,
        )
        dlg_never = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=dlg_fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if dlg_never is not None and dlg_never.verdict == GateVerdict.DENY:
            return ReadActiveDialogOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=dlg_never.rule_id or "tier3_redacted",
                tier=dlg_never.tier.value,
                rule_id=dlg_never.rule_id,
                reason=f"read_active_dialog blocked Tier-3 modal dialog: {dlg_never.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    # 3. Redact secrets across title, message texts, and inputs (PasswordBox always "[REDACTED]")
    redacted_fields = 0
    if dlg_title and contains_sensitive_secret(dlg_title):
        dlg_title = "[REDACTED]"
        redacted_fields += 1

    clean_msgs: list[str] = []
    for m in raw.get("message_texts") or []:
        ms = str(m or "")
        if ms and contains_sensitive_secret(ms):
            clean_msgs.append("[REDACTED]")
            redacted_fields += 1
        elif ms:
            clean_msgs.append(ms)

    clean_inputs: list[dict[str, Any]] = []
    has_pwd = bool(raw.get("has_password_input", False))
    if spec.include_inputs:
        for inp in raw.get("inputs") or []:
            d = dict(inp)
            ct_i = str(d.get("control_type") or "")
            is_pwd_i = bool(d.get("is_password", False)) or ct_i.lower() == "passwordbox"
            if is_pwd_i:
                has_pwd = True
                d["is_password"] = True
                d["value"] = "[REDACTED]"
                redacted_fields += 1
            else:
                v_i = str(d.get("value") or "")
                if v_i and contains_sensitive_secret(v_i):
                    d["value"] = "[REDACTED]"
                    redacted_fields += 1
            clean_inputs.append(d)

    # 4. Flag dialog buttons matching 5-danger Gatekeeper confirmation rules (helps agents avoid traps!)
    clean_buttons: list[dict[str, Any]] = []
    dangerous_buttons: list[str] = []
    for btn in raw.get("buttons") or []:
        b = dict(btn)
        b_name = str(b.get("name") or "")
        if b_name and contains_sensitive_secret(b_name):
            b["name"] = "[REDACTED]"
            redacted_fields += 1
            b_name = "[REDACTED]"
        if b_name:
            dec_b = gatekeeper.evaluate(
                action=ClickAction(x=500, y=500),
                foreground=fg,
                target_text=b_name,
                session_id="",
            )
            if dec_b.verdict in (GateVerdict.REQUIRE_CONFIRMATION, GateVerdict.DENY) and dec_b.rule_id not in (
                "one_time_auth_required",
                "tier1_session_required",
            ):
                b["danger_category"] = dec_b.danger_category or dec_b.rule_id
                dangerous_buttons.append(b_name)
        clean_buttons.append(b)

    elapsed = _ms()
    redacted_flag = redacted_fields > 0 or has_pwd
    if not has_dialog:
        if spec.require_dialog:
            return ReadActiveDialogOutcome(
                ok=False,
                status="no_active_dialog",
                has_dialog=False,
                is_modal=bool(raw.get("is_modal", False)),
                dialog_kind="none",
                owner_hwnd=int(raw.get("owner_hwnd") or 0),
                window_visual_state=str(raw.get("window_visual_state") or "unknown"),
                window_interaction_state=str(raw.get("window_interaction_state") or "unknown"),
                can_maximize=bool(raw.get("can_maximize", False)),
                can_minimize=bool(raw.get("can_minimize", False)),
                is_topmost=bool(raw.get("is_topmost", False)),
                foreground=fg_dict,
                error_code="active_dialog_not_found",
                reason=(
                    f"read_active_dialog(require_dialog=True): no active dialog on "
                    f"{fg_dict.get('process_name') or 'foreground'} "
                    f"(state={raw.get('window_interaction_state')}, {elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        return ReadActiveDialogOutcome(
            ok=True,
            status="no_dialog",
            has_dialog=False,
            is_modal=bool(raw.get("is_modal", False)),
            dialog_kind="none",
            owner_hwnd=int(raw.get("owner_hwnd") or 0),
            window_visual_state=str(raw.get("window_visual_state") or "unknown"),
            window_interaction_state=str(raw.get("window_interaction_state") or "unknown"),
            can_maximize=bool(raw.get("can_maximize", False)),
            can_minimize=bool(raw.get("can_minimize", False)),
            is_topmost=bool(raw.get("is_topmost", False)),
            foreground=fg_dict,
            reason=(
                f"read_active_dialog: no modal dialog on {fg_dict.get('process_name') or 'foreground'} "
                f"(visual={raw.get('window_visual_state')}, interaction={raw.get('window_interaction_state')}, {elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    dk = str(raw.get("dialog_kind") or "win32_dialog")
    return ReadActiveDialogOutcome(
        ok=True,
        status="dialog_detected",
        has_dialog=True,
        is_modal=bool(raw.get("is_modal", True)),
        dialog_kind=dk,
        dialog_hwnd=int(raw.get("dialog_hwnd") or 0),
        dialog_title=dlg_title,
        dialog_class=str(raw.get("dialog_class") or ""),
        owner_hwnd=int(raw.get("owner_hwnd") or 0),
        window_visual_state=str(raw.get("window_visual_state") or "unknown"),
        window_interaction_state=str(raw.get("window_interaction_state") or "unknown"),
        can_maximize=bool(raw.get("can_maximize", False)),
        can_minimize=bool(raw.get("can_minimize", False)),
        is_topmost=bool(raw.get("is_topmost", False)),
        message_texts=clean_msgs,
        buttons=clean_buttons,
        inputs=clean_inputs,
        has_password_input=has_pwd,
        dangerous_buttons=dangerous_buttons,
        foreground=fg_dict,
        redacted=redacted_flag,
        redacted_fields=redacted_fields,
        reason=(
            f"read_active_dialog detected {dk} {dlg_title!r} "
            f"({len(clean_msgs)} text(s), {len(clean_buttons)} button(s), {len(clean_inputs)} input(s), {elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 36th Zero-Coordinate Primitive: `read_caret_position`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadCaretPositionSpec:
    include_uia_fallback: bool = True
    require_caret: bool = False


_RCP_S0 = ReadCaretPositionSpec.include_uia_fallback.__set__
_RCP_S1 = ReadCaretPositionSpec.require_caret.__set__


def _new_read_caret_position_spec(
    include_uia_fallback: bool,
    require_caret: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadCaretPositionSpec,
    _s0: Any = _RCP_S0,
    _s1: Any = _RCP_S1,
) -> ReadCaretPositionSpec:
    obj = _new(_cls)
    _s0(obj, include_uia_fallback)
    _s1(obj, require_caret)
    return obj


@dataclass(slots=True)
class ReadCaretPositionOutcome:
    ok: bool
    status: str  # "caret_found" | "no_caret" | "denied" | "blocked_by_emergency_stop"
    has_caret: bool = False
    caret_blinking: bool = False
    caret_rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    caret_rect_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    caret_point_norm: list[int] = field(default_factory=lambda: [0, 0])
    source_used: str = "none"
    is_editing_text: bool = False
    in_menu_mode: bool = False
    in_popup_menu: bool = False
    in_movesize: bool = False
    hwnd_active: int = 0
    hwnd_focus: int = 0
    hwnd_caret: int = 0
    focused_class: str = ""
    focused_control_type: str = ""
    focused_name: str = ""
    focused_automation_id: str = ""
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "has_caret": self.has_caret,
            "caret_blinking": self.caret_blinking,
            "caret_rect_px": self.caret_rect_px,
            "caret_rect_norm": self.caret_rect_norm,
            "caret_point_norm": self.caret_point_norm,
            "source_used": self.source_used,
            "is_editing_text": self.is_editing_text,
            "in_menu_mode": self.in_menu_mode,
            "in_popup_menu": self.in_popup_menu,
            "in_movesize": self.in_movesize,
            "hwnd_active": self.hwnd_active,
            "hwnd_focus": self.hwnd_focus,
            "hwnd_caret": self.hwnd_caret,
            "focused_class": self.focused_class,
            "focused_control_type": self.focused_control_type,
            "focused_name": self.focused_name,
            "focused_automation_id": self.focused_automation_id,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_CARET_POSITION_ALLOWED = frozenset(("kind", "include_uia_fallback", "require_caret"))


def parse_read_caret_position_spec(raw: dict[str, Any], *, index: int = 0) -> ReadCaretPositionSpec:
    """Strictly validates a `read_caret_position` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_CARET_POSITION_ALLOWED):
        extra = sorted(raw.keys() - _READ_CARET_POSITION_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_caret_position_spec(True, False)

    inc_uia = True
    if "include_uia_fallback" in raw:
        inc_uia = raw["include_uia_fallback"]
        if type(inc_uia) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_uia_fallback': boolean required")

    req_caret = False
    if "require_caret" in raw:
        req_caret = raw["require_caret"]
        if type(req_caret) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_caret': boolean required")

    return _new_read_caret_position_spec(inc_uia, req_caret)


def _default_native_read_caret(hwnd: int, monitor: Any, spec: ReadCaretPositionSpec) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import read_com_uia_caret_position

        return read_com_uia_caret_position(
            hwnd,
            monitor,
            include_uia_fallback=spec.include_uia_fallback,
        )
    except Exception:
        return None


async def execute_read_caret_position(
    spec: ReadCaretPositionSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_caret_fn: Callable[[int, Any, ReadCaretPositionSpec], dict[str, Any] | None] | None = None,
) -> ReadCaretPositionOutcome:
    """Zero-screenshot Windows text caret position & GUI thread state inspector with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadCaretPositionOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_caret_position: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Hard-block Tier-3 foreground windows BEFORE touching Win32/COM!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadCaretPositionOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_caret_position blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_caret_fn if native_caret_fn is not None else _default_native_read_caret
    raw = await asyncio.to_thread(reader, fg_hwnd, mon_info, spec)
    if raw is None:
        elapsed = _ms()
        return ReadCaretPositionOutcome(
            ok=not spec.require_caret,
            status="no_caret",
            foreground=fg_dict,
            error_code="caret_not_found" if spec.require_caret else "",
            reason=f"read_caret_position: no active caret information ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    # 2. Hard-deny if keyboard focus is inside a PasswordBox / password-labeled control!
    if bool(raw.get("password_control_detected", False)) or str(raw.get("focused_control_type") or "").lower() == "passwordbox":
        return ReadCaretPositionOutcome(
            ok=False,
            status="denied",
            foreground=fg_dict,
            redacted=True,
            error_code="tier3_password_control",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_control",
            reason="read_caret_position blocked: focused control is a Tier-3 PasswordBox / password field",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    focused_name = str(raw.get("focused_name") or "")
    redacted = False
    if focused_name and contains_sensitive_secret(focused_name):
        focused_name = "[REDACTED]"
        redacted = True

    has_caret = bool(raw.get("has_caret", False))
    elapsed = _ms()
    ok_res = True if has_caret else (not spec.require_caret)
    status = "caret_found" if has_caret else "no_caret"
    err_code = "" if ok_res else "caret_not_found"

    pt_n = list(raw.get("caret_point_norm") or [0, 0])
    rc_n = list(raw.get("caret_rect_norm") or [0, 0, 0, 0])
    rc_p = list(raw.get("caret_rect_px") or [0, 0, 0, 0])
    src = str(raw.get("source_used") or "none")

    return ReadCaretPositionOutcome(
        ok=ok_res,
        status=status,
        has_caret=has_caret,
        caret_blinking=bool(raw.get("caret_blinking", False)),
        caret_rect_px=rc_p,
        caret_rect_norm=rc_n,
        caret_point_norm=pt_n,
        source_used=src,
        is_editing_text=bool(raw.get("is_editing_text", False)),
        in_menu_mode=bool(raw.get("in_menu_mode", False)),
        in_popup_menu=bool(raw.get("in_popup_menu", False)),
        in_movesize=bool(raw.get("in_movesize", False)),
        hwnd_active=int(raw.get("hwnd_active") or 0),
        hwnd_focus=int(raw.get("hwnd_focus") or 0),
        hwnd_caret=int(raw.get("hwnd_caret") or 0),
        focused_class=str(raw.get("focused_class") or ""),
        focused_control_type=str(raw.get("focused_control_type") or ""),
        focused_name=focused_name,
        focused_automation_id=str(raw.get("focused_automation_id") or ""),
        foreground=fg_dict,
        redacted=redacted,
        error_code=err_code,
        reason=(
            f"read_caret_position found caret at norm={pt_n} via {src} ({elapsed:.2f} ms)"
            if has_caret
            else f"read_caret_position: no active caret in {fg_dict.get('process_name') or 'foreground'} ({elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 37th Zero-Coordinate Primitive: `read_status_bar`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadStatusBarSpec:
    include_bottom_strip_fallback: bool = True
    max_segments: int = 24
    require_non_empty: bool = False
    expect_contains: str = ""


_RSB_S0 = ReadStatusBarSpec.include_bottom_strip_fallback.__set__
_RSB_S1 = ReadStatusBarSpec.max_segments.__set__
_RSB_S2 = ReadStatusBarSpec.require_non_empty.__set__
_RSB_S3 = ReadStatusBarSpec.expect_contains.__set__


def _new_read_status_bar_spec(
    include_bottom_strip_fallback: bool,
    max_segments: int,
    require_non_empty: bool,
    expect_contains: str,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadStatusBarSpec,
    _s0: Any = _RSB_S0,
    _s1: Any = _RSB_S1,
    _s2: Any = _RSB_S2,
    _s3: Any = _RSB_S3,
) -> ReadStatusBarSpec:
    obj = _new(_cls)
    _s0(obj, include_bottom_strip_fallback)
    _s1(obj, max_segments)
    _s2(obj, require_non_empty)
    _s3(obj, expect_contains)
    return obj


@dataclass(slots=True)
class ReadStatusBarOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "empty" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    source_used: str = "none"
    status_bar_name: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    segments: list[dict[str, Any]] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)
    joined_text: str = ""
    segment_count: int = 0
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    redacted_segments: int = 0
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "source_used": self.source_used,
            "status_bar_name": self.status_bar_name,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "segments": self.segments,
            "texts": self.texts,
            "joined_text": self.joined_text,
            "segment_count": self.segment_count,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "redacted_segments": self.redacted_segments,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_STATUS_BAR_ALLOWED = frozenset(
    ("kind", "include_bottom_strip_fallback", "max_segments", "require_non_empty", "expect_contains")
)


def parse_read_status_bar_spec(raw: dict[str, Any], *, index: int = 0) -> ReadStatusBarSpec:
    """Strictly validates a `read_status_bar` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_STATUS_BAR_ALLOWED):
        extra = sorted(raw.keys() - _READ_STATUS_BAR_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_status_bar_spec(True, 24, False, "")

    inc_fb = True
    if "include_bottom_strip_fallback" in raw:
        inc_fb = raw["include_bottom_strip_fallback"]
        if type(inc_fb) is not bool:
            raise ValueError(
                f"Validation failed at 'actions[{index}].include_bottom_strip_fallback': boolean required"
            )

    max_seg = 24
    if "max_segments" in raw:
        v = raw["max_segments"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 60:
            raise ValueError(f"Validation failed at 'actions[{index}].max_segments': integer in [1, 60] required")
        max_seg = v if type(v) is int else int(v)

    req_ne = False
    if "require_non_empty" in raw:
        req_ne = raw["require_non_empty"]
        if type(req_ne) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_non_empty': boolean required")

    exp = ""
    if "expect_contains" in raw:
        v = raw["expect_contains"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_contains': string required")

    return _new_read_status_bar_spec(inc_fb, max_seg, req_ne, exp)


def _default_native_read_status_bar(hwnd: int, monitor: Any, spec: ReadStatusBarSpec) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import read_com_uia_status_bar

        return read_com_uia_status_bar(
            hwnd,
            monitor,
            include_bottom_strip_fallback=spec.include_bottom_strip_fallback,
            max_segments=spec.max_segments,
        )
    except Exception:
        return None


async def execute_read_status_bar(
    spec: ReadStatusBarSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_status_bar_fn: Callable[[int, Any, ReadStatusBarSpec], dict[str, Any] | None] | None = None,
) -> ReadStatusBarOutcome:
    """Zero-screenshot Windows StatusBar & bottom status-strip reader with Tier-3 privacy shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadStatusBarOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_status_bar: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE touching COM UIA!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadStatusBarOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_status_bar blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_status_bar_fn if native_status_bar_fn is not None else _default_native_read_status_bar
    raw = await asyncio.to_thread(reader, fg_hwnd, mon_info, spec)
    if raw is None or not bool(raw.get("found", False)):
        elapsed = _ms()
        return ReadStatusBarOutcome(
            ok=False if (spec.require_non_empty or spec.expect_contains) else True,
            status="not_found",
            found=False,
            foreground=fg_dict,
            error_code="status_bar_not_found" if (spec.require_non_empty or spec.expect_contains) else "",
            reason=f"read_status_bar: no status bar found in {fg_dict.get('process_name') or 'foreground'} ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    clean_segs: list[dict[str, Any]] = []
    texts: list[str] = []
    redacted_cnt = 0
    for seg in raw.get("segments") or []:
        d = dict(seg)
        txt = str(d.get("text") or "").strip()
        if txt and contains_sensitive_secret(txt):
            txt = "[REDACTED]"
            d["text"] = "[REDACTED]"
            redacted_cnt += 1
        elif txt:
            d["text"] = txt
        if txt:
            texts.append(txt)
            clean_segs.append(d)

    sb_name = str(raw.get("status_bar_name") or "")
    if sb_name and contains_sensitive_secret(sb_name):
        sb_name = "[REDACTED]"
        redacted_cnt += 1

    joined = " | ".join(texts)
    elapsed = _ms()

    if spec.require_non_empty and not texts:
        return ReadStatusBarOutcome(
            ok=False,
            status="empty",
            found=True,
            source_used=str(raw.get("source_used") or "none"),
            status_bar_name=sb_name,
            automation_id=str(raw.get("automation_id") or ""),
            bbox_norm=list(raw.get("bbox_norm") or [0, 0, 0, 0]),
            segments=clean_segs,
            texts=texts,
            joined_text=joined,
            segment_count=0,
            foreground=fg_dict,
            redacted=redacted_cnt > 0,
            redacted_segments=redacted_cnt,
            error_code="status_bar_empty",
            reason=f"read_status_bar(require_non_empty=True): status bar had 0 text segments ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    if spec.expect_contains and spec.expect_contains.lower() not in joined.lower():
        return ReadStatusBarOutcome(
            ok=False,
            status="assertion_failed",
            found=True,
            source_used=str(raw.get("source_used") or "none"),
            status_bar_name=sb_name,
            automation_id=str(raw.get("automation_id") or ""),
            bbox_norm=list(raw.get("bbox_norm") or [0, 0, 0, 0]),
            segments=clean_segs,
            texts=texts,
            joined_text=joined,
            segment_count=len(texts),
            foreground=fg_dict,
            redacted=redacted_cnt > 0,
            redacted_segments=redacted_cnt,
            error_code="status_bar_assertion_failed",
            reason=(
                f"read_status_bar assertion failed: expected {spec.expect_contains!r} in {joined!r} ({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    return ReadStatusBarOutcome(
        ok=True,
        status="ok",
        found=True,
        source_used=str(raw.get("source_used") or "com_uia_status_bar"),
        status_bar_name=sb_name,
        automation_id=str(raw.get("automation_id") or ""),
        bbox_norm=list(raw.get("bbox_norm") or [0, 0, 0, 0]),
        segments=clean_segs,
        texts=texts,
        joined_text=joined,
        segment_count=len(texts),
        foreground=fg_dict,
        redacted=redacted_cnt > 0,
        redacted_segments=redacted_cnt,
        reason=(
            f"read_status_bar extracted {len(texts)} segment(s) via {raw.get('source_used')} "
            f"in {fg_dict.get('process_name') or 'foreground'} ({elapsed:.2f} ms)"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 38th Zero-Coordinate Primitive: `read_pixel_color`
# ---------------------------------------------------------------------------

_VALID_COLOR_NAMES = frozenset(
    {"white", "black", "gray", "red", "orange", "yellow", "green", "cyan", "blue", "purple", "pink", "brown"}
)
_HEX_COLOR_RX = re.compile(r"^#?([0-9a-fA-F]{6})$")


def rgb_to_hsl_and_name(r: int, g: int, b: int) -> tuple[list[int], float, str, bool]:
    """Converts `(r, g, b)` [0..255] into `(hsl_int[h,s,l], luminance, human_color_name, is_dark)`."""
    rf, gf, bf = r / 255.0, g / 255.0, b / 255.0
    cmax = max(rf, gf, bf)
    cmin = min(rf, gf, bf)
    delta = cmax - cmin
    l_f = (cmax + cmin) * 0.5
    if delta == 0.0:
        h_f = 0.0
        s_f = 0.0
    else:
        s_f = delta / (1.0 - abs(2.0 * l_f - 1.0))
        if cmax == rf:
            h_f = 60.0 * (((gf - bf) / delta) % 6.0)
        elif cmax == gf:
            h_f = 60.0 * (((bf - rf) / delta) + 2.0)
        else:
            h_f = 60.0 * (((rf - gf) / delta) + 4.0)
    h_i = int(round(h_f)) % 360
    s_i = int(round(s_f * 100.0))
    l_i = int(round(l_f * 100.0))
    lum = round(0.2126 * r + 0.7152 * g + 0.0722 * b, 1)
    is_dark = lum < 128.0

    # Perceptual deterministic color bucket
    if l_i <= 11:
        cname = "black"
    elif l_i >= 92 and s_i <= 18:
        cname = "white"
    elif s_i <= 14:
        cname = "gray"
    elif h_i < 15 or h_i >= 345:
        cname = "pink" if l_i >= 68 else ("brown" if l_i <= 30 else "red")
    elif h_i < 42:
        cname = "brown" if l_i <= 36 else "orange"
    elif h_i < 72:
        cname = "yellow"
    elif h_i < 165:
        cname = "green"
    elif h_i < 205:
        cname = "cyan"
    elif h_i < 258:
        cname = "blue"
    elif h_i < 310:
        cname = "purple"
    else:
        cname = "pink"

    return ([h_i, s_i, l_i], lum, cname, is_dark)


@dataclass(frozen=True, slots=True)
class ReadPixelColorSpec:
    x: int | None = None
    y: int | None = None
    target: str = ""
    match_mode: str = "contains"
    index: int = 0
    radius_px: int = 0
    expect_hex: str = ""
    expect_color_name: str = ""
    tolerance: int = 16


_RPC_S0 = ReadPixelColorSpec.x.__set__
_RPC_S1 = ReadPixelColorSpec.y.__set__
_RPC_S2 = ReadPixelColorSpec.target.__set__
_RPC_S3 = ReadPixelColorSpec.match_mode.__set__
_RPC_S4 = ReadPixelColorSpec.index.__set__
_RPC_S5 = ReadPixelColorSpec.radius_px.__set__
_RPC_S6 = ReadPixelColorSpec.expect_hex.__set__
_RPC_S7 = ReadPixelColorSpec.expect_color_name.__set__
_RPC_S8 = ReadPixelColorSpec.tolerance.__set__


def _new_read_pixel_color_spec(
    x: int | None,
    y: int | None,
    target: str,
    match_mode: str,
    index: int,
    radius_px: int,
    expect_hex: str,
    expect_color_name: str,
    tolerance: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadPixelColorSpec,
    _s0: Any = _RPC_S0,
    _s1: Any = _RPC_S1,
    _s2: Any = _RPC_S2,
    _s3: Any = _RPC_S3,
    _s4: Any = _RPC_S4,
    _s5: Any = _RPC_S5,
    _s6: Any = _RPC_S6,
    _s7: Any = _RPC_S7,
    _s8: Any = _RPC_S8,
) -> ReadPixelColorSpec:
    obj = _new(_cls)
    _s0(obj, x)
    _s1(obj, y)
    _s2(obj, target)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, radius_px)
    _s6(obj, expect_hex)
    _s7(obj, expect_color_name)
    _s8(obj, tolerance)
    return obj


@dataclass(slots=True)
class ReadPixelColorOutcome:
    ok: bool
    status: str  # "ok" | "target_not_found" | "assertion_failed" | "sample_failed" | "denied" | "blocked_by_emergency_stop"
    rgb: list[int] = field(default_factory=lambda: [0, 0, 0])
    hex: str = "#000000"
    hsl: list[int] = field(default_factory=lambda: [0, 0, 0])
    luminance: float = 0.0
    color_name: str = ""
    is_dark: bool = True
    point_norm: list[int] = field(default_factory=lambda: [0, 0])
    point_px: list[int] = field(default_factory=lambda: [0, 0])
    radius_px: int = 0
    sample_count: int = 0
    target_name: str = ""
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "rgb": self.rgb,
            "hex": self.hex,
            "hsl": self.hsl,
            "luminance": self.luminance,
            "color_name": self.color_name,
            "is_dark": self.is_dark,
            "point_norm": self.point_norm,
            "point_px": self.point_px,
            "radius_px": self.radius_px,
            "sample_count": self.sample_count,
            "target_name": self.target_name,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_PIXEL_COLOR_ALLOWED = frozenset(
    ("kind", "x", "y", "target", "match_mode", "index", "radius_px", "expect_hex", "expect_color_name", "tolerance")
)


def parse_read_pixel_color_spec(raw: dict[str, Any], *, index: int = 0) -> ReadPixelColorSpec:
    """Strictly validates a `read_pixel_color` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_PIXEL_COLOR_ALLOWED):
        extra = sorted(raw.keys() - _READ_PIXEL_COLOR_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    x_val: int | None = None
    y_val: int | None = None
    x_raw = raw.get("x")
    y_raw = raw.get("y")
    if x_raw is not None or y_raw is not None:
        if x_raw is None or y_raw is None:
            raise ValueError(f"Validation failed at 'actions[{index}]': both 'x' and 'y' must be provided together")
        if (type(x_raw) is not int and (isinstance(x_raw, bool) or not isinstance(x_raw, int))) or x_raw < 0 or x_raw > 1000:
            raise ValueError(f"Validation failed at 'actions[{index}].x': integer in [0, 1000] required")
        if (type(y_raw) is not int and (isinstance(y_raw, bool) or not isinstance(y_raw, int))) or y_raw < 0 or y_raw > 1000:
            raise ValueError(f"Validation failed at 'actions[{index}].y': integer in [0, 1000] required")
        x_val = x_raw if type(x_raw) is int else int(x_raw)
        y_val = y_raw if type(y_raw) is int else int(y_raw)
        if len(raw) <= (3 if "kind" in raw else 2):
            return _new_read_pixel_color_spec(x_val, y_val, "", "contains", 0, 0, "", "", 16)

    target = ""
    if "target" in raw:
        v = raw["target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                target = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    if not target and (x_val is None or y_val is None):
        raise ValueError(f"Validation failed at 'actions[{index}]': provide either 'target' or ('x', 'y')")

    mm = "contains"
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )

    idx_v = 0
    if "index" in raw:
        v = raw["index"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_v = v if type(v) is int else int(v)

    rad = 0
    if "radius_px" in raw:
        v = raw["radius_px"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 25:
            raise ValueError(f"Validation failed at 'actions[{index}].radius_px': integer in [0, 25] required")
        rad = v if type(v) is int else int(v)

    exp_hex = ""
    if "expect_hex" in raw:
        v = raw["expect_hex"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_hex': string required")
            vs = v.strip()
            if vs:
                m = _HEX_COLOR_RX.match(vs)
                if not m:
                    raise ValueError(f"Validation failed at 'actions[{index}].expect_hex': expected '#RRGGBB' hex color")
                exp_hex = "#" + m.group(1).upper()

    exp_cname = ""
    if "expect_color_name" in raw:
        v = raw["expect_color_name"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_color_name': string required")
            exp_cname = v.strip().lower()
            if exp_cname and exp_cname not in _VALID_COLOR_NAMES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_color_name': must be one of {sorted(_VALID_COLOR_NAMES)}"
                )

    tol = 16
    if "tolerance" in raw:
        v = raw["tolerance"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 255:
            raise ValueError(f"Validation failed at 'actions[{index}].tolerance': integer in [0, 255] required")
        tol = v if type(v) is int else int(v)

    return _new_read_pixel_color_spec(x_val, y_val, target, mm, idx_v, rad, exp_hex, exp_cname, tol)


def _default_native_sample_pixel(px_x: int, px_y: int, radius_px: int) -> tuple[int, int, int, int] | None:
    try:
        from veripane_core_py.uia import sample_screen_pixel_color

        return sample_screen_pixel_color(px_x, px_y, radius_px=radius_px)
    except Exception:
        return None


async def execute_read_pixel_color(
    spec: ReadPixelColorSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    sample_pixel_fn: Callable[[int, int, int], tuple[int, int, int, int] | None] | None = None,
) -> ReadPixelColorOutcome:
    """Zero-screenshot screen pixel / UIA-target color sampler with Tier-3 shield & assertions."""
    from veripane_brain.text_grounding import ClickTextSpec, select_best_uia_match

    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadPixelColorOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_pixel_color: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    need_uia = bool(spec.target)
    uia0 = await ipc.request_uia(max_elements=140 if need_uia else 0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Hard-block Tier-3 foreground windows BEFORE reading even 1 pixel from screen!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text=spec.target,
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadPixelColorOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_pixel_color blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    xn: int
    yn: int
    target_name = ""
    if spec.target:
        els = list(uia0.elements) if (uia0 is not None and uia0.elements) else []
        compiled_rx = re.compile(spec.target, re.IGNORECASE) if spec.match_mode == "regex" else None
        matched_el, _ = select_best_uia_match(
            els,
            ClickTextSpec(
                text=spec.target,
                source="uia",
                match_mode=spec.match_mode,
                index=spec.index,
                compiled_regex=compiled_rx,
            ),
        )
        if matched_el is None:
            elapsed = _ms()
            return ReadPixelColorOutcome(
                ok=False,
                status="target_not_found",
                foreground=fg_dict,
                error_code="pixel_target_not_found",
                reason=f"read_pixel_color target {spec.target!r} not found in foreground UIA ({elapsed:.2f} ms)",
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        if (matched_el.control_type or "").lower() == "passwordbox":
            return ReadPixelColorOutcome(
                ok=False,
                status="denied",
                foreground=fg_dict,
                redacted=True,
                error_code="tier3_password_control",
                tier=AuthTier.TIER_3_NEVER_TOUCH.value,
                rule_id="tier3_password_control",
                reason="read_pixel_color blocked: target is a Tier-3 PasswordBox",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )
        x1, y1, x2, y2 = matched_el.bbox_norm
        xn = (int(x1) + int(x2)) >> 1
        yn = (int(y1) + int(y2)) >> 1
        target_name = matched_el.name or spec.target
    else:
        assert spec.x is not None and spec.y is not None
        xn, yn = spec.x, spec.y

    # Convert normalized [0, 1000] point to physical screen pixels
    if mon_info is not None:
        m_left = int(getattr(mon_info, "left", 0))
        m_top = int(getattr(mon_info, "top", 0))
        m_w = max(1, int(getattr(mon_info, "width", 1920)))
        m_h = max(1, int(getattr(mon_info, "height", 1080)))
    else:
        m_left, m_top, m_w, m_h = 0, 0, 1920, 1080
    px_x = m_left + round((xn / 1000.0) * (m_w - 1))
    px_y = m_top + round((yn / 1000.0) * (m_h - 1))

    sampler = sample_pixel_fn if sample_pixel_fn is not None else _default_native_sample_pixel
    sample = await asyncio.to_thread(sampler, px_x, px_y, spec.radius_px)
    if sample is None:
        elapsed = _ms()
        return ReadPixelColorOutcome(
            ok=False,
            status="sample_failed",
            point_norm=[xn, yn],
            point_px=[px_x, px_y],
            radius_px=spec.radius_px,
            target_name=target_name,
            foreground=fg_dict,
            error_code="pixel_sample_failed",
            reason=f"read_pixel_color failed sampling pixel at ({px_x}, {px_y}) ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    r, g, b, cnt = int(sample[0]), int(sample[1]), int(sample[2]), int(sample[3])
    hex_str = f"#{r:02X}{g:02X}{b:02X}"
    hsl, lum, cname, is_dark = rgb_to_hsl_and_name(r, g, b)
    elapsed = _ms()

    if spec.expect_hex:
        er = int(spec.expect_hex[1:3], 16)
        eg = int(spec.expect_hex[3:5], 16)
        eb = int(spec.expect_hex[5:7], 16)
        max_delta = max(abs(r - er), abs(g - eg), abs(b - eb))
        if max_delta > spec.tolerance:
            return ReadPixelColorOutcome(
                ok=False,
                status="assertion_failed",
                rgb=[r, g, b],
                hex=hex_str,
                hsl=hsl,
                luminance=lum,
                color_name=cname,
                is_dark=is_dark,
                point_norm=[xn, yn],
                point_px=[px_x, px_y],
                radius_px=spec.radius_px,
                sample_count=cnt,
                target_name=target_name,
                foreground=fg_dict,
                error_code="pixel_color_assertion_failed",
                reason=(
                    f"read_pixel_color expected {spec.expect_hex} (±{spec.tolerance}), "
                    f"got {hex_str} (max_delta={max_delta}, {elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )

    if spec.expect_color_name and cname != spec.expect_color_name:
        return ReadPixelColorOutcome(
            ok=False,
            status="assertion_failed",
            rgb=[r, g, b],
            hex=hex_str,
            hsl=hsl,
            luminance=lum,
            color_name=cname,
            is_dark=is_dark,
            point_norm=[xn, yn],
            point_px=[px_x, px_y],
            radius_px=spec.radius_px,
            sample_count=cnt,
            target_name=target_name,
            foreground=fg_dict,
            error_code="pixel_color_assertion_failed",
            reason=(
                f"read_pixel_color expected color_name={spec.expect_color_name!r}, "
                f"got {cname!r} ({hex_str}, {elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    return ReadPixelColorOutcome(
        ok=True,
        status="ok",
        rgb=[r, g, b],
        hex=hex_str,
        hsl=hsl,
        luminance=lum,
        color_name=cname,
        is_dark=is_dark,
        point_norm=[xn, yn],
        point_px=[px_x, px_y],
        radius_px=spec.radius_px,
        sample_count=cnt,
        target_name=target_name,
        foreground=fg_dict,
        reason=(
            f"read_pixel_color at norm=({xn},{yn}) sampled {hex_str} ({cname}, "
            f"lum={lum}, n={cnt}) in {elapsed:.2f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 39th Zero-Coordinate Primitive: `read_progress_bar` (Read-Only Safe!)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadProgressBarSpec:
    target: str = ""
    match_mode: str = "contains"
    max_items: int = 16
    require_found: bool = False
    expect_min_percent: float | None = None
    expect_max_percent: float | None = None


_RPB_S0 = ReadProgressBarSpec.target.__set__
_RPB_S1 = ReadProgressBarSpec.match_mode.__set__
_RPB_S2 = ReadProgressBarSpec.max_items.__set__
_RPB_S3 = ReadProgressBarSpec.require_found.__set__
_RPB_S4 = ReadProgressBarSpec.expect_min_percent.__set__
_RPB_S5 = ReadProgressBarSpec.expect_max_percent.__set__


def _new_read_progress_bar_spec(
    target: str,
    match_mode: str,
    max_items: int,
    require_found: bool,
    expect_min_percent: float | None,
    expect_max_percent: float | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadProgressBarSpec,
    _s0: Any = _RPB_S0,
    _s1: Any = _RPB_S1,
    _s2: Any = _RPB_S2,
    _s3: Any = _RPB_S3,
    _s4: Any = _RPB_S4,
    _s5: Any = _RPB_S5,
) -> ReadProgressBarSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, match_mode)
    _s2(obj, max_items)
    _s3(obj, require_found)
    _s4(obj, expect_min_percent)
    _s5(obj, expect_max_percent)
    return obj


@dataclass(slots=True)
class ReadProgressBarOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    count: int = 0
    primary_percent: float | None = None
    any_indeterminate: bool = False
    items: list[dict[str, Any]] = field(default_factory=list)
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "count": self.count,
            "primary_percent": self.primary_percent,
            "any_indeterminate": self.any_indeterminate,
            "items": self.items,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_PROGRESS_BAR_ALLOWED = frozenset(
    ("kind", "target", "match_mode", "max_items", "require_found", "expect_min_percent", "expect_max_percent")
)


def parse_read_progress_bar_spec(raw: dict[str, Any], *, index: int = 0) -> ReadProgressBarSpec:
    """Strictly validates a `read_progress_bar` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_PROGRESS_BAR_ALLOWED):
        extra = sorted(raw.keys() - _READ_PROGRESS_BAR_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_progress_bar_spec("", "contains", 16, False, None, None)

    target = ""
    if "target" in raw:
        v = raw["target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                target = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")
        if len(raw) == 2 and "kind" in raw:
            return _new_read_progress_bar_spec(target, "contains", 16, False, None, None)

    mm = "contains"
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if mm == "regex" and target:
            try:
                re.compile(target, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex: {exc}") from exc

    max_it = 16
    if "max_items" in raw:
        v = raw["max_items"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 40:
            raise ValueError(f"Validation failed at 'actions[{index}].max_items': integer in [1, 40] required")
        max_it = v if type(v) is int else int(v)

    req_f = False
    if "require_found" in raw:
        req_f = raw["require_found"]
        if type(req_f) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_found': boolean required")

    min_p: float | None = None
    if "expect_min_percent" in raw:
        v = raw["expect_min_percent"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_percent': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_percent': number in [0, 100] required"
                )
            min_p = fv

    max_p: float | None = None
    if "expect_max_percent" in raw:
        v = raw["expect_max_percent"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_percent': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_percent': number in [0, 100] required"
                )
            max_p = fv

    if min_p is not None and max_p is not None and min_p > max_p:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': expect_min_percent must be <= expect_max_percent"
        )

    return _new_read_progress_bar_spec(target, mm, max_it, req_f, min_p, max_p)


def _default_native_progress_bars(fg_hwnd: int, monitor: Any, spec: ReadProgressBarSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_com_uia_progress_bars

        return read_com_uia_progress_bars(fg_hwnd, monitor, max_items=spec.max_items)
    except Exception:
        return None


def _matches_progress_target(item: dict[str, Any], target: str, match_mode: str, rx: re.Pattern[str] | None) -> bool:
    cands = (
        str(item.get("name") or ""),
        str(item.get("automation_id") or ""),
        str(item.get("value_text") or ""),
    )
    t_low = target.lower()
    for c in cands:
        if not c:
            continue
        if match_mode == "contains":
            if t_low in c.lower():
                return True
        elif match_mode == "exact":
            if c.strip().lower() == t_low:
                return True
        elif rx is not None and rx.search(c):
            return True
    return False


async def execute_read_progress_bar(
    spec: ReadProgressBarSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_progress_bar_fn: Callable[[int, Any, ReadProgressBarSpec], dict[str, Any] | None] | None = None,
) -> ReadProgressBarOutcome:
    """Zero-screenshot COM UIA + Win32 ProgressBar inspector with Tier-3 shield & % assertions."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadProgressBarOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_progress_bar: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Hard-block Tier-3 foreground windows BEFORE touching COM UIA or Win32 child handles!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text=spec.target,
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadProgressBarOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_progress_bar blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    if not fg_hwnd:
        elapsed = _ms()
        return ReadProgressBarOutcome(
            ok=not spec.require_found,
            status="not_found",
            found=False,
            foreground=fg_dict,
            error_code="progress_bar_not_found" if spec.require_found else "",
            reason=f"read_progress_bar: no active foreground window ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    reader = native_progress_bar_fn if native_progress_bar_fn is not None else _default_native_progress_bars
    raw_res = await asyncio.to_thread(reader, fg_hwnd, mon_info, spec)
    raw_items = list(raw_res.get("items") or []) if isinstance(raw_res, dict) else []

    # Scrub any high-confidence secret patterns in name / value_text
    scrubbed_items: list[dict[str, Any]] = []
    any_redacted = False
    for it in raw_items:
        nm_s = str(it.get("name") or "")
        vt_s = str(it.get("value_text") or "")
        if nm_s and contains_sensitive_secret(nm_s):
            nm_s = "[REDACTED]"
            any_redacted = True
        if vt_s and contains_sensitive_secret(vt_s):
            vt_s = "[REDACTED]"
            any_redacted = True
        item_out = dict(it)
        item_out["name"] = nm_s
        item_out["value_text"] = vt_s
        scrubbed_items.append(item_out)

    if spec.target:
        rx = re.compile(spec.target, re.IGNORECASE) if spec.match_mode == "regex" else None
        filtered = [it for it in scrubbed_items if _matches_progress_target(it, spec.target, spec.match_mode, rx)]
    else:
        filtered = scrubbed_items

    filtered = filtered[: spec.max_items]
    found = len(filtered) > 0
    primary_pct: float | None = None
    for it in filtered:
        if it.get("percent") is not None:
            primary_pct = float(it["percent"])
            break
    any_indet = any(bool(it.get("is_indeterminate")) for it in filtered)
    elapsed = _ms()

    if not found:
        need_fail = bool(spec.require_found or spec.expect_min_percent is not None or spec.expect_max_percent is not None)
        return ReadProgressBarOutcome(
            ok=not need_fail,
            status="not_found",
            found=False,
            count=0,
            primary_percent=None,
            any_indeterminate=False,
            items=[],
            foreground=fg_dict,
            redacted=any_redacted,
            error_code="progress_bar_not_found" if need_fail else "",
            reason=f"read_progress_bar found 0 matching progress bars ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    if spec.expect_min_percent is not None:
        if primary_pct is None or primary_pct < spec.expect_min_percent:
            return ReadProgressBarOutcome(
                ok=False,
                status="assertion_failed",
                found=True,
                count=len(filtered),
                primary_percent=primary_pct,
                any_indeterminate=any_indet,
                items=filtered,
                foreground=fg_dict,
                redacted=any_redacted,
                error_code="progress_bar_assertion_failed",
                reason=(
                    f"read_progress_bar expected >= {spec.expect_min_percent}%, "
                    f"got {primary_pct!r} ({elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )

    if spec.expect_max_percent is not None:
        if primary_pct is None or primary_pct > spec.expect_max_percent:
            return ReadProgressBarOutcome(
                ok=False,
                status="assertion_failed",
                found=True,
                count=len(filtered),
                primary_percent=primary_pct,
                any_indeterminate=any_indet,
                items=filtered,
                foreground=fg_dict,
                redacted=any_redacted,
                error_code="progress_bar_assertion_failed",
                reason=(
                    f"read_progress_bar expected <= {spec.expect_max_percent}%, "
                    f"got {primary_pct!r} ({elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )

    return ReadProgressBarOutcome(
        ok=True,
        status="ok",
        found=True,
        count=len(filtered),
        primary_percent=primary_pct,
        any_indeterminate=any_indet,
        items=filtered,
        foreground=fg_dict,
        redacted=any_redacted,
        reason=(
            f"read_progress_bar found {len(filtered)} bar(s) "
            f"(primary_percent={primary_pct}, any_indeterminate={any_indet}) in {elapsed:.2f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 40th Zero-Coordinate Primitive (Milestone!): `read_tooltip` (Read-Only Safe!)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadTooltipSpec:
    max_items: int = 12
    require_found: bool = False
    expect_contains: str = ""


_RTT_S0 = ReadTooltipSpec.max_items.__set__
_RTT_S1 = ReadTooltipSpec.require_found.__set__
_RTT_S2 = ReadTooltipSpec.expect_contains.__set__


def _new_read_tooltip_spec(
    max_items: int,
    require_found: bool,
    expect_contains: str,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadTooltipSpec,
    _s0: Any = _RTT_S0,
    _s1: Any = _RTT_S1,
    _s2: Any = _RTT_S2,
) -> ReadTooltipSpec:
    obj = _new(_cls)
    _s0(obj, max_items)
    _s1(obj, require_found)
    _s2(obj, expect_contains)
    return obj


@dataclass(slots=True)
class ReadTooltipOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    count: int = 0
    primary_text: str = ""
    texts: list[str] = field(default_factory=list)
    items: list[dict[str, Any]] = field(default_factory=list)
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "count": self.count,
            "primary_text": self.primary_text,
            "texts": self.texts,
            "items": self.items,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_TOOLTIP_ALLOWED = frozenset(("kind", "max_items", "require_found", "expect_contains"))


def parse_read_tooltip_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTooltipSpec:
    """Strictly validates a `read_tooltip` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_TOOLTIP_ALLOWED):
        extra = sorted(raw.keys() - _READ_TOOLTIP_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_tooltip_spec(12, False, "")

    max_it = 12
    if "max_items" in raw:
        v = raw["max_items"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 30:
            raise ValueError(f"Validation failed at 'actions[{index}].max_items': integer in [1, 30] required")
        max_it = v if type(v) is int else int(v)

    req_f = False
    if "require_found" in raw:
        req_f = raw["require_found"]
        if type(req_f) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_found': boolean required")

    exp_c = ""
    if "expect_contains" in raw:
        v = raw["expect_contains"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp_c = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_contains': string required")

    return _new_read_tooltip_spec(max_it, req_f, exp_c)


def _default_native_tooltips(fg_hwnd: int, monitor: Any, spec: ReadTooltipSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_com_uia_tooltips

        return read_com_uia_tooltips(fg_hwnd, monitor, max_items=spec.max_items)
    except Exception:
        return None


async def execute_read_tooltip(
    spec: ReadTooltipSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_tooltip_fn: Callable[[int, Any, ReadTooltipSpec], dict[str, Any] | None] | None = None,
) -> ReadTooltipOutcome:
    """Zero-screenshot active Windows ToolTip reader (`tooltips_class32` + COM UIA `50022`) with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadTooltipOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_tooltip: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE touching Win32 EnumWindows or COM UIA!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadTooltipOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_tooltip blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_tooltip_fn if native_tooltip_fn is not None else _default_native_tooltips
    raw_res = await asyncio.to_thread(reader, fg_hwnd, mon_info, spec)
    raw_items = list(raw_res.get("items") or []) if isinstance(raw_res, dict) else []

    clean_items: list[dict[str, Any]] = []
    texts: list[str] = []
    any_redacted = False
    for it in raw_items[: spec.max_items]:
        txt = str(it.get("text") or "").strip()
        if not txt:
            continue
        if contains_sensitive_secret(txt):
            txt = "[REDACTED]"
            any_redacted = True
        d = dict(it)
        d["text"] = txt
        clean_items.append(d)
        texts.append(txt)

    found = len(clean_items) > 0
    primary_text = texts[0] if texts else ""
    elapsed = _ms()

    if not found:
        need_fail = bool(spec.require_found or spec.expect_contains)
        return ReadTooltipOutcome(
            ok=not need_fail,
            status="not_found",
            found=False,
            count=0,
            primary_text="",
            texts=[],
            items=[],
            foreground=fg_dict,
            redacted=any_redacted,
            error_code="tooltip_not_found" if need_fail else "",
            reason=f"read_tooltip: no active tooltip visible ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    if spec.expect_contains:
        joined_low = " | ".join(texts).lower()
        if spec.expect_contains.lower() not in joined_low:
            return ReadTooltipOutcome(
                ok=False,
                status="assertion_failed",
                found=True,
                count=len(clean_items),
                primary_text=primary_text,
                texts=texts,
                items=clean_items,
                foreground=fg_dict,
                redacted=any_redacted,
                error_code="tooltip_assertion_failed",
                reason=(
                    f"read_tooltip expected substring {spec.expect_contains!r}, "
                    f"got {primary_text!r} ({elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )

    return ReadTooltipOutcome(
        ok=True,
        status="ok",
        found=True,
        count=len(clean_items),
        primary_text=primary_text,
        texts=texts,
        items=clean_items,
        foreground=fg_dict,
        redacted=any_redacted,
        reason=f"read_tooltip captured {len(clean_items)} tooltip(s) ({primary_text[:60]!r}) in {elapsed:.2f} ms",
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 41st Zero-Coordinate Primitive: `read_scroll_position` (Read-Only Safe!)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadScrollPositionSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"
    index: int = 0
    require_scrollable: bool = False
    expect_at_top: bool | None = None
    expect_at_bottom: bool | None = None
    expect_min_vertical_percent: float | None = None
    expect_max_vertical_percent: float | None = None


_RSP_S0 = ReadScrollPositionSpec.target.__set__
_RSP_S1 = ReadScrollPositionSpec.control_type.__set__
_RSP_S2 = ReadScrollPositionSpec.automation_id.__set__
_RSP_S3 = ReadScrollPositionSpec.match_mode.__set__
_RSP_S4 = ReadScrollPositionSpec.index.__set__
_RSP_S5 = ReadScrollPositionSpec.require_scrollable.__set__
_RSP_S6 = ReadScrollPositionSpec.expect_at_top.__set__
_RSP_S7 = ReadScrollPositionSpec.expect_at_bottom.__set__
_RSP_S8 = ReadScrollPositionSpec.expect_min_vertical_percent.__set__
_RSP_S9 = ReadScrollPositionSpec.expect_max_vertical_percent.__set__


def _new_read_scroll_position_spec(
    target: str,
    control_type: str,
    automation_id: str,
    match_mode: str,
    index: int,
    require_scrollable: bool,
    expect_at_top: bool | None,
    expect_at_bottom: bool | None,
    expect_min_vertical_percent: float | None,
    expect_max_vertical_percent: float | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadScrollPositionSpec,
    _s0: Any = _RSP_S0,
    _s1: Any = _RSP_S1,
    _s2: Any = _RSP_S2,
    _s3: Any = _RSP_S3,
    _s4: Any = _RSP_S4,
    _s5: Any = _RSP_S5,
    _s6: Any = _RSP_S6,
    _s7: Any = _RSP_S7,
    _s8: Any = _RSP_S8,
    _s9: Any = _RSP_S9,
) -> ReadScrollPositionSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, control_type)
    _s2(obj, automation_id)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, require_scrollable)
    _s6(obj, expect_at_top)
    _s7(obj, expect_at_bottom)
    _s8(obj, expect_min_vertical_percent)
    _s9(obj, expect_max_vertical_percent)
    return obj


@dataclass(slots=True)
class ReadScrollPositionOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "not_scrollable" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    source: str = "none"
    target_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    vertical_percent: float | None = None
    horizontal_percent: float | None = None
    vertical_view_size: float | None = None
    horizontal_view_size: float | None = None
    vertically_scrollable: bool = False
    horizontally_scrollable: bool = False
    is_at_top: bool = True
    is_at_bottom: bool = True
    is_at_left: bool = True
    is_at_right: bool = True
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found": self.found,
            "source": self.source,
            "target_name": self.target_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "vertical_percent": self.vertical_percent,
            "horizontal_percent": self.horizontal_percent,
            "vertical_view_size": self.vertical_view_size,
            "horizontal_view_size": self.horizontal_view_size,
            "vertically_scrollable": self.vertically_scrollable,
            "horizontally_scrollable": self.horizontally_scrollable,
            "is_at_top": self.is_at_top,
            "is_at_bottom": self.is_at_bottom,
            "is_at_left": self.is_at_left,
            "is_at_right": self.is_at_right,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_SCROLL_POSITION_ALLOWED = frozenset(
    (
        "kind",
        "target",
        "control_type",
        "automation_id",
        "match_mode",
        "index",
        "require_scrollable",
        "expect_at_top",
        "expect_at_bottom",
        "expect_min_vertical_percent",
        "expect_max_vertical_percent",
    )
)


def parse_read_scroll_position_spec(raw: dict[str, Any], *, index: int = 0) -> ReadScrollPositionSpec:
    """Strictly validates a `read_scroll_position` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_SCROLL_POSITION_ALLOWED):
        extra = sorted(raw.keys() - _READ_SCROLL_POSITION_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_scroll_position_spec("", "", "", "contains", 0, False, None, None, None, None)

    target = ""
    if "target" in raw:
        v = raw["target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                target = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    control_type = ""
    if "control_type" in raw:
        v = raw["control_type"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                control_type = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].control_type': string required")

    automation_id = ""
    if "automation_id" in raw:
        v = raw["automation_id"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                automation_id = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].automation_id': string required")

    mm = "contains"
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if mm == "regex" and target:
            try:
                re.compile(target, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex: {exc}") from exc

    idx_v = 0
    if "index" in raw:
        v = raw["index"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 30:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 30] required")
        idx_v = v if type(v) is int else int(v)

    req_s = False
    if "require_scrollable" in raw:
        req_s = raw["require_scrollable"]
        if type(req_s) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_scrollable': boolean required")

    exp_top: bool | None = None
    if "expect_at_top" in raw:
        v = raw["expect_at_top"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_at_top': boolean required")
            exp_top = v

    exp_bot: bool | None = None
    if "expect_at_bottom" in raw:
        v = raw["expect_at_bottom"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_at_bottom': boolean required")
            exp_bot = v

    min_v: float | None = None
    if "expect_min_vertical_percent" in raw:
        v = raw["expect_min_vertical_percent"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_vertical_percent': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_vertical_percent': number in [0, 100] required"
                )
            min_v = fv

    max_v: float | None = None
    if "expect_max_vertical_percent" in raw:
        v = raw["expect_max_vertical_percent"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_vertical_percent': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_vertical_percent': number in [0, 100] required"
                )
            max_v = fv

    if min_v is not None and max_v is not None and min_v > max_v:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': expect_min_vertical_percent must be <= expect_max_vertical_percent"
        )

    return _new_read_scroll_position_spec(target, control_type, automation_id, mm, idx_v, req_s, exp_top, exp_bot, min_v, max_v)


def _default_native_scroll_position(
    fg_hwnd: int, monitor: Any, spec: ReadScrollPositionSpec
) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_com_uia_scroll_position

        return read_com_uia_scroll_position(
            fg_hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            index=spec.index,
        )
    except Exception:
        return None


async def execute_read_scroll_position(
    spec: ReadScrollPositionSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_scroll_pos_fn: Callable[[int, Any, ReadScrollPositionSpec], dict[str, Any] | None] | None = None,
) -> ReadScrollPositionOutcome:
    """Zero-screenshot COM UIA ScrollPattern + Win32 GetScrollInfo position reader with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadScrollPositionOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_scroll_position: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE touching COM UIA or Win32 child handles!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text=spec.target,
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadScrollPositionOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_scroll_position blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_scroll_pos_fn if native_scroll_pos_fn is not None else _default_native_scroll_position
    raw = await asyncio.to_thread(reader, fg_hwnd, mon_info, spec)
    has_assertions = any(
        x is not None
        for x in (
            spec.expect_at_top,
            spec.expect_at_bottom,
            spec.expect_min_vertical_percent,
            spec.expect_max_vertical_percent,
        )
    )
    if not isinstance(raw, dict) or not bool(raw.get("found", False)):
        elapsed = _ms()
        need_fail = bool(spec.require_scrollable or has_assertions)
        return ReadScrollPositionOutcome(
            ok=not need_fail,
            status="not_found",
            found=False,
            foreground=fg_dict,
            error_code="scroll_container_not_found" if need_fail else "",
            reason=f"read_scroll_position: no scrollable container found ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    t_name = str(raw.get("target_name") or "")
    redacted = False
    if t_name and contains_sensitive_secret(t_name):
        t_name = "[REDACTED]"
        redacted = True

    v_pct = float(raw["vertical_percent"]) if raw.get("vertical_percent") is not None else None
    h_pct = float(raw["horizontal_percent"]) if raw.get("horizontal_percent") is not None else None
    v_view = float(raw["vertical_view_size"]) if raw.get("vertical_view_size") is not None else None
    h_view = float(raw["horizontal_view_size"]) if raw.get("horizontal_view_size") is not None else None
    v_scroll = bool(raw.get("vertically_scrollable", False))
    h_scroll = bool(raw.get("horizontally_scrollable", False))
    is_top = bool(raw.get("is_at_top", (v_pct is None) or (v_pct <= 0.5)))
    is_bot = bool(raw.get("is_at_bottom", (v_pct is None) or (v_pct >= 99.5)))
    is_left = bool(raw.get("is_at_left", (h_pct is None) or (h_pct <= 0.5)))
    is_right = bool(raw.get("is_at_right", (h_pct is None) or (h_pct >= 99.5)))
    elapsed = _ms()

    common_kw: dict[str, Any] = {
        "found": True,
        "source": str(raw.get("source") or "com_uia_scroll_pattern"),
        "target_name": t_name,
        "control_type": str(raw.get("control_type") or ""),
        "automation_id": str(raw.get("automation_id") or ""),
        "bbox_norm": list(raw.get("bbox_norm") or [0, 0, 0, 0]),
        "vertical_percent": v_pct,
        "horizontal_percent": h_pct,
        "vertical_view_size": v_view,
        "horizontal_view_size": h_view,
        "vertically_scrollable": v_scroll,
        "horizontally_scrollable": h_scroll,
        "is_at_top": is_top,
        "is_at_bottom": is_bot,
        "is_at_left": is_left,
        "is_at_right": is_right,
        "foreground": fg_dict,
        "redacted": redacted,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.require_scrollable and not (v_scroll or h_scroll):
        return ReadScrollPositionOutcome(
            ok=False,
            status="not_scrollable",
            error_code="scroll_not_scrollable",
            reason=f"read_scroll_position: container {t_name!r} is not scrollable ({elapsed:.2f} ms)",
            **common_kw,
        )

    if spec.expect_at_top is not None and is_top != spec.expect_at_top:
        return ReadScrollPositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="scroll_position_assertion_failed",
            reason=f"read_scroll_position expected is_at_top={spec.expect_at_top}, got {is_top} (v={v_pct}%, {elapsed:.2f} ms)",
            **common_kw,
        )

    if spec.expect_at_bottom is not None and is_bot != spec.expect_at_bottom:
        return ReadScrollPositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="scroll_position_assertion_failed",
            reason=f"read_scroll_position expected is_at_bottom={spec.expect_at_bottom}, got {is_bot} (v={v_pct}%, {elapsed:.2f} ms)",
            **common_kw,
        )

    if spec.expect_min_vertical_percent is not None:
        if v_pct is None or v_pct < spec.expect_min_vertical_percent:
            return ReadScrollPositionOutcome(
                ok=False,
                status="assertion_failed",
                error_code="scroll_position_assertion_failed",
                reason=(
                    f"read_scroll_position expected vertical_percent >= {spec.expect_min_vertical_percent}%, "
                    f"got {v_pct!r} ({elapsed:.2f} ms)"
                ),
                **common_kw,
            )

    if spec.expect_max_vertical_percent is not None:
        if v_pct is None or v_pct > spec.expect_max_vertical_percent:
            return ReadScrollPositionOutcome(
                ok=False,
                status="assertion_failed",
                error_code="scroll_position_assertion_failed",
                reason=(
                    f"read_scroll_position expected vertical_percent <= {spec.expect_max_vertical_percent}%, "
                    f"got {v_pct!r} ({elapsed:.2f} ms)"
                ),
                **common_kw,
            )

    return ReadScrollPositionOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_scroll_position({t_name or common_kw['control_type']!r}): "
            f"v={v_pct}% (view={v_view}%), h={h_pct}%, top={is_top}, bottom={is_bot} in {elapsed:.2f} ms"
        ),
        **common_kw,
    )


# ---------------------------------------------------------------------------
# 42nd Zero-Coordinate Primitive: `read_cursor_state` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_VALID_CURSOR_SHAPES = frozenset(
    {
        "arrow",
        "ibeam",
        "wait",
        "cross",
        "uparrow",
        "sizenwse",
        "sizenesw",
        "sizewe",
        "sizens",
        "sizeall",
        "no",
        "hand",
        "appstarting",
        "help",
        "custom",
        "hidden",
    }
)


@dataclass(frozen=True, slots=True)
class ReadCursorStateSpec:
    expect_shape: str = ""
    expect_not_busy: bool = False
    expect_visible: bool | None = None


_RCUR_S0 = ReadCursorStateSpec.expect_shape.__set__
_RCUR_S1 = ReadCursorStateSpec.expect_not_busy.__set__
_RCUR_S2 = ReadCursorStateSpec.expect_visible.__set__


def _new_read_cursor_state_spec(
    expect_shape: str,
    expect_not_busy: bool,
    expect_visible: bool | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadCursorStateSpec,
    _s0: Any = _RCUR_S0,
    _s1: Any = _RCUR_S1,
    _s2: Any = _RCUR_S2,
) -> ReadCursorStateSpec:
    obj = _new(_cls)
    _s0(obj, expect_shape)
    _s1(obj, expect_not_busy)
    _s2(obj, expect_visible)
    return obj


@dataclass(slots=True)
class ReadCursorStateOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "read_failed" | "denied" | "blocked_by_emergency_stop"
    is_visible: bool = False
    is_suppressed: bool = False
    shape: str = "custom"
    point_norm: list[int] = field(default_factory=lambda: [0, 0])
    point_px: list[int] = field(default_factory=lambda: [0, 0])
    monitor_index: int = 0
    is_busy: bool = False
    is_clickable: bool = False
    is_text_input: bool = False
    is_resize: bool = False
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "is_visible": self.is_visible,
            "is_suppressed": self.is_suppressed,
            "shape": self.shape,
            "point_norm": self.point_norm,
            "point_px": self.point_px,
            "monitor_index": self.monitor_index,
            "is_busy": self.is_busy,
            "is_clickable": self.is_clickable,
            "is_text_input": self.is_text_input,
            "is_resize": self.is_resize,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_CURSOR_STATE_ALLOWED = frozenset(("kind", "expect_shape", "expect_not_busy", "expect_visible"))


def parse_read_cursor_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadCursorStateSpec:
    """Strictly validates a `read_cursor_state` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_CURSOR_STATE_ALLOWED):
        extra = sorted(raw.keys() - _READ_CURSOR_STATE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= 1:
        return _new_read_cursor_state_spec("", False, None)

    sh = ""
    if "expect_shape" in raw:
        v = raw["expect_shape"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_shape': string required")
            sh = v if v in _VALID_CURSOR_SHAPES else v.strip().lower()
            if sh and sh not in _VALID_CURSOR_SHAPES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_shape': must be one of {sorted(_VALID_CURSOR_SHAPES)}"
                )

    nb = False
    if "expect_not_busy" in raw:
        nb = raw["expect_not_busy"]
        if type(nb) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_not_busy': boolean required")

    vis: bool | None = None
    if "expect_visible" in raw:
        v = raw["expect_visible"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_visible': boolean required")
            vis = v

    return _new_read_cursor_state_spec(sh, nb, vis)


def _default_native_cursor_state(monitor: Any) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_cursor_state

        return read_win32_cursor_state(monitor)
    except Exception:
        return None


async def execute_read_cursor_state(
    spec: ReadCursorStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_cursor_fn: Callable[[Any], dict[str, Any] | None] | None = None,
) -> ReadCursorStateOutcome:
    """Zero-screenshot Win32 `GetCursorInfo` cursor shape & busy-state inspector with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadCursorStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_cursor_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE reading live cursor info!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadCursorStateOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_cursor_state blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_cursor_fn if native_cursor_fn is not None else _default_native_cursor_state
    raw = await asyncio.to_thread(reader, mon_info)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadCursorStateOutcome(
            ok=False,
            status="read_failed",
            foreground=fg_dict,
            error_code="cursor_state_read_failed",
            reason=f"read_cursor_state: GetCursorInfo unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    shape = str(raw.get("shape") or "custom").lower()
    is_vis = bool(raw.get("is_visible", False))
    is_sup = bool(raw.get("is_suppressed", False))
    is_busy = bool(raw.get("is_busy", shape in ("wait", "appstarting")))
    is_click = bool(raw.get("is_clickable", shape == "hand"))
    is_text = bool(raw.get("is_text_input", shape == "ibeam"))
    is_resize = bool(raw.get("is_resize", shape in ("sizenwse", "sizenesw", "sizewe", "sizens")))
    pt_norm = list(raw.get("point_norm") or [0, 0])
    pt_px = list(raw.get("point_px") or [0, 0])
    mon_idx = int(raw.get("monitor_index") or 0)
    elapsed = _ms()

    common: dict[str, Any] = {
        "is_visible": is_vis,
        "is_suppressed": is_sup,
        "shape": shape,
        "point_norm": pt_norm,
        "point_px": pt_px,
        "monitor_index": mon_idx,
        "is_busy": is_busy,
        "is_clickable": is_click,
        "is_text_input": is_text,
        "is_resize": is_resize,
        "foreground": fg_dict,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_visible is not None and is_vis != spec.expect_visible:
        return ReadCursorStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cursor_state_assertion_failed",
            reason=f"read_cursor_state expected is_visible={spec.expect_visible}, got {is_vis} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_not_busy and is_busy:
        return ReadCursorStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cursor_state_busy",
            reason=f"read_cursor_state expected non-busy cursor, got {shape!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_shape and shape != spec.expect_shape:
        return ReadCursorStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cursor_state_assertion_failed",
            reason=f"read_cursor_state expected shape={spec.expect_shape!r}, got {shape!r} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadCursorStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_cursor_state: shape={shape!r}, pos_norm={pt_norm}, "
            f"busy={is_busy}, clickable={is_click} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 43rd Zero-Coordinate Primitive: `read_keyboard_state`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadKeyboardStateSpec:
    expect_caps_lock: bool | None = None
    expect_num_lock: bool | None = None
    expect_scroll_lock: bool | None = None
    expect_no_modifiers_pressed: bool = False
    expect_locale_prefix: str = ""
    expect_ime_open: bool | None = None


_RKS_S0 = ReadKeyboardStateSpec.expect_caps_lock.__set__
_RKS_S1 = ReadKeyboardStateSpec.expect_num_lock.__set__
_RKS_S2 = ReadKeyboardStateSpec.expect_scroll_lock.__set__
_RKS_S3 = ReadKeyboardStateSpec.expect_no_modifiers_pressed.__set__
_RKS_S4 = ReadKeyboardStateSpec.expect_locale_prefix.__set__
_RKS_S5 = ReadKeyboardStateSpec.expect_ime_open.__set__


def _new_read_keyboard_state_spec(
    expect_caps_lock: bool | None,
    expect_num_lock: bool | None,
    expect_scroll_lock: bool | None,
    expect_no_modifiers_pressed: bool,
    expect_locale_prefix: str,
    expect_ime_open: bool | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadKeyboardStateSpec,
    _s0: Any = _RKS_S0,
    _s1: Any = _RKS_S1,
    _s2: Any = _RKS_S2,
    _s3: Any = _RKS_S3,
    _s4: Any = _RKS_S4,
    _s5: Any = _RKS_S5,
) -> ReadKeyboardStateSpec:
    obj = _new(_cls)
    _s0(obj, expect_caps_lock)
    _s1(obj, expect_num_lock)
    _s2(obj, expect_scroll_lock)
    _s3(obj, expect_no_modifiers_pressed)
    _s4(obj, expect_locale_prefix)
    _s5(obj, expect_ime_open)
    return obj


@dataclass(slots=True)
class ReadKeyboardStateOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "read_failed" | "denied" | "blocked_by_emergency_stop"
    caps_lock: bool = False
    num_lock: bool = False
    scroll_lock: bool = False
    modifiers: dict[str, bool] = field(
        default_factory=lambda: {"ctrl": False, "shift": False, "alt": False, "win": False}
    )
    pressed_modifiers: list[str] = field(default_factory=list)
    any_modifier_pressed: bool = False
    hkl_hex: str = "0x00000000"
    lang_id: int = 0
    lang_id_hex: str = "0x0000"
    locale: str = ""
    language_name: str = ""
    ime_open: bool | None = None
    ime_native_mode: bool | None = None
    ime_fullshape: bool | None = None
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = "tier0_read"
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "caps_lock": self.caps_lock,
            "num_lock": self.num_lock,
            "scroll_lock": self.scroll_lock,
            "modifiers": dict(self.modifiers),
            "pressed_modifiers": list(self.pressed_modifiers),
            "any_modifier_pressed": self.any_modifier_pressed,
            "hkl_hex": self.hkl_hex,
            "lang_id": self.lang_id,
            "lang_id_hex": self.lang_id_hex,
            "locale": self.locale,
            "language_name": self.language_name,
            "ime_open": self.ime_open,
            "ime_native_mode": self.ime_native_mode,
            "ime_fullshape": self.ime_fullshape,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_KEYBOARD_STATE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_caps_lock",
        "expect_num_lock",
        "expect_scroll_lock",
        "expect_no_modifiers_pressed",
        "expect_locale_prefix",
        "expect_ime_open",
    }
)


def parse_read_keyboard_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadKeyboardStateSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_keyboard_state":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_keyboard_state'")
    if len(raw) == 1:
        return _new_read_keyboard_state_spec(None, None, None, False, "", None)
    if not (raw.keys() <= _READ_KEYBOARD_STATE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_KEYBOARD_STATE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    exp_caps: bool | None = None
    if "expect_caps_lock" in raw:
        v = raw["expect_caps_lock"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_caps_lock': boolean required")
            exp_caps = v

    exp_num: bool | None = None
    if "expect_num_lock" in raw:
        v = raw["expect_num_lock"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_num_lock': boolean required")
            exp_num = v

    exp_scr: bool | None = None
    if "expect_scroll_lock" in raw:
        v = raw["expect_scroll_lock"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_scroll_lock': boolean required")
            exp_scr = v

    no_mods = False
    if "expect_no_modifiers_pressed" in raw:
        no_mods = raw["expect_no_modifiers_pressed"]
        if type(no_mods) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_no_modifiers_pressed': boolean required")

    loc = ""
    if "expect_locale_prefix" in raw:
        v = raw["expect_locale_prefix"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_locale_prefix': string required")
            loc = v.strip()
            if len(loc) > 32:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_locale_prefix': max length 32")

    exp_ime: bool | None = None
    if "expect_ime_open" in raw:
        v = raw["expect_ime_open"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_ime_open': boolean required")
            exp_ime = v

    return _new_read_keyboard_state_spec(exp_caps, exp_num, exp_scr, no_mods, loc, exp_ime)


def _default_native_keyboard_state(hwnd: int) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_keyboard_state

        return read_win32_keyboard_state(hwnd)
    except Exception:
        return None


async def execute_read_keyboard_state(
    spec: ReadKeyboardStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_keyboard_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadKeyboardStateOutcome:
    """Zero-screenshot Win32 keyboard layout, lock keys, modifiers & IME reader with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadKeyboardStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_keyboard_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0

    # Hard-block Tier-3 foreground windows BEFORE reading live keyboard / IME state!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_keyboard_state blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_keyboard_fn if native_keyboard_fn is not None else _default_native_keyboard_state
    raw = await asyncio.to_thread(reader, fg_hwnd)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadKeyboardStateOutcome(
            ok=False,
            status="read_failed",
            foreground=fg_dict,
            error_code="keyboard_state_read_failed",
            reason=f"read_keyboard_state: Win32 keyboard state unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    caps_lock = bool(raw.get("caps_lock", False))
    num_lock = bool(raw.get("num_lock", False))
    scroll_lock = bool(raw.get("scroll_lock", False))
    raw_mods = raw.get("modifiers") if isinstance(raw.get("modifiers"), dict) else {}
    modifiers = {
        "ctrl": bool(raw_mods.get("ctrl", False)),
        "shift": bool(raw_mods.get("shift", False)),
        "alt": bool(raw_mods.get("alt", False)),
        "win": bool(raw_mods.get("win", False)),
    }
    pressed_modifiers = [k for k, v in modifiers.items() if v]
    any_mod = bool(pressed_modifiers)
    hkl_hex = str(raw.get("hkl_hex") or "0x00000000")
    lang_id = int(raw.get("lang_id") or 0)
    lang_id_hex = str(raw.get("lang_id_hex") or f"0x{lang_id:04X}")
    locale = str(raw.get("locale") or "")
    language_name = str(raw.get("language_name") or "")
    ime_open = raw.get("ime_open") if isinstance(raw.get("ime_open"), bool) else None
    ime_native = raw.get("ime_native_mode") if isinstance(raw.get("ime_native_mode"), bool) else None
    ime_full = raw.get("ime_fullshape") if isinstance(raw.get("ime_fullshape"), bool) else None
    elapsed = _ms()

    common: dict[str, Any] = {
        "caps_lock": caps_lock,
        "num_lock": num_lock,
        "scroll_lock": scroll_lock,
        "modifiers": modifiers,
        "pressed_modifiers": pressed_modifiers,
        "any_modifier_pressed": any_mod,
        "hkl_hex": hkl_hex,
        "lang_id": lang_id,
        "lang_id_hex": lang_id_hex,
        "locale": locale,
        "language_name": language_name,
        "ime_open": ime_open,
        "ime_native_mode": ime_native,
        "ime_fullshape": ime_full,
        "foreground": fg_dict,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_caps_lock is not None and caps_lock != spec.expect_caps_lock:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="keyboard_state_assertion_failed",
            reason=f"read_keyboard_state expected caps_lock={spec.expect_caps_lock}, got {caps_lock} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_num_lock is not None and num_lock != spec.expect_num_lock:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="keyboard_state_assertion_failed",
            reason=f"read_keyboard_state expected num_lock={spec.expect_num_lock}, got {num_lock} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_scroll_lock is not None and scroll_lock != spec.expect_scroll_lock:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="keyboard_state_assertion_failed",
            reason=f"read_keyboard_state expected scroll_lock={spec.expect_scroll_lock}, got {scroll_lock} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_no_modifiers_pressed and any_mod:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="keyboard_modifiers_pressed",
            reason=(
                f"read_keyboard_state expected no modifiers pressed, got {pressed_modifiers} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_locale_prefix:
        if not locale.lower().startswith(spec.expect_locale_prefix.lower()):
            return ReadKeyboardStateOutcome(
                ok=False,
                status="assertion_failed",
                error_code="keyboard_locale_mismatch",
                reason=(
                    f"read_keyboard_state expected locale starting with {spec.expect_locale_prefix!r}, "
                    f"got {locale!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_ime_open is not None and ime_open != spec.expect_ime_open:
        return ReadKeyboardStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="keyboard_ime_assertion_failed",
            reason=f"read_keyboard_state expected ime_open={spec.expect_ime_open}, got {ime_open} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadKeyboardStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_keyboard_state: locale={locale or lang_id_hex!r}, caps={caps_lock}, "
            f"num={num_lock}, ime_open={ime_open}, mods={pressed_modifiers} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 44th Zero-Coordinate Primitive: `read_system_metrics`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadSystemMetricsSpec:
    expect_unlocked: bool = False
    expect_min_idle_ms: int | None = None
    expect_max_memory_load_pct: int | None = None
    expect_on_ac_power: bool | None = None
    expect_min_battery_pct: int | None = None


_RSM_S0 = ReadSystemMetricsSpec.expect_unlocked.__set__
_RSM_S1 = ReadSystemMetricsSpec.expect_min_idle_ms.__set__
_RSM_S2 = ReadSystemMetricsSpec.expect_max_memory_load_pct.__set__
_RSM_S3 = ReadSystemMetricsSpec.expect_on_ac_power.__set__
_RSM_S4 = ReadSystemMetricsSpec.expect_min_battery_pct.__set__


def _new_read_system_metrics_spec(
    expect_unlocked: bool,
    expect_min_idle_ms: int | None,
    expect_max_memory_load_pct: int | None,
    expect_on_ac_power: bool | None,
    expect_min_battery_pct: int | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadSystemMetricsSpec,
    _s0: Any = _RSM_S0,
    _s1: Any = _RSM_S1,
    _s2: Any = _RSM_S2,
    _s3: Any = _RSM_S3,
    _s4: Any = _RSM_S4,
) -> ReadSystemMetricsSpec:
    obj = _new(_cls)
    _s0(obj, expect_unlocked)
    _s1(obj, expect_min_idle_ms)
    _s2(obj, expect_max_memory_load_pct)
    _s3(obj, expect_on_ac_power)
    _s4(obj, expect_min_battery_pct)
    return obj


@dataclass(slots=True)
class ReadSystemMetricsOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "read_failed" | "denied" | "blocked_by_emergency_stop"
    idle_ms: int | None = None
    uptime_sec: int = 0
    desktop_name: str = ""
    is_desktop_locked: bool = False
    is_remote_session: bool = False
    on_ac_power: bool | None = None
    has_battery: bool = False
    battery_percent: int | None = None
    power_saver_on: bool = False
    memory_load_pct: int = 0
    memory_total_mb: int = 0
    memory_avail_mb: int = 0
    monitor_count: int = 0
    virtual_screen: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    primary_dpi: int = 96
    primary_scale_pct: int = 100
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    error_code: str = ""
    tier: str = "tier0_read"
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "idle_ms": self.idle_ms,
            "uptime_sec": self.uptime_sec,
            "desktop_name": self.desktop_name,
            "is_desktop_locked": self.is_desktop_locked,
            "is_remote_session": self.is_remote_session,
            "on_ac_power": self.on_ac_power,
            "has_battery": self.has_battery,
            "battery_percent": self.battery_percent,
            "power_saver_on": self.power_saver_on,
            "memory_load_pct": self.memory_load_pct,
            "memory_total_mb": self.memory_total_mb,
            "memory_avail_mb": self.memory_avail_mb,
            "monitor_count": self.monitor_count,
            "virtual_screen": list(self.virtual_screen),
            "primary_dpi": self.primary_dpi,
            "primary_scale_pct": self.primary_scale_pct,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_SYSTEM_METRICS_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_unlocked",
        "expect_min_idle_ms",
        "expect_max_memory_load_pct",
        "expect_on_ac_power",
        "expect_min_battery_pct",
    }
)


def parse_read_system_metrics_spec(raw: dict[str, Any], *, index: int = 0) -> ReadSystemMetricsSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_system_metrics":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_system_metrics'")
    if len(raw) == 1:
        return _new_read_system_metrics_spec(False, None, None, None, None)
    if not (raw.keys() <= _READ_SYSTEM_METRICS_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_SYSTEM_METRICS_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    unlocked = False
    if "expect_unlocked" in raw:
        unlocked = raw["expect_unlocked"]
        if type(unlocked) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_unlocked': boolean required")

    min_idle: int | None = None
    if "expect_min_idle_ms" in raw:
        v = raw["expect_min_idle_ms"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 86_400_000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_idle_ms': integer in [0, 86400000] required"
                )
            min_idle = v if type(v) is int else int(v)

    max_mem: int | None = None
    if "expect_max_memory_load_pct" in raw:
        v = raw["expect_max_memory_load_pct"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 100:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_memory_load_pct': integer in [1, 100] required"
                )
            max_mem = v if type(v) is int else int(v)

    on_ac: bool | None = None
    if "expect_on_ac_power" in raw:
        v = raw["expect_on_ac_power"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_on_ac_power': boolean required")
            on_ac = v

    min_batt: int | None = None
    if "expect_min_battery_pct" in raw:
        v = raw["expect_min_battery_pct"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_battery_pct': integer in [0, 100] required"
                )
            min_batt = v if type(v) is int else int(v)

    return _new_read_system_metrics_spec(unlocked, min_idle, max_mem, on_ac, min_batt)


def _default_native_system_metrics() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_system_metrics

        return read_win32_system_metrics()
    except Exception:
        return None


async def execute_read_system_metrics(
    spec: ReadSystemMetricsSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_metrics_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadSystemMetricsOutcome:
    """Zero-screenshot Win32 idle time, lock-screen, power, memory & DPI metrics reader with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadSystemMetricsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_system_metrics: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0

    # Hard-block Tier-3 foreground windows BEFORE reading live system telemetry!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadSystemMetricsOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_system_metrics blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_metrics_fn if native_metrics_fn is not None else _default_native_system_metrics
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadSystemMetricsOutcome(
            ok=False,
            status="read_failed",
            foreground=fg_dict,
            error_code="system_metrics_read_failed",
            reason=f"read_system_metrics: Win32 system metrics unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    idle_raw = raw.get("idle_ms")
    idle_ms = int(idle_raw) if isinstance(idle_raw, int) and not isinstance(idle_raw, bool) else None
    uptime_sec = int(raw.get("uptime_sec") or 0)
    desk_name = str(raw.get("desktop_name") or "")
    is_locked = bool(raw.get("is_desktop_locked", False))
    is_rdp = bool(raw.get("is_remote_session", False))
    on_ac = raw.get("on_ac_power") if isinstance(raw.get("on_ac_power"), bool) else None
    has_batt = bool(raw.get("has_battery", False))
    batt_raw = raw.get("battery_percent")
    batt_pct = int(batt_raw) if isinstance(batt_raw, int) and not isinstance(batt_raw, bool) else None
    saver = bool(raw.get("power_saver_on", False))
    mem_load = int(raw.get("memory_load_pct") or 0)
    mem_total = int(raw.get("memory_total_mb") or 0)
    mem_avail = int(raw.get("memory_avail_mb") or 0)
    mon_cnt = int(raw.get("monitor_count") or 0)
    vscreen = list(raw.get("virtual_screen") or [0, 0, 0, 0])
    dpi = int(raw.get("primary_dpi") or 96)
    scale_pct = int(raw.get("primary_scale_pct") or 100)
    elapsed = _ms()

    common: dict[str, Any] = {
        "idle_ms": idle_ms,
        "uptime_sec": uptime_sec,
        "desktop_name": desk_name,
        "is_desktop_locked": is_locked,
        "is_remote_session": is_rdp,
        "on_ac_power": on_ac,
        "has_battery": has_batt,
        "battery_percent": batt_pct,
        "power_saver_on": saver,
        "memory_load_pct": mem_load,
        "memory_total_mb": mem_total,
        "memory_avail_mb": mem_avail,
        "monitor_count": mon_cnt,
        "virtual_screen": vscreen,
        "primary_dpi": dpi,
        "primary_scale_pct": scale_pct,
        "foreground": fg_dict,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_unlocked and is_locked:
        return ReadSystemMetricsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_desktop_locked",
            reason=f"read_system_metrics: desktop is locked/secure ({desk_name or 'unavailable'}) ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_idle_ms is not None:
        if idle_ms is None or idle_ms < spec.expect_min_idle_ms:
            return ReadSystemMetricsOutcome(
                ok=False,
                status="assertion_failed",
                error_code="system_user_active",
                reason=(
                    f"read_system_metrics expected idle_ms >= {spec.expect_min_idle_ms}, "
                    f"got {idle_ms} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_max_memory_load_pct is not None and mem_load > spec.expect_max_memory_load_pct:
        return ReadSystemMetricsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_memory_pressure",
            reason=(
                f"read_system_metrics expected memory_load_pct <= {spec.expect_max_memory_load_pct}%, "
                f"got {mem_load}% ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_on_ac_power is not None and on_ac != spec.expect_on_ac_power:
        return ReadSystemMetricsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_power_mismatch",
            reason=f"read_system_metrics expected on_ac_power={spec.expect_on_ac_power}, got {on_ac} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_battery_pct is not None and has_batt:
        if batt_pct is None or batt_pct < spec.expect_min_battery_pct:
            return ReadSystemMetricsOutcome(
                ok=False,
                status="assertion_failed",
                error_code="system_battery_low",
                reason=(
                    f"read_system_metrics expected battery_percent >= {spec.expect_min_battery_pct}%, "
                    f"got {batt_pct} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadSystemMetricsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_system_metrics: desktop={desk_name or 'unknown'} (locked={is_locked}), "
            f"idle={idle_ms}ms, mem={mem_load}% ({mem_avail}/{mem_total}MB), ac={on_ac} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 45th Zero-Coordinate Primitive (Milestone v0.50.0!): `read_active_menu`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadActiveMenuSpec:
    require_open: bool = False
    expect_item_contains: str = ""
    expect_item_enabled: bool | None = None
    include_separators: bool = False
    max_items: int = 80


_RAM_S0 = ReadActiveMenuSpec.require_open.__set__
_RAM_S1 = ReadActiveMenuSpec.expect_item_contains.__set__
_RAM_S2 = ReadActiveMenuSpec.expect_item_enabled.__set__
_RAM_S3 = ReadActiveMenuSpec.include_separators.__set__
_RAM_S4 = ReadActiveMenuSpec.max_items.__set__


def _new_read_active_menu_spec(
    require_open: bool,
    expect_item_contains: str,
    expect_item_enabled: bool | None,
    include_separators: bool,
    max_items: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadActiveMenuSpec,
    _s0: Any = _RAM_S0,
    _s1: Any = _RAM_S1,
    _s2: Any = _RAM_S2,
    _s3: Any = _RAM_S3,
    _s4: Any = _RAM_S4,
) -> ReadActiveMenuSpec:
    obj = _new(_cls)
    _s0(obj, require_open)
    _s1(obj, expect_item_contains)
    _s2(obj, expect_item_enabled)
    _s3(obj, include_separators)
    _s4(obj, max_items)
    return obj


@dataclass(slots=True)
class ReadActiveMenuOutcome:
    ok: bool
    status: str  # "ok" | "not_open" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    is_open: bool = False
    source_used: str = "none"
    menu_hwnd: int = 0
    menu_class: str = ""
    menu_bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    menu_count: int = 0
    item_count: int = 0
    enabled_count: int = 0
    disabled_count: int = 0
    items: list[dict[str, Any]] = field(default_factory=list)
    matched_item: dict[str, Any] | None = None
    foreground: dict[str, Any] = field(default_factory=dict)
    redacted: bool = False
    redacted_items: int = 0
    error_code: str = ""
    tier: str = "tier0_read"
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "is_open": self.is_open,
            "source_used": self.source_used,
            "menu_hwnd": self.menu_hwnd,
            "menu_class": self.menu_class,
            "menu_bbox_norm": list(self.menu_bbox_norm),
            "menu_count": self.menu_count,
            "item_count": self.item_count,
            "enabled_count": self.enabled_count,
            "disabled_count": self.disabled_count,
            "items": self.items,
            "matched_item": self.matched_item,
            "foreground": self.foreground,
            "redacted": self.redacted,
            "redacted_items": self.redacted_items,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_ACTIVE_MENU_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "require_open",
        "expect_item_contains",
        "expect_item_enabled",
        "include_separators",
        "max_items",
    }
)


def parse_read_active_menu_spec(raw: dict[str, Any], *, index: int = 0) -> ReadActiveMenuSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_active_menu":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_active_menu'")
    if len(raw) == 1:
        return _new_read_active_menu_spec(False, "", None, False, 80)
    if not (raw.keys() <= _READ_ACTIVE_MENU_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_ACTIVE_MENU_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    req_open = False
    if "require_open" in raw:
        req_open = raw["require_open"]
        if type(req_open) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_open': boolean required")

    exp_item = ""
    if "expect_item_contains" in raw:
        v = raw["expect_item_contains"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_item_contains': string required")
            exp_item = v.strip()
            if len(exp_item) > 160:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_item_contains': max length 160")

    exp_en: bool | None = None
    if "expect_item_enabled" in raw:
        v = raw["expect_item_enabled"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_item_enabled': boolean required")
            if not exp_item:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_item_enabled': requires expect_item_contains"
                )
            exp_en = v

    inc_sep = False
    if "include_separators" in raw:
        inc_sep = raw["include_separators"]
        if type(inc_sep) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_separators': boolean required")

    max_it = 80
    if "max_items" in raw:
        v = raw["max_items"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_items': integer in [1, 200] required")
        max_it = v if type(v) is int else int(v)

    return _new_read_active_menu_spec(req_open, exp_item, exp_en, inc_sep, max_it)


def _default_native_active_menu(
    monitor: Any,
    fg_hwnd: int,
    include_separators: bool,
    max_items: int,
) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_active_menu

        return read_win32_active_menu(
            monitor,
            fg_hwnd=fg_hwnd,
            include_separators=include_separators,
            max_items=max_items,
        )
    except Exception:
        return None


async def execute_read_active_menu(
    spec: ReadActiveMenuSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_menu_fn: Callable[[Any, int, bool, int], dict[str, Any] | None] | None = None,
) -> ReadActiveMenuOutcome:
    """Zero-screenshot, non-dismissing active context/popup menu inspector with Tier-3 shield."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadActiveMenuOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_active_menu: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE inspecting live menus!
    never_dec = gatekeeper._check_never_touch(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        matched_uia=None,
        target_text="",
        screen_uia=None,
    )
    if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
        return ReadActiveMenuOutcome(
            ok=False,
            status="denied",
            redacted=True,
            error_code=never_dec.rule_id or "tier3_redacted",
            tier=never_dec.tier.value,
            rule_id=never_dec.rule_id,
            reason=f"read_active_menu blocked by Tier-3 privacy policy: {never_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    fg_dict: dict[str, Any] = {}
    if fg is not None:
        fg_dict = {
            "hwnd": fg_hwnd,
            "pid": int(getattr(fg, "pid", 0) or 0),
            "process_name": str(getattr(fg, "process_name", "") or ""),
            "window_title": str(getattr(fg, "window_title", "") or ""),
        }

    reader = native_menu_fn if native_menu_fn is not None else _default_native_active_menu
    raw = await asyncio.to_thread(reader, mon_info, fg_hwnd, spec.include_separators, spec.max_items)
    raw = raw if isinstance(raw, dict) else {}

    raw_items = list(raw.get("items") or [])
    clean_items: list[dict[str, Any]] = []
    redacted_cnt = 0
    for idx_i, it in enumerate(raw_items[: spec.max_items]):
        if not isinstance(it, dict):
            continue
        lbl = str(it.get("label") or "")
        if len(lbl) >= 20 and contains_sensitive_secret(lbl):
            lbl = "[REDACTED]"
            redacted_cnt += 1
        clean_items.append(
            {
                "index": idx_i,
                "label": lbl,
                "shortcut": str(it.get("shortcut") or ""),
                "is_enabled": bool(it.get("is_enabled", True)),
                "is_checked": bool(it.get("is_checked", False)),
                "has_submenu": bool(it.get("has_submenu", False)),
                "is_separator": bool(it.get("is_separator", False)),
                "automation_id": str(it.get("automation_id") or ""),
                "bbox_norm": list(it.get("bbox_norm") or [0, 0, 0, 0]),
            }
        )

    is_open = bool(raw.get("is_open", bool(clean_items))) and bool(clean_items)
    src_used = str(raw.get("source_used") or ("none" if not is_open else "win32_hmenu"))
    en_cnt = sum(1 for it in clean_items if it["is_enabled"] and not it["is_separator"])
    dis_cnt = sum(1 for it in clean_items if (not it["is_enabled"]) and not it["is_separator"])
    elapsed = _ms()

    common: dict[str, Any] = {
        "is_open": is_open,
        "source_used": src_used,
        "menu_hwnd": int(raw.get("menu_hwnd") or 0),
        "menu_class": str(raw.get("menu_class") or ""),
        "menu_bbox_norm": list(raw.get("menu_bbox_norm") or [0, 0, 0, 0]),
        "menu_count": int(raw.get("menu_count") or (1 if is_open else 0)),
        "item_count": len(clean_items),
        "enabled_count": en_cnt,
        "disabled_count": dis_cnt,
        "items": clean_items,
        "foreground": fg_dict,
        "redacted": redacted_cnt > 0,
        "redacted_items": redacted_cnt,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if (spec.require_open or spec.expect_item_contains) and not is_open:
        return ReadActiveMenuOutcome(
            ok=False,
            status="not_open",
            error_code="active_menu_not_open",
            reason=f"read_active_menu: no active popup/context menu detected ({elapsed:.2f} ms)",
            **common,
        )

    matched: dict[str, Any] | None = None
    if spec.expect_item_contains:
        needle = spec.expect_item_contains.lower()
        for it in clean_items:
            if not it["is_separator"] and needle in it["label"].lower():
                matched = it
                break
        if matched is None:
            return ReadActiveMenuOutcome(
                ok=False,
                status="assertion_failed",
                error_code="active_menu_item_not_found",
                reason=(
                    f"read_active_menu: no item containing {spec.expect_item_contains!r} "
                    f"among {len(clean_items)} menu item(s) ({elapsed:.2f} ms)"
                ),
                **common,
            )
        if spec.expect_item_enabled is not None and matched["is_enabled"] != spec.expect_item_enabled:
            return ReadActiveMenuOutcome(
                ok=False,
                status="assertion_failed",
                matched_item=matched,
                error_code="active_menu_item_state_mismatch",
                reason=(
                    f"read_active_menu: item {matched['label']!r} expected is_enabled={spec.expect_item_enabled}, "
                    f"got {matched['is_enabled']} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadActiveMenuOutcome(
        ok=True,
        status="ok",
        matched_item=matched,
        reason=(
            f"read_active_menu: is_open={is_open}, items={len(clean_items)} "
            f"(enabled={en_cnt}, disabled={dis_cnt}) via {src_used} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 46th Zero-Coordinate Primitive: `read_window_state`
# ---------------------------------------------------------------------------

_VALID_WINDOW_STATES = frozenset({"normal", "minimized", "maximized", "fullscreen"})


@dataclass(frozen=True, slots=True)
class ReadWindowStateSpec:
    hwnd: int | None = None
    process_name: str = ""
    title_contains: str = ""
    expect_not_hung: bool = False
    expect_not_elevated: bool = False
    expect_state: str = ""
    expect_visible: bool | None = None
    expect_enabled: bool | None = None
    expect_not_cloaked: bool = False


_RWS_S0 = ReadWindowStateSpec.hwnd.__set__
_RWS_S1 = ReadWindowStateSpec.process_name.__set__
_RWS_S2 = ReadWindowStateSpec.title_contains.__set__
_RWS_S3 = ReadWindowStateSpec.expect_not_hung.__set__
_RWS_S4 = ReadWindowStateSpec.expect_not_elevated.__set__
_RWS_S5 = ReadWindowStateSpec.expect_state.__set__
_RWS_S6 = ReadWindowStateSpec.expect_visible.__set__
_RWS_S7 = ReadWindowStateSpec.expect_enabled.__set__
_RWS_S8 = ReadWindowStateSpec.expect_not_cloaked.__set__


def _new_read_window_state_spec(
    hwnd: int | None,
    process_name: str,
    title_contains: str,
    expect_not_hung: bool,
    expect_not_elevated: bool,
    expect_state: str,
    expect_visible: bool | None,
    expect_enabled: bool | None,
    expect_not_cloaked: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowStateSpec,
    _s0: Any = _RWS_S0,
    _s1: Any = _RWS_S1,
    _s2: Any = _RWS_S2,
    _s3: Any = _RWS_S3,
    _s4: Any = _RWS_S4,
    _s5: Any = _RWS_S5,
    _s6: Any = _RWS_S6,
    _s7: Any = _RWS_S7,
    _s8: Any = _RWS_S8,
) -> ReadWindowStateSpec:
    obj = _new(_cls)
    _s0(obj, hwnd)
    _s1(obj, process_name)
    _s2(obj, title_contains)
    _s3(obj, expect_not_hung)
    _s4(obj, expect_not_elevated)
    _s5(obj, expect_state)
    _s6(obj, expect_visible)
    _s7(obj, expect_enabled)
    _s8(obj, expect_not_cloaked)
    return obj


@dataclass(slots=True)
class ReadWindowStateOutcome:
    ok: bool
    status: str  # "ok" | "window_not_found" | "assertion_failed" | "denied" | "blocked_by_emergency_stop"
    hwnd: int = 0
    pid: int = 0
    process_name: str = ""
    exe_path: str = ""
    window_title: str = ""
    class_name: str = ""
    window_state: str = ""
    is_foreground: bool = False
    is_visible: bool = False
    is_enabled: bool = False
    is_minimized: bool = False
    is_maximized: bool = False
    is_fullscreen: bool = False
    is_hung: bool = False
    is_topmost: bool = False
    is_cloaked: bool = False
    cloak_reason: str = ""
    is_elevated: bool | None = None
    working_set_mb: float | None = None
    dpi: int = 96
    scale_pct: int = 100
    monitor_index: int = 0
    rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    rect_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    dwm_rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    dwm_rect_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    client_rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    redacted: bool = False
    error_code: str = ""
    tier: str = "tier0_read"
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "hwnd": self.hwnd,
            "pid": self.pid,
            "process_name": self.process_name,
            "exe_path": self.exe_path,
            "window_title": self.window_title,
            "class_name": self.class_name,
            "window_state": self.window_state,
            "is_foreground": self.is_foreground,
            "is_visible": self.is_visible,
            "is_enabled": self.is_enabled,
            "is_minimized": self.is_minimized,
            "is_maximized": self.is_maximized,
            "is_fullscreen": self.is_fullscreen,
            "is_hung": self.is_hung,
            "is_topmost": self.is_topmost,
            "is_cloaked": self.is_cloaked,
            "cloak_reason": self.cloak_reason,
            "is_elevated": self.is_elevated,
            "working_set_mb": self.working_set_mb,
            "dpi": self.dpi,
            "scale_pct": self.scale_pct,
            "monitor_index": self.monitor_index,
            "rect_px": list(self.rect_px),
            "rect_norm": list(self.rect_norm),
            "dwm_rect_px": list(self.dwm_rect_px),
            "dwm_rect_norm": list(self.dwm_rect_norm),
            "client_rect_px": list(self.client_rect_px),
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_WINDOW_STATE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "hwnd",
        "process_name",
        "title_contains",
        "expect_not_hung",
        "expect_not_elevated",
        "expect_state",
        "expect_visible",
        "expect_enabled",
        "expect_not_cloaked",
    }
)


def parse_read_window_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadWindowStateSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_window_state":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_window_state'")
    if len(raw) == 1:
        return _new_read_window_state_spec(None, "", "", False, False, "", None, None, False)
    if not (raw.keys() <= _READ_WINDOW_STATE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_WINDOW_STATE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    hwnd_val: int | None = None
    if "hwnd" in raw:
        v = raw["hwnd"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1:
                raise ValueError(f"Validation failed at 'actions[{index}].hwnd': positive integer required")
            hwnd_val = v if type(v) is int else int(v)

    proc_s = ""
    if "process_name" in raw:
        v = raw["process_name"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                proc_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].process_name': string required")

    title_s = ""
    if "title_contains" in raw:
        v = raw["title_contains"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                title_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].title_contains': string required")

    exp_nh = False
    if "expect_not_hung" in raw:
        exp_nh = raw["expect_not_hung"]
        if type(exp_nh) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_not_hung': boolean required")

    exp_ne = False
    if "expect_not_elevated" in raw:
        exp_ne = raw["expect_not_elevated"]
        if type(exp_ne) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_not_elevated': boolean required")

    st_s = ""
    if "expect_state" in raw:
        v = raw["expect_state"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_state': string required")
            st_s = v if v in _VALID_WINDOW_STATES else v.strip().lower()
            if st_s and st_s not in _VALID_WINDOW_STATES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_state': must be one of {sorted(_VALID_WINDOW_STATES)}"
                )

    exp_vis: bool | None = None
    if "expect_visible" in raw:
        v = raw["expect_visible"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_visible': boolean required")
            exp_vis = v

    exp_en: bool | None = None
    if "expect_enabled" in raw:
        v = raw["expect_enabled"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_enabled': boolean required")
            exp_en = v

    exp_nc = False
    if "expect_not_cloaked" in raw:
        exp_nc = raw["expect_not_cloaked"]
        if type(exp_nc) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_not_cloaked': boolean required")

    return _new_read_window_state_spec(hwnd_val, proc_s, title_s, exp_nh, exp_ne, st_s, exp_vis, exp_en, exp_nc)


def _default_native_window_state(hwnd: int, monitor: Any) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_window_state

        return read_win32_window_state(hwnd, monitor)
    except Exception:
        return None


def _default_list_windows(monitor: Any) -> list[Any]:
    try:
        from veripane_brain.window_manager import list_desktop_windows

        return list_desktop_windows(monitor, max_windows=80)
    except Exception:
        return []


async def execute_read_window_state(
    spec: ReadWindowStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_window_state_fn: Callable[[int, Any], dict[str, Any] | None] | None = None,
    window_list_fn: Callable[[Any], list[Any]] | None = None,
) -> ReadWindowStateOutcome:
    """Zero-screenshot Win32 + DWM window health, bounds, DPI, responsiveness & UIPI elevation reader."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_window_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(getattr(fg, "hwnd", 0) or 0) if fg is not None else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    target_hwnd = fg_hwnd
    target_fg_check: Any = fg

    if spec.hwnd is not None:
        target_hwnd = spec.hwnd
        if target_hwnd != fg_hwnd:
            target_fg_check = None
    elif spec.process_name or spec.title_contains:
        lister = window_list_fn if window_list_fn is not None else _default_list_windows
        wins = await asyncio.to_thread(lister, mon_info)
        from veripane_brain.window_manager import FocusWindowSpec, match_window_entry

        matched_win = match_window_entry(
            FocusWindowSpec(process_name=spec.process_name, title_contains=spec.title_contains),
            wins,
        )
        if matched_win is None:
            elapsed = _ms()
            return ReadWindowStateOutcome(
                ok=False,
                status="window_not_found",
                error_code="window_not_found",
                reason=(
                    f"read_window_state: no window matched process={spec.process_name!r}, "
                    f"title_contains={spec.title_contains!r} ({elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )
        target_hwnd = int(matched_win.hwnd)
        from veripane_brain.protocol import ForegroundWindowInfo

        target_fg_check = ForegroundWindowInfo(
            hwnd=target_hwnd,
            pid=int(matched_win.pid),
            process_name=str(matched_win.process_name or ""),
            window_title=str(matched_win.window_title or ""),
        )

    # Hard-block Tier-3 windows BEFORE inspecting process/elevation metadata!
    for chk_fg in (target_fg_check, fg):
        if chk_fg is None:
            continue
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=chk_fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowStateOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_window_state blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_window_state_fn if native_window_state_fn is not None else _default_native_window_state
    raw = await asyncio.to_thread(reader, target_hwnd, mon_info)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowStateOutcome(
            ok=False,
            status="window_not_found",
            error_code="window_not_found",
            reason=f"read_window_state: HWND {target_hwnd} not found or closed ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    # Second-chance Tier-3 privacy check when caller passed a raw explicit `hwnd`
    if spec.hwnd is not None and target_fg_check is None:
        from veripane_brain.protocol import ForegroundWindowInfo

        resolved_fg = ForegroundWindowInfo(
            hwnd=int(raw.get("hwnd") or target_hwnd),
            pid=int(raw.get("pid") or 0),
            process_name=str(raw.get("process_name") or ""),
            window_title=str(raw.get("window_title") or ""),
        )
        never_dec2 = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=resolved_fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec2 is not None and never_dec2.verdict == GateVerdict.DENY:
            return ReadWindowStateOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec2.rule_id or "tier3_redacted",
                tier=never_dec2.tier.value,
                rule_id=never_dec2.rule_id,
                reason=f"read_window_state blocked by Tier-3 privacy policy: {never_dec2.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    title_out = str(raw.get("window_title") or "")
    redacted_flag = False
    if len(title_out) >= 20 and contains_sensitive_secret(title_out):
        title_out = "[REDACTED]"
        redacted_flag = True

    win_state = str(raw.get("window_state") or "normal").lower()
    is_vis = bool(raw.get("is_visible", False))
    is_en = bool(raw.get("is_enabled", False))
    is_hung = bool(raw.get("is_hung", False))
    is_cloaked = bool(raw.get("is_cloaked", False))
    is_elev = raw.get("is_elevated") if isinstance(raw.get("is_elevated"), bool) else None
    ws_mb = raw.get("working_set_mb")
    ws_mb_f = float(ws_mb) if isinstance(ws_mb, (int, float)) and not isinstance(ws_mb, bool) else None
    elapsed = _ms()

    common: dict[str, Any] = {
        "hwnd": int(raw.get("hwnd") or target_hwnd),
        "pid": int(raw.get("pid") or 0),
        "process_name": str(raw.get("process_name") or ""),
        "exe_path": str(raw.get("exe_path") or ""),
        "window_title": title_out,
        "class_name": str(raw.get("class_name") or ""),
        "window_state": win_state,
        "is_foreground": bool(raw.get("is_foreground", False)),
        "is_visible": is_vis,
        "is_enabled": is_en,
        "is_minimized": bool(raw.get("is_minimized", False)),
        "is_maximized": bool(raw.get("is_maximized", False)),
        "is_fullscreen": bool(raw.get("is_fullscreen", False)),
        "is_hung": is_hung,
        "is_topmost": bool(raw.get("is_topmost", False)),
        "is_cloaked": is_cloaked,
        "cloak_reason": str(raw.get("cloak_reason") or ""),
        "is_elevated": is_elev,
        "working_set_mb": ws_mb_f,
        "dpi": int(raw.get("dpi") or 96),
        "scale_pct": int(raw.get("scale_pct") or 100),
        "monitor_index": int(raw.get("monitor_index") or 0),
        "rect_px": list(raw.get("rect_px") or [0, 0, 0, 0]),
        "rect_norm": list(raw.get("rect_norm") or [0, 0, 0, 0]),
        "dwm_rect_px": list(raw.get("dwm_rect_px") or [0, 0, 0, 0]),
        "dwm_rect_norm": list(raw.get("dwm_rect_norm") or [0, 0, 0, 0]),
        "client_rect_px": list(raw.get("client_rect_px") or [0, 0, 0, 0]),
        "redacted": redacted_flag,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_not_hung and is_hung:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_hung",
            reason=f"read_window_state: window {common['process_name'] or common['hwnd']} is Not Responding (hung) ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_not_elevated and is_elev is True:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_elevated_uipi",
            reason=f"read_window_state: window {common['process_name'] or common['hwnd']} is elevated (UIPI blocks standard input) ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_state and win_state != spec.expect_state:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_state_mismatch",
            reason=f"read_window_state expected window_state={spec.expect_state!r}, got {win_state!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_visible is not None and is_vis != spec.expect_visible:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_visibility_mismatch",
            reason=f"read_window_state expected is_visible={spec.expect_visible}, got {is_vis} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_enabled is not None and is_en != spec.expect_enabled:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_disabled",
            reason=f"read_window_state expected is_enabled={spec.expect_enabled}, got {is_en} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_not_cloaked and is_cloaked:
        return ReadWindowStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_cloaked",
            reason=f"read_window_state: window is DWM-cloaked ({common['cloak_reason']}) ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_window_state: {common['process_name'] or common['hwnd']} state={win_state}, "
            f"hung={is_hung}, elevated={is_elev}, dpi={common['dpi']} ({common['scale_pct']}%) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 47th Zero-Coordinate Primitive: `read_clipboard_meta` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_VALID_CLIPBOARD_FORMAT_EXPECT = frozenset({"", "text", "image", "files", "html", "rtf"})

_READ_CLIPBOARD_META_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_non_empty",
        "expect_has_format",
        "expect_min_sequence",
        "expect_sequence_changed_from",
        "expect_owner_process",
        "max_files",
    }
)


@dataclass(frozen=True, slots=True)
class ReadClipboardMetaSpec:
    expect_non_empty: bool = False
    expect_has_format: str = ""  # "" | "text" | "image" | "files" | "html" | "rtf"
    expect_min_sequence: int | None = None
    expect_sequence_changed_from: int | None = None
    expect_owner_process: str = ""
    max_files: int = 20


_RCM_S0 = ReadClipboardMetaSpec.expect_non_empty.__set__
_RCM_S1 = ReadClipboardMetaSpec.expect_has_format.__set__
_RCM_S2 = ReadClipboardMetaSpec.expect_min_sequence.__set__
_RCM_S3 = ReadClipboardMetaSpec.expect_sequence_changed_from.__set__
_RCM_S4 = ReadClipboardMetaSpec.expect_owner_process.__set__
_RCM_S5 = ReadClipboardMetaSpec.max_files.__set__


def _new_read_clipboard_meta_spec(
    expect_non_empty: bool,
    expect_has_format: str,
    expect_min_sequence: int | None,
    expect_sequence_changed_from: int | None,
    expect_owner_process: str,
    max_files: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadClipboardMetaSpec,
    _s0: Any = _RCM_S0,
    _s1: Any = _RCM_S1,
    _s2: Any = _RCM_S2,
    _s3: Any = _RCM_S3,
    _s4: Any = _RCM_S4,
    _s5: Any = _RCM_S5,
) -> ReadClipboardMetaSpec:
    obj = _new(_cls)
    _s0(obj, expect_non_empty)
    _s1(obj, expect_has_format)
    _s2(obj, expect_min_sequence)
    _s3(obj, expect_sequence_changed_from)
    _s4(obj, expect_owner_process)
    _s5(obj, max_files)
    return obj


@dataclass(slots=True)
class ReadClipboardMetaOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    sequence_number: int = 0
    is_empty: bool = True
    format_count: int = 0
    format_names: list[str] = field(default_factory=list)
    has_text: bool = False
    has_image: bool = False
    has_files: bool = False
    has_html: bool = False
    has_rtf: bool = False
    text_char_count: int | None = None
    image_width: int | None = None
    image_height: int | None = None
    image_bit_count: int | None = None
    file_count: int = 0
    file_basenames: list[str] = field(default_factory=list)
    redacted_files: int = 0
    owner_hwnd: int = 0
    owner_pid: int = 0
    owner_process_name: str = ""
    clipboard_open_ok: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "sequence_number": self.sequence_number,
            "is_empty": self.is_empty,
            "format_count": self.format_count,
            "format_names": list(self.format_names),
            "has_text": self.has_text,
            "has_image": self.has_image,
            "has_files": self.has_files,
            "has_html": self.has_html,
            "has_rtf": self.has_rtf,
            "text_char_count": self.text_char_count,
            "image_width": self.image_width,
            "image_height": self.image_height,
            "image_bit_count": self.image_bit_count,
            "file_count": self.file_count,
            "file_basenames": list(self.file_basenames),
            "redacted_files": self.redacted_files,
            "owner_hwnd": self.owner_hwnd,
            "owner_pid": self.owner_pid,
            "owner_process_name": self.owner_process_name,
            "clipboard_open_ok": self.clipboard_open_ok,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_clipboard_meta_spec(raw: dict[str, Any], *, index: int = 0) -> ReadClipboardMetaSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_clipboard_meta":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_clipboard_meta'")
    if len(raw) == 1:
        return _new_read_clipboard_meta_spec(False, "", None, None, "", 20)
    if not (raw.keys() <= _READ_CLIPBOARD_META_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_CLIPBOARD_META_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    exp_ne = False
    if "expect_non_empty" in raw:
        exp_ne = raw["expect_non_empty"]
        if type(exp_ne) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_non_empty': boolean required")

    fmt_s = ""
    if "expect_has_format" in raw:
        v = raw["expect_has_format"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_has_format': string required")
            fmt_s = v if v in _VALID_CLIPBOARD_FORMAT_EXPECT else v.strip().lower()
            if fmt_s not in _VALID_CLIPBOARD_FORMAT_EXPECT:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_has_format': must be one of {sorted(_VALID_CLIPBOARD_FORMAT_EXPECT)}"
                )

    min_seq: int | None = None
    if "expect_min_sequence" in raw:
        v = raw["expect_min_sequence"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_sequence': non-negative integer required"
                )
            min_seq = v if type(v) is int else int(v)

    chg_seq: int | None = None
    if "expect_sequence_changed_from" in raw:
        v = raw["expect_sequence_changed_from"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_sequence_changed_from': non-negative integer required"
                )
            chg_seq = v if type(v) is int else int(v)

    own_s = ""
    if "expect_owner_process" in raw:
        v = raw["expect_owner_process"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                own_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_owner_process': string required")

    max_f = 20
    if "max_files" in raw:
        v = raw["max_files"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
            raise ValueError(f"Validation failed at 'actions[{index}].max_files': integer in [0, 100] required")
        max_f = v if type(v) is int else int(v)

    return _new_read_clipboard_meta_spec(exp_ne, fmt_s, min_seq, chg_seq, own_s, max_f)


def _default_native_clipboard_meta(max_files: int) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_clipboard_meta

        return read_win32_clipboard_meta(max_files=max_files)
    except Exception:
        return None


def _sanitize_clipboard_file_basenames(file_paths: list[str]) -> tuple[list[str], int]:
    """Converts clipboard file drop paths to basenames while redacting Tier-3 sensitive files."""
    from pathlib import Path
    from veripane_brain.file_dialog import is_sensitive_file_path

    safe_names: list[str] = []
    redacted_cnt = 0
    for fp in file_paths:
        s = str(fp or "").strip()
        if not s:
            continue
        base = s.replace("/", "\\").rsplit("\\", 1)[-1]
        if is_sensitive_file_path(Path(s)) or contains_sensitive_secret(s):
            safe_names.append("[REDACTED]")
            redacted_cnt += 1
        else:
            safe_names.append(base[:160])
    return safe_names, redacted_cnt


async def execute_read_clipboard_meta(
    spec: ReadClipboardMetaSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_clipboard_meta_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadClipboardMetaOutcome:
    """Zero-screenshot, zero-raw-text Windows clipboard metadata & sequence inspector."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadClipboardMetaOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_clipboard_meta: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # 1. Hard-block Tier-3 foreground windows BEFORE touching the Windows clipboard!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadClipboardMetaOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_clipboard_meta blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_clipboard_meta_fn if native_clipboard_meta_fn is not None else _default_native_clipboard_meta
    raw = await asyncio.to_thread(reader, spec.max_files)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadClipboardMetaOutcome(
            ok=False,
            status="unavailable",
            error_code="clipboard_meta_unavailable",
            reason=f"read_clipboard_meta: clipboard metadata unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    owner_proc = str(raw.get("owner_process_name") or "")
    owner_title = str(raw.get("owner_window_title") or "")
    owner_hwnd = int(raw.get("owner_hwnd") or 0)
    owner_pid = int(raw.get("owner_pid") or 0)

    # 2. Defense-in-depth: hard-block if the clipboard OWNER itself is a Tier-3 app (e.g. KeePass / 1Password)!
    if owner_proc or owner_title:
        from veripane_brain.protocol import ForegroundWindowInfo

        owner_fg = ForegroundWindowInfo(
            hwnd=owner_hwnd,
            pid=owner_pid,
            process_name=owner_proc,
            window_title=owner_title,
        )
        owner_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=owner_fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if owner_dec is not None and owner_dec.verdict == GateVerdict.DENY:
            return ReadClipboardMetaOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=owner_dec.rule_id or "tier3_redacted",
                tier=owner_dec.tier.value,
                rule_id=owner_dec.rule_id,
                reason=f"read_clipboard_meta blocked: clipboard owner is Tier-3 sensitive ({owner_dec.reason})",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    raw_paths = [str(p) for p in (raw.get("file_paths") or [])]
    safe_basenames, redacted_files = _sanitize_clipboard_file_basenames(raw_paths)

    seq = int(raw.get("sequence_number") or 0)
    is_empty = bool(raw.get("is_empty", True))
    fmt_cnt = int(raw.get("format_count") or 0)
    fmt_names = [str(n)[:80] for n in (raw.get("format_names") or [])[:64]]
    has_text = bool(raw.get("has_text", False))
    has_image = bool(raw.get("has_image", False))
    has_files = bool(raw.get("has_files", False))
    has_html = bool(raw.get("has_html", False))
    has_rtf = bool(raw.get("has_rtf", False))

    txt_cnt_raw = raw.get("text_char_count")
    txt_cnt = int(txt_cnt_raw) if isinstance(txt_cnt_raw, int) and not isinstance(txt_cnt_raw, bool) else None
    img_w_raw = raw.get("image_width")
    img_w = int(img_w_raw) if isinstance(img_w_raw, int) and not isinstance(img_w_raw, bool) else None
    img_h_raw = raw.get("image_height")
    img_h = int(img_h_raw) if isinstance(img_h_raw, int) and not isinstance(img_h_raw, bool) else None
    img_bpp_raw = raw.get("image_bit_count")
    img_bpp = int(img_bpp_raw) if isinstance(img_bpp_raw, int) and not isinstance(img_bpp_raw, bool) else None
    file_cnt = int(raw.get("file_count") or 0)
    open_ok = bool(raw.get("clipboard_open_ok", True))
    elapsed = _ms()

    common: dict[str, Any] = {
        "sequence_number": seq,
        "is_empty": is_empty,
        "format_count": fmt_cnt,
        "format_names": fmt_names,
        "has_text": has_text,
        "has_image": has_image,
        "has_files": has_files,
        "has_html": has_html,
        "has_rtf": has_rtf,
        "text_char_count": txt_cnt,
        "image_width": img_w,
        "image_height": img_h,
        "image_bit_count": img_bpp,
        "file_count": file_cnt,
        "file_basenames": safe_basenames,
        "redacted_files": redacted_files,
        "owner_hwnd": owner_hwnd,
        "owner_pid": owner_pid,
        "owner_process_name": owner_proc,
        "clipboard_open_ok": open_ok,
        "redacted": redacted_files > 0,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_non_empty and is_empty:
        return ReadClipboardMetaOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_empty",
            reason=f"read_clipboard_meta expected non-empty clipboard, but clipboard is empty ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_has_format:
        fmt_map = {
            "text": has_text,
            "image": has_image,
            "files": has_files,
            "html": has_html,
            "rtf": has_rtf,
        }
        if not fmt_map.get(spec.expect_has_format, False):
            return ReadClipboardMetaOutcome(
                ok=False,
                status="assertion_failed",
                error_code="clipboard_format_missing",
                reason=(
                    f"read_clipboard_meta expected format={spec.expect_has_format!r}, "
                    f"available={fmt_names} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_min_sequence is not None and seq < spec.expect_min_sequence:
        return ReadClipboardMetaOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_sequence_too_low",
            reason=(
                f"read_clipboard_meta expected sequence_number >= {spec.expect_min_sequence}, "
                f"got {seq} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_sequence_changed_from is not None and seq == spec.expect_sequence_changed_from:
        return ReadClipboardMetaOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_sequence_unchanged",
            reason=(
                f"read_clipboard_meta expected sequence_number != {spec.expect_sequence_changed_from}, "
                f"still {seq} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_owner_process:
        want_p = spec.expect_owner_process.lower().removesuffix(".exe")
        got_p = owner_proc.lower().removesuffix(".exe")
        if want_p != got_p:
            return ReadClipboardMetaOutcome(
                ok=False,
                status="assertion_failed",
                error_code="clipboard_owner_mismatch",
                reason=(
                    f"read_clipboard_meta expected owner_process={spec.expect_owner_process!r}, "
                    f"got {owner_proc!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadClipboardMetaOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_clipboard_meta: seq={seq}, formats={fmt_cnt} "
            f"(text={has_text}, image={has_image}, files={has_files}, chars={txt_cnt}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 48th Zero-Coordinate Primitive: `read_audio_state` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_AUDIO_STATE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "include_capture",
        "peak_threshold",
        "expect_muted",
        "expect_mic_muted",
        "expect_audio_playing",
        "expect_min_volume",
        "expect_max_volume",
        "expect_device_contains",
    }
)


@dataclass(frozen=True, slots=True)
class ReadAudioStateSpec:
    include_capture: bool = True
    peak_threshold: float = 0.001
    expect_muted: bool | None = None
    expect_mic_muted: bool | None = None
    expect_audio_playing: bool | None = None
    expect_min_volume: float | None = None
    expect_max_volume: float | None = None
    expect_device_contains: str = ""


_RAS_S0 = ReadAudioStateSpec.include_capture.__set__
_RAS_S1 = ReadAudioStateSpec.peak_threshold.__set__
_RAS_S2 = ReadAudioStateSpec.expect_muted.__set__
_RAS_S3 = ReadAudioStateSpec.expect_mic_muted.__set__
_RAS_S4 = ReadAudioStateSpec.expect_audio_playing.__set__
_RAS_S5 = ReadAudioStateSpec.expect_min_volume.__set__
_RAS_S6 = ReadAudioStateSpec.expect_max_volume.__set__
_RAS_S7 = ReadAudioStateSpec.expect_device_contains.__set__


def _new_read_audio_state_spec(
    include_capture: bool,
    peak_threshold: float,
    expect_muted: bool | None,
    expect_mic_muted: bool | None,
    expect_audio_playing: bool | None,
    expect_min_volume: float | None,
    expect_max_volume: float | None,
    expect_device_contains: str,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadAudioStateSpec,
    _s0: Any = _RAS_S0,
    _s1: Any = _RAS_S1,
    _s2: Any = _RAS_S2,
    _s3: Any = _RAS_S3,
    _s4: Any = _RAS_S4,
    _s5: Any = _RAS_S5,
    _s6: Any = _RAS_S6,
    _s7: Any = _RAS_S7,
) -> ReadAudioStateSpec:
    obj = _new(_cls)
    _s0(obj, include_capture)
    _s1(obj, peak_threshold)
    _s2(obj, expect_muted)
    _s3(obj, expect_mic_muted)
    _s4(obj, expect_audio_playing)
    _s5(obj, expect_min_volume)
    _s6(obj, expect_max_volume)
    _s7(obj, expect_device_contains)
    return obj


@dataclass(slots=True)
class ReadAudioStateOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    has_output_device: bool = False
    device_name: str = ""
    volume_pct: float | None = None
    is_muted: bool | None = None
    channels: int = 0
    peak_level: float = 0.0
    is_audio_playing: bool = False
    has_input_device: bool = False
    mic_device_name: str = ""
    mic_volume_pct: float | None = None
    mic_is_muted: bool | None = None
    mic_channels: int = 0
    mic_peak_level: float = 0.0
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "has_output_device": self.has_output_device,
            "device_name": self.device_name,
            "volume_pct": self.volume_pct,
            "is_muted": self.is_muted,
            "channels": self.channels,
            "peak_level": self.peak_level,
            "is_audio_playing": self.is_audio_playing,
            "has_input_device": self.has_input_device,
            "mic_device_name": self.mic_device_name,
            "mic_volume_pct": self.mic_volume_pct,
            "mic_is_muted": self.mic_is_muted,
            "mic_channels": self.mic_channels,
            "mic_peak_level": self.mic_peak_level,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_audio_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadAudioStateSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_audio_state":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_audio_state'")
    if len(raw) == 1:
        return _new_read_audio_state_spec(True, 0.001, None, None, None, None, None, "")
    if not (raw.keys() <= _READ_AUDIO_STATE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_AUDIO_STATE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    inc_cap = True
    if "include_capture" in raw:
        inc_cap = raw["include_capture"]
        if type(inc_cap) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_capture': boolean required")

    pt_val = 0.001
    if "peak_threshold" in raw:
        v = raw["peak_threshold"]
        tv = type(v)
        if tv is int or tv is float:
            pt_val = float(v)
        elif isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"Validation failed at 'actions[{index}].peak_threshold': number in [0.0, 1.0] required")
        else:
            pt_val = float(v)
        if pt_val < 0.0 or pt_val > 1.0:
            raise ValueError(f"Validation failed at 'actions[{index}].peak_threshold': number in [0.0, 1.0] required")

    exp_muted: bool | None = None
    if "expect_muted" in raw:
        v = raw["expect_muted"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_muted': boolean required")
            exp_muted = v

    exp_mic: bool | None = None
    if "expect_mic_muted" in raw:
        v = raw["expect_mic_muted"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_mic_muted': boolean required")
            exp_mic = v

    exp_play: bool | None = None
    if "expect_audio_playing" in raw:
        v = raw["expect_audio_playing"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_audio_playing': boolean required")
            exp_play = v

    min_v: float | None = None
    if "expect_min_volume" in raw:
        v = raw["expect_min_volume"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_volume': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_volume': number in [0, 100] required"
                )
            min_v = fv

    max_v: float | None = None
    if "expect_max_volume" in raw:
        v = raw["expect_max_volume"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_volume': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_volume': number in [0, 100] required"
                )
            max_v = fv

    if min_v is not None and max_v is not None and min_v > max_v:
        raise ValueError(f"Validation failed at 'actions[{index}]': expect_min_volume must be <= expect_max_volume")

    dev_s = ""
    if "expect_device_contains" in raw:
        v = raw["expect_device_contains"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                dev_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_device_contains': string required")

    return _new_read_audio_state_spec(inc_cap, pt_val, exp_muted, exp_mic, exp_play, min_v, max_v, dev_s)


def _default_native_audio_state(include_capture: bool, peak_threshold: float) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_audio_state

        return read_win32_audio_state(include_capture=include_capture, peak_threshold=peak_threshold)
    except Exception:
        return None


async def execute_read_audio_state(
    spec: ReadAudioStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_audio_state_fn: Callable[[bool, float], dict[str, Any] | None] | None = None,
) -> ReadAudioStateOutcome:
    """Zero-screenshot Windows Core Audio output/input volume, mute & peak meter inspector."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadAudioStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_audio_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE inspecting Core Audio COM!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadAudioStateOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_audio_state blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_audio_state_fn if native_audio_state_fn is not None else _default_native_audio_state
    raw = await asyncio.to_thread(reader, spec.include_capture, spec.peak_threshold)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadAudioStateOutcome(
            ok=False,
            status="unavailable",
            error_code="audio_state_unavailable",
            reason=f"read_audio_state: Windows Core Audio endpoint unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    has_out = bool(raw.get("has_output_device", False))
    dev_name = str(raw.get("device_name") or "")
    vol_raw = raw.get("volume_pct")
    vol_f = float(vol_raw) if isinstance(vol_raw, (int, float)) and not isinstance(vol_raw, bool) else None
    is_mut = raw.get("is_muted") if isinstance(raw.get("is_muted"), bool) else None
    ch = int(raw.get("channels") or 0)
    pk_raw = raw.get("peak_level", 0.0)
    pk_f = float(pk_raw) if isinstance(pk_raw, (int, float)) and not isinstance(pk_raw, bool) else 0.0
    is_play = bool(raw.get("is_audio_playing", pk_f >= spec.peak_threshold and not bool(is_mut)))

    has_in = bool(raw.get("has_input_device", False))
    mic_name = str(raw.get("mic_device_name") or "")
    mvol_raw = raw.get("mic_volume_pct")
    mvol_f = float(mvol_raw) if isinstance(mvol_raw, (int, float)) and not isinstance(mvol_raw, bool) else None
    mic_mut = raw.get("mic_is_muted") if isinstance(raw.get("mic_is_muted"), bool) else None
    mch = int(raw.get("mic_channels") or 0)
    mpk_raw = raw.get("mic_peak_level", 0.0)
    mpk_f = float(mpk_raw) if isinstance(mpk_raw, (int, float)) and not isinstance(mpk_raw, bool) else 0.0
    elapsed = _ms()

    common: dict[str, Any] = {
        "has_output_device": has_out,
        "device_name": dev_name,
        "volume_pct": vol_f,
        "is_muted": is_mut,
        "channels": ch,
        "peak_level": pk_f,
        "is_audio_playing": is_play,
        "has_input_device": has_in,
        "mic_device_name": mic_name,
        "mic_volume_pct": mvol_f,
        "mic_is_muted": mic_mut,
        "mic_channels": mch,
        "mic_peak_level": mpk_f,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_muted is not None and is_mut != spec.expect_muted:
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_mute_mismatch",
            reason=f"read_audio_state expected is_muted={spec.expect_muted}, got {is_mut!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_mic_muted is not None and mic_mut != spec.expect_mic_muted:
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_mic_mute_mismatch",
            reason=f"read_audio_state expected mic_is_muted={spec.expect_mic_muted}, got {mic_mut!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_audio_playing is not None and is_play != spec.expect_audio_playing:
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_playback_mismatch",
            reason=(
                f"read_audio_state expected is_audio_playing={spec.expect_audio_playing}, "
                f"got {is_play} (peak={pk_f}) ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_min_volume is not None and (vol_f is None or vol_f < spec.expect_min_volume):
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_volume_below_min",
            reason=f"read_audio_state expected volume_pct >= {spec.expect_min_volume}, got {vol_f!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_volume is not None and (vol_f is None or vol_f > spec.expect_max_volume):
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_volume_above_max",
            reason=f"read_audio_state expected volume_pct <= {spec.expect_max_volume}, got {vol_f!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_device_contains and spec.expect_device_contains.lower() not in dev_name.lower():
        return ReadAudioStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="audio_device_mismatch",
            reason=(
                f"read_audio_state expected device containing {spec.expect_device_contains!r}, "
                f"got {dev_name!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadAudioStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_audio_state: {dev_name or 'no-output'} vol={vol_f}%, muted={is_mut}, "
            f"playing={is_play} (peak={pk_f}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 49th Zero-Coordinate Primitive: `read_tray_icons` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_VALID_TRAY_CATEGORIES = frozenset({"", "notify_app", "system_tray", "taskbar_app", "taskbar_shell"})

_READ_TRAY_ICONS_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "category",
        "target",
        "match_mode",
        "include_taskbar_apps",
        "include_overflow",
        "max_items",
        "require_found",
        "expect_contains",
    }
)


@dataclass(frozen=True, slots=True)
class ReadTrayIconsSpec:
    category: str = ""  # "" | "notify_app" | "system_tray" | "taskbar_app" | "taskbar_shell"
    target: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    include_taskbar_apps: bool = False
    include_overflow: bool = True
    max_items: int = 60
    require_found: bool = False
    expect_contains: str = ""
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_RTI_S0 = ReadTrayIconsSpec.category.__set__
_RTI_S1 = ReadTrayIconsSpec.target.__set__
_RTI_S2 = ReadTrayIconsSpec.match_mode.__set__
_RTI_S3 = ReadTrayIconsSpec.include_taskbar_apps.__set__
_RTI_S4 = ReadTrayIconsSpec.include_overflow.__set__
_RTI_S5 = ReadTrayIconsSpec.max_items.__set__
_RTI_S6 = ReadTrayIconsSpec.require_found.__set__
_RTI_S7 = ReadTrayIconsSpec.expect_contains.__set__
_RTI_S8 = ReadTrayIconsSpec.compiled_regex.__set__


def _new_read_tray_icons_spec(
    category: str,
    target: str,
    match_mode: str,
    include_taskbar_apps: bool,
    include_overflow: bool,
    max_items: int,
    require_found: bool,
    expect_contains: str,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadTrayIconsSpec,
    _s0: Any = _RTI_S0,
    _s1: Any = _RTI_S1,
    _s2: Any = _RTI_S2,
    _s3: Any = _RTI_S3,
    _s4: Any = _RTI_S4,
    _s5: Any = _RTI_S5,
    _s6: Any = _RTI_S6,
    _s7: Any = _RTI_S7,
    _s8: Any = _RTI_S8,
) -> ReadTrayIconsSpec:
    obj = _new(_cls)
    _s0(obj, category)
    _s1(obj, target)
    _s2(obj, match_mode)
    _s3(obj, include_taskbar_apps)
    _s4(obj, include_overflow)
    _s5(obj, max_items)
    _s6(obj, require_found)
    _s7(obj, expect_contains)
    _s8(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ReadTrayIconsOutcome:
    ok: bool
    status: str  # "ok" | "not_found" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    found: bool = False
    count: int = 0
    tray_hwnd: int = 0
    overflow_open: bool = False
    items: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "found": self.found,
            "count": self.count,
            "tray_hwnd": self.tray_hwnd,
            "overflow_open": self.overflow_open,
            "items": self.items,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_tray_icons_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTrayIconsSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_tray_icons":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_tray_icons'")
    if len(raw) == 1:
        return _new_read_tray_icons_spec("", "", "contains", False, True, 60, False, "", None)
    if not (raw.keys() <= _READ_TRAY_ICONS_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_TRAY_ICONS_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    cat_s = ""
    if "category" in raw:
        v = raw["category"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].category': string required")
            cat_s = v if v in _VALID_TRAY_CATEGORIES else v.strip().lower()
            if cat_s not in _VALID_TRAY_CATEGORIES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].category': must be one of {sorted(_VALID_TRAY_CATEGORIES)}"
                )

    tgt_s = ""
    if "target" in raw:
        v = raw["target"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                tgt_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    mm = "contains"
    compiled: re.Pattern[str] | None = None
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if mm == "regex" and tgt_s:
            try:
                compiled = re.compile(tgt_s, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex ({exc})") from exc

    inc_apps = False
    if "include_taskbar_apps" in raw:
        inc_apps = raw["include_taskbar_apps"]
        if type(inc_apps) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_taskbar_apps': boolean required")
    if cat_s == "taskbar_app" or cat_s == "taskbar_shell":
        inc_apps = True

    inc_ovf = True
    if "include_overflow" in raw:
        inc_ovf = raw["include_overflow"]
        if type(inc_ovf) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_overflow': boolean required")

    max_it = 60
    if "max_items" in raw:
        v = raw["max_items"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 120:
            raise ValueError(f"Validation failed at 'actions[{index}].max_items': integer in [1, 120] required")
        max_it = v if type(v) is int else int(v)

    req_f = False
    if "require_found" in raw:
        req_f = raw["require_found"]
        if type(req_f) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_found': boolean required")

    exp_c = ""
    if "expect_contains" in raw:
        v = raw["expect_contains"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp_c = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_contains': string required")

    return _new_read_tray_icons_spec(cat_s, tgt_s, mm, inc_apps, inc_ovf, max_it, req_f, exp_c, compiled)


def _default_native_tray_icons(monitor: Any, spec: ReadTrayIconsSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_tray_icons

        return read_win32_tray_icons(
            monitor,
            include_taskbar_apps=spec.include_taskbar_apps,
            include_overflow=spec.include_overflow,
            max_items=max(60, spec.max_items),
        )
    except Exception:
        return None


def _matches_tray_item(item: dict[str, Any], spec: ReadTrayIconsSpec) -> bool:
    if spec.category and str(item.get("category") or "").lower() != spec.category:
        return False
    if not spec.target:
        return True
    nm = str(item.get("name") or "")
    aid = str(item.get("automation_id") or "")
    if spec.match_mode == "exact":
        t_low = spec.target.lower()
        return nm.strip().lower() == t_low or aid.strip().lower() == t_low
    if spec.match_mode == "regex" and spec.compiled_regex is not None:
        return bool(spec.compiled_regex.search(nm) or spec.compiled_regex.search(aid))
    t_low = spec.target.lower()
    return (t_low in nm.lower()) or (t_low in aid.lower())


async def execute_read_tray_icons(
    spec: ReadTrayIconsSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_tray_icons_fn: Callable[[Any, ReadTrayIconsSpec], dict[str, Any] | None] | None = None,
) -> ReadTrayIconsOutcome:
    """Zero-screenshot Windows taskbar notification-area (system tray) icon & coordinate inspector."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadTrayIconsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_tray_icons: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Hard-block Tier-3 foreground windows BEFORE touching Shell_TrayWnd UIA!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text=spec.target,
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadTrayIconsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_tray_icons blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_tray_icons_fn if native_tray_icons_fn is not None else _default_native_tray_icons
    raw = await asyncio.to_thread(reader, mon_info, spec)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadTrayIconsOutcome(
            ok=False,
            status="unavailable",
            error_code="tray_icons_unavailable",
            reason=f"read_tray_icons: Shell_TrayWnd unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    raw_items = list(raw.get("items") or [])
    scrubbed: list[dict[str, Any]] = []
    any_redacted = False
    for it in raw_items:
        nm_s = str(it.get("name") or "")
        if len(nm_s) >= 20 and contains_sensitive_secret(nm_s):
            nm_s = "[REDACTED]"
            any_redacted = True
        out_it = dict(it)
        out_it["name"] = nm_s
        if _matches_tray_item(out_it, spec):
            scrubbed.append(out_it)
            if len(scrubbed) >= spec.max_items:
                break

    tray_hwnd = int(raw.get("tray_hwnd") or 0)
    ovf_open = bool(raw.get("overflow_open", False))
    found = len(scrubbed) > 0
    elapsed = _ms()

    if not found and (spec.require_found or spec.expect_contains):
        return ReadTrayIconsOutcome(
            ok=False,
            status="not_found",
            found=False,
            count=0,
            tray_hwnd=tray_hwnd,
            overflow_open=ovf_open,
            items=[],
            redacted=any_redacted,
            error_code="tray_icon_not_found",
            reason=f"read_tray_icons found 0 matching icon(s) ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    if spec.expect_contains:
        needle = spec.expect_contains.lower()
        if not any(needle in str(it.get("name") or "").lower() for it in scrubbed):
            return ReadTrayIconsOutcome(
                ok=False,
                status="assertion_failed",
                found=found,
                count=len(scrubbed),
                tray_hwnd=tray_hwnd,
                overflow_open=ovf_open,
                items=scrubbed,
                redacted=any_redacted,
                error_code="tray_icon_assertion_failed",
                reason=(
                    f"read_tray_icons expected an icon containing {spec.expect_contains!r}, "
                    f"none matched among {len(scrubbed)} icon(s) ({elapsed:.2f} ms)"
                ),
                elapsed_ms=elapsed,
                last_uia=uia0,
            )

    return ReadTrayIconsOutcome(
        ok=True,
        status="ok",
        found=found,
        count=len(scrubbed),
        tray_hwnd=tray_hwnd,
        overflow_open=ovf_open,
        items=scrubbed,
        redacted=any_redacted,
        reason=(
            f"read_tray_icons found {len(scrubbed)} icon(s) "
            f"(overflow_open={ovf_open}) in {elapsed:.2f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )


# ---------------------------------------------------------------------------
# 50th Zero-Coordinate Primitive (MILESTONE!): `read_network_state` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_VALID_NETWORK_INTERFACE_TYPES = frozenset({"", "ethernet", "wifi", "vpn", "virtual", "other"})

_READ_NETWORK_STATE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_online",
        "expect_interface_type",
        "expect_proxy_enabled",
        "expect_min_interfaces",
    }
)


@dataclass(frozen=True, slots=True)
class ReadNetworkStateSpec:
    expect_online: bool | None = None
    expect_interface_type: str = ""  # "" | "ethernet" | "wifi" | "vpn" | "virtual" | "other"
    expect_proxy_enabled: bool | None = None
    expect_min_interfaces: int | None = None


_RNS_S0 = ReadNetworkStateSpec.expect_online.__set__
_RNS_S1 = ReadNetworkStateSpec.expect_interface_type.__set__
_RNS_S2 = ReadNetworkStateSpec.expect_proxy_enabled.__set__
_RNS_S3 = ReadNetworkStateSpec.expect_min_interfaces.__set__


def _new_read_network_state_spec(
    expect_online: bool | None,
    expect_interface_type: str,
    expect_proxy_enabled: bool | None,
    expect_min_interfaces: int | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadNetworkStateSpec,
    _s0: Any = _RNS_S0,
    _s1: Any = _RNS_S1,
    _s2: Any = _RNS_S2,
    _s3: Any = _RNS_S3,
) -> ReadNetworkStateSpec:
    obj = _new(_cls)
    _s0(obj, expect_online)
    _s1(obj, expect_interface_type)
    _s2(obj, expect_proxy_enabled)
    _s3(obj, expect_min_interfaces)
    return obj


@dataclass(slots=True)
class ReadNetworkStateOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    is_online: bool = False
    via_lan: bool = False
    via_modem: bool = False
    is_offline_mode: bool = False
    proxy_enabled: bool = False
    active_interface_count: int = 0
    interface_types: list[str] = field(default_factory=list)
    has_ethernet: bool = False
    has_wifi: bool = False
    has_vpn: bool = False
    max_link_speed_mbps: float = 0.0
    has_active_traffic: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "is_online": self.is_online,
            "via_lan": self.via_lan,
            "via_modem": self.via_modem,
            "is_offline_mode": self.is_offline_mode,
            "proxy_enabled": self.proxy_enabled,
            "active_interface_count": self.active_interface_count,
            "interface_types": list(self.interface_types),
            "has_ethernet": self.has_ethernet,
            "has_wifi": self.has_wifi,
            "has_vpn": self.has_vpn,
            "max_link_speed_mbps": self.max_link_speed_mbps,
            "has_active_traffic": self.has_active_traffic,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_network_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadNetworkStateSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_network_state":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_network_state'")
    if len(raw) == 1:
        return _new_read_network_state_spec(None, "", None, None)
    if not (raw.keys() <= _READ_NETWORK_STATE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_NETWORK_STATE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    exp_on: bool | None = None
    if "expect_online" in raw:
        v = raw["expect_online"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_online': boolean required")
            exp_on = v

    it_s = ""
    if "expect_interface_type" in raw:
        v = raw["expect_interface_type"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_interface_type': string required")
            it_s = v if v in _VALID_NETWORK_INTERFACE_TYPES else v.strip().lower()
            if it_s not in _VALID_NETWORK_INTERFACE_TYPES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_interface_type': must be one of {sorted(_VALID_NETWORK_INTERFACE_TYPES)}"
                )

    exp_px: bool | None = None
    if "expect_proxy_enabled" in raw:
        v = raw["expect_proxy_enabled"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_proxy_enabled': boolean required")
            exp_px = v

    min_if: int | None = None
    if "expect_min_interfaces" in raw:
        v = raw["expect_min_interfaces"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_interfaces': integer in [0, 100] required"
                )
            min_if = v if type(v) is int else int(v)

    return _new_read_network_state_spec(exp_on, it_s, exp_px, min_if)


def _default_native_network_state() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_network_state

        return read_win32_network_state()
    except Exception:
        return None


async def execute_read_network_state(
    spec: ReadNetworkStateSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_network_state_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadNetworkStateOutcome:
    """Zero-screenshot, zero-packet privacy-safe Windows network & interface status inspector."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadNetworkStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_network_state: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE touching Win32 network telemetry!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadNetworkStateOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_network_state blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_network_state_fn if native_network_state_fn is not None else _default_native_network_state
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadNetworkStateOutcome(
            ok=False,
            status="unavailable",
            error_code="network_state_unavailable",
            reason=f"read_network_state: Windows network telemetry unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    is_on = bool(raw.get("is_online", False))
    via_lan = bool(raw.get("via_lan", False))
    via_mod = bool(raw.get("via_modem", False))
    off_mode = bool(raw.get("is_offline_mode", False))
    prox = bool(raw.get("proxy_enabled", False))
    act_cnt = int(raw.get("active_interface_count") or 0)
    itypes = sorted({str(t).lower() for t in (raw.get("interface_types") or []) if t})
    has_eth = bool(raw.get("has_ethernet", "ethernet" in itypes))
    has_wf = bool(raw.get("has_wifi", "wifi" in itypes))
    has_vpn = bool(raw.get("has_vpn", "vpn" in itypes))
    spd_raw = raw.get("max_link_speed_mbps", 0.0)
    spd_f = float(spd_raw) if isinstance(spd_raw, (int, float)) and not isinstance(spd_raw, bool) else 0.0
    has_tr = bool(raw.get("has_active_traffic", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "is_online": is_on,
        "via_lan": via_lan,
        "via_modem": via_mod,
        "is_offline_mode": off_mode,
        "proxy_enabled": prox,
        "active_interface_count": act_cnt,
        "interface_types": itypes,
        "has_ethernet": has_eth,
        "has_wifi": has_wf,
        "has_vpn": has_vpn,
        "max_link_speed_mbps": spd_f,
        "has_active_traffic": has_tr,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_online is not None and is_on != spec.expect_online:
        return ReadNetworkStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="network_online_mismatch",
            reason=f"read_network_state expected is_online={spec.expect_online}, got {is_on} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_interface_type and spec.expect_interface_type not in itypes:
        return ReadNetworkStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="network_interface_missing",
            reason=(
                f"read_network_state expected interface type {spec.expect_interface_type!r}, "
                f"active={itypes} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_proxy_enabled is not None and prox != spec.expect_proxy_enabled:
        return ReadNetworkStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="network_proxy_mismatch",
            reason=f"read_network_state expected proxy_enabled={spec.expect_proxy_enabled}, got {prox} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_interfaces is not None and act_cnt < spec.expect_min_interfaces:
        return ReadNetworkStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="network_interfaces_below_min",
            reason=(
                f"read_network_state expected active_interface_count >= {spec.expect_min_interfaces}, "
                f"got {act_cnt} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadNetworkStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_network_state: online={is_on}, interfaces={act_cnt} ({itypes}), "
            f"proxy_enabled={prox}, max_speed={spd_f} Mbps in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 51st Zero-Coordinate Primitive: `read_process_list` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_PROCESS_LIST_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "name",
        "match_mode",
        "include_memory",
        "top_by_memory",
        "max_items",
        "require_running",
        "expect_not_running",
        "expect_min_count",
        "expect_max_count",
    }
)


@dataclass(frozen=True, slots=True)
class ReadProcessListSpec:
    name: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    include_memory: bool = False
    top_by_memory: bool = False
    max_items: int = 50
    require_running: bool = False
    expect_not_running: bool = False
    expect_min_count: int | None = None
    expect_max_count: int | None = None
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_RPL_S0 = ReadProcessListSpec.name.__set__
_RPL_S1 = ReadProcessListSpec.match_mode.__set__
_RPL_S2 = ReadProcessListSpec.include_memory.__set__
_RPL_S3 = ReadProcessListSpec.top_by_memory.__set__
_RPL_S4 = ReadProcessListSpec.max_items.__set__
_RPL_S5 = ReadProcessListSpec.require_running.__set__
_RPL_S6 = ReadProcessListSpec.expect_not_running.__set__
_RPL_S7 = ReadProcessListSpec.expect_min_count.__set__
_RPL_S8 = ReadProcessListSpec.expect_max_count.__set__
_RPL_S9 = ReadProcessListSpec.compiled_regex.__set__


def _new_read_process_list_spec(
    name: str,
    match_mode: str,
    include_memory: bool,
    top_by_memory: bool,
    max_items: int,
    require_running: bool,
    expect_not_running: bool,
    expect_min_count: int | None,
    expect_max_count: int | None,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadProcessListSpec,
    _s0: Any = _RPL_S0,
    _s1: Any = _RPL_S1,
    _s2: Any = _RPL_S2,
    _s3: Any = _RPL_S3,
    _s4: Any = _RPL_S4,
    _s5: Any = _RPL_S5,
    _s6: Any = _RPL_S6,
    _s7: Any = _RPL_S7,
    _s8: Any = _RPL_S8,
    _s9: Any = _RPL_S9,
) -> ReadProcessListSpec:
    obj = _new(_cls)
    _s0(obj, name)
    _s1(obj, match_mode)
    _s2(obj, include_memory)
    _s3(obj, top_by_memory)
    _s4(obj, max_items)
    _s5(obj, require_running)
    _s6(obj, expect_not_running)
    _s7(obj, expect_min_count)
    _s8(obj, expect_max_count)
    _s9(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ReadProcessListOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    is_running: bool = False
    matched_count: int = 0
    returned_count: int = 0
    total_system_processes: int = 0
    total_working_set_mb: float | None = None
    items: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "is_running": self.is_running,
            "matched_count": self.matched_count,
            "returned_count": self.returned_count,
            "total_system_processes": self.total_system_processes,
            "total_working_set_mb": self.total_working_set_mb,
            "items": self.items,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_process_list_spec(raw: dict[str, Any], *, index: int = 0) -> ReadProcessListSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_process_list":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_process_list'")
    if len(raw) == 1:
        return _new_read_process_list_spec("", "contains", False, False, 50, False, False, None, None, None)
    if not (raw.keys() <= _READ_PROCESS_LIST_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_PROCESS_LIST_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    nm_s = ""
    if "name" in raw:
        v = raw["name"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                nm_s = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].name': string required")

    mm = "contains"
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )

    compiled: re.Pattern[str] | None = None
    if mm == "regex" and nm_s:
        try:
            compiled = re.compile(nm_s, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at 'actions[{index}].name': invalid regex ({exc})") from exc

    inc_mem = False
    if "include_memory" in raw:
        inc_mem = raw["include_memory"]
        if type(inc_mem) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_memory': boolean required")

    top_mem = False
    if "top_by_memory" in raw:
        top_mem = raw["top_by_memory"]
        if type(top_mem) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].top_by_memory': boolean required")

    req_run = False
    if "require_running" in raw:
        req_run = raw["require_running"]
        if type(req_run) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_running': boolean required")

    exp_not = False
    if "expect_not_running" in raw:
        exp_not = raw["expect_not_running"]
        if type(exp_not) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_not_running': boolean required")

    if req_run and exp_not:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': require_running and expect_not_running are mutually exclusive"
        )

    max_it = 50
    if "max_items" in raw:
        v = raw["max_items"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_items': integer in [1, 200] required")
        max_it = v if type(v) is int else int(v)

    min_c: int | None = None
    if "expect_min_count" in raw:
        v = raw["expect_min_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 1000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_count': integer in [0, 1000] required"
                )
            min_c = v if type(v) is int else int(v)

    max_c: int | None = None
    if "expect_max_count" in raw:
        v = raw["expect_max_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 1000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_count': integer in [0, 1000] required"
                )
            max_c = v if type(v) is int else int(v)

    if min_c is not None and max_c is not None and min_c > max_c:
        raise ValueError(f"Validation failed at 'actions[{index}]': expect_min_count must be <= expect_max_count")

    if top_mem:
        inc_mem = True

    return _new_read_process_list_spec(nm_s, mm, inc_mem, top_mem, max_it, req_run, exp_not, min_c, max_c, compiled)


def _default_native_process_list(spec: ReadProcessListSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_process_list

        return read_win32_process_list(
            name_filter=spec.name,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            include_memory=spec.include_memory,
            top_by_memory=spec.top_by_memory,
            max_items=spec.max_items,
        )
    except Exception:
        return None


async def execute_read_process_list(
    spec: ReadProcessListSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_process_list_fn: Callable[[ReadProcessListSpec], dict[str, Any] | None] | None = None,
) -> ReadProcessListOutcome:
    """Zero-screenshot, zero-cmdline Windows running process & memory inspector."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadProcessListOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_process_list: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE snapshotting OS processes!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text=spec.name,
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadProcessListOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_process_list blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_process_list_fn if native_process_list_fn is not None else _default_native_process_list
    raw = await asyncio.to_thread(reader, spec)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadProcessListOutcome(
            ok=False,
            status="unavailable",
            error_code="process_list_unavailable",
            reason=f"read_process_list: Windows process snapshot unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    raw_items = list(raw.get("items") or [])[: spec.max_items]
    clean_items = [
        {
            "process_name": str(it.get("process_name") or "")[:160],
            "pid": int(it.get("pid") or 0),
            "parent_pid": int(it.get("parent_pid") or 0),
            "threads": int(it.get("threads") or 0),
            "working_set_mb": (
                float(it["working_set_mb"])
                if isinstance(it.get("working_set_mb"), (int, float))
                and not isinstance(it.get("working_set_mb"), bool)
                else None
            ),
        }
        for it in raw_items
    ]
    matched_cnt = int(raw.get("matched_count", len(clean_items)))
    total_sys = int(raw.get("total_system_processes", matched_cnt))
    tot_ws_raw = raw.get("total_working_set_mb")
    tot_ws = (
        float(tot_ws_raw)
        if isinstance(tot_ws_raw, (int, float)) and not isinstance(tot_ws_raw, bool)
        else None
    )
    is_run = matched_cnt > 0
    elapsed = _ms()

    common: dict[str, Any] = {
        "is_running": is_run,
        "matched_count": matched_cnt,
        "returned_count": len(clean_items),
        "total_system_processes": total_sys,
        "total_working_set_mb": tot_ws,
        "items": clean_items,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.require_running and not is_run:
        return ReadProcessListOutcome(
            ok=False,
            status="assertion_failed",
            error_code="process_not_running",
            reason=f"read_process_list expected {spec.name or 'matching process'} to be running, found 0 ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_not_running and is_run:
        return ReadProcessListOutcome(
            ok=False,
            status="assertion_failed",
            error_code="process_still_running",
            reason=f"read_process_list expected {spec.name or 'matching process'} not running, found {matched_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_count is not None and matched_cnt < spec.expect_min_count:
        return ReadProcessListOutcome(
            ok=False,
            status="assertion_failed",
            error_code="process_count_below_min",
            reason=f"read_process_list expected count >= {spec.expect_min_count}, got {matched_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_count is not None and matched_cnt > spec.expect_max_count:
        return ReadProcessListOutcome(
            ok=False,
            status="assertion_failed",
            error_code="process_count_above_max",
            reason=f"read_process_list expected count <= {spec.expect_max_count}, got {matched_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadProcessListOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_process_list matched {matched_cnt}/{total_sys} process(es)"
            + (f" ({tot_ws:.1f} MB)" if tot_ws is not None else "")
            + f" in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 52nd Zero-Coordinate Primitive: `read_disk_space` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_DISK_SPACE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "drive",
        "include_removable",
        "include_network",
        "require_drive",
        "expect_min_free_gb",
        "expect_min_free_pct",
        "expect_max_used_pct",
    }
)


@dataclass(frozen=True, slots=True)
class ReadDiskSpaceSpec:
    drive: str = ""  # "" or normalized "C:"
    include_removable: bool = False
    include_network: bool = False
    require_drive: bool = False
    expect_min_free_gb: float | None = None
    expect_min_free_pct: float | None = None
    expect_max_used_pct: float | None = None


_RDS_S0 = ReadDiskSpaceSpec.drive.__set__
_RDS_S1 = ReadDiskSpaceSpec.include_removable.__set__
_RDS_S2 = ReadDiskSpaceSpec.include_network.__set__
_RDS_S3 = ReadDiskSpaceSpec.require_drive.__set__
_RDS_S4 = ReadDiskSpaceSpec.expect_min_free_gb.__set__
_RDS_S5 = ReadDiskSpaceSpec.expect_min_free_pct.__set__
_RDS_S6 = ReadDiskSpaceSpec.expect_max_used_pct.__set__


def _new_read_disk_space_spec(
    drive: str,
    include_removable: bool,
    include_network: bool,
    require_drive: bool,
    expect_min_free_gb: float | None,
    expect_min_free_pct: float | None,
    expect_max_used_pct: float | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDiskSpaceSpec,
    _s0: Any = _RDS_S0,
    _s1: Any = _RDS_S1,
    _s2: Any = _RDS_S2,
    _s3: Any = _RDS_S3,
    _s4: Any = _RDS_S4,
    _s5: Any = _RDS_S5,
    _s6: Any = _RDS_S6,
) -> ReadDiskSpaceSpec:
    obj = _new(_cls)
    _s0(obj, drive)
    _s1(obj, include_removable)
    _s2(obj, include_network)
    _s3(obj, require_drive)
    _s4(obj, expect_min_free_gb)
    _s5(obj, expect_min_free_pct)
    _s6(obj, expect_max_used_pct)
    return obj


@dataclass(slots=True)
class ReadDiskSpaceOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    drive_count: int = 0
    total_gb: float = 0.0
    free_gb: float = 0.0
    used_gb: float = 0.0
    min_free_gb: float | None = None
    min_free_pct: float | None = None
    max_used_pct: float | None = None
    drives: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "drive_count": self.drive_count,
            "total_gb": self.total_gb,
            "free_gb": self.free_gb,
            "used_gb": self.used_gb,
            "min_free_gb": self.min_free_gb,
            "min_free_pct": self.min_free_pct,
            "max_used_pct": self.max_used_pct,
            "drives": self.drives,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_disk_space_spec(raw: dict[str, Any], *, index: int = 0) -> ReadDiskSpaceSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_disk_space":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_disk_space'")
    if len(raw) == 1:
        return _new_read_disk_space_spec("", False, False, False, None, None, None)
    if not (raw.keys() <= _READ_DISK_SPACE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_DISK_SPACE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    drv_norm = ""
    if "drive" in raw:
        v = raw["drive"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].drive': string required")
            if len(v) == 1 and "A" <= v <= "Z":
                drv_norm = f"{v}:"
            elif len(v) == 2 and v[1] == ":" and "A" <= v[0] <= "Z":
                drv_norm = v
            else:
                drv_clean = v.strip().upper().rstrip("\\/:")
                if drv_clean:
                    if len(drv_clean) != 1 or not ("A" <= drv_clean <= "Z"):
                        raise ValueError(
                            f"Validation failed at 'actions[{index}].drive': expected single drive letter (e.g. 'C' or 'C:')"
                        )
                    drv_norm = f"{drv_clean}:"

    inc_rem = False
    if "include_removable" in raw:
        inc_rem = raw["include_removable"]
        if type(inc_rem) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_removable': boolean required")

    inc_net = False
    if "include_network" in raw:
        inc_net = raw["include_network"]
        if type(inc_net) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_network': boolean required")

    req_drv = False
    if "require_drive" in raw:
        req_drv = raw["require_drive"]
        if type(req_drv) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_drive': boolean required")

    min_gb: float | None = None
    if "expect_min_free_gb" in raw:
        v = raw["expect_min_free_gb"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_min_free_gb': number >= 0 required")
            else:
                fv = float(v)
            if fv < 0.0:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_min_free_gb': number >= 0 required")
            min_gb = fv

    min_pct: float | None = None
    if "expect_min_free_pct" in raw:
        v = raw["expect_min_free_pct"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_free_pct': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_free_pct': number in [0, 100] required"
                )
            min_pct = fv

    max_used: float | None = None
    if "expect_max_used_pct" in raw:
        v = raw["expect_max_used_pct"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_used_pct': number in [0, 100] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_used_pct': number in [0, 100] required"
                )
            max_used = fv

    return _new_read_disk_space_spec(drv_norm, inc_rem, inc_net, req_drv, min_gb, min_pct, max_used)


def _default_native_disk_space(spec: ReadDiskSpaceSpec) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_disk_space

        return read_win32_disk_space(
            drive=spec.drive,
            include_removable=spec.include_removable,
            include_network=spec.include_network,
        )
    except Exception:
        return None


async def execute_read_disk_space(
    spec: ReadDiskSpaceSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_disk_space_fn: Callable[[ReadDiskSpaceSpec], dict[str, Any] | None] | None = None,
) -> ReadDiskSpaceOutcome:
    """Zero-screenshot, zero-label, zero-serial Windows disk space & free-quota sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadDiskSpaceOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_disk_space: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE reading OS disk geometry!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text=spec.drive,
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDiskSpaceOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_disk_space blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_disk_space_fn if native_disk_space_fn is not None else _default_native_disk_space
    raw = await asyncio.to_thread(reader, spec)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDiskSpaceOutcome(
            ok=False,
            status="unavailable",
            error_code="disk_space_unavailable",
            reason=f"read_disk_space: Windows logical disk metrics unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    raw_drives = list(raw.get("drives") or [])
    clean_drives = [
        {
            "drive": str(d.get("drive") or "")[:3].upper(),
            "drive_type": str(d.get("drive_type") or "other")[:16],
            "total_gb": round(float(d.get("total_gb") or 0.0), 2),
            "free_gb": round(float(d.get("free_gb") or 0.0), 2),
            "used_gb": round(float(d.get("used_gb") or 0.0), 2),
            "free_pct": round(float(d.get("free_pct") or 0.0), 2),
            "used_pct": round(float(d.get("used_pct") or 0.0), 2),
        }
        for d in raw_drives
        if isinstance(d, dict)
    ]
    drv_cnt = len(clean_drives)
    tot_gb = round(sum(d["total_gb"] for d in clean_drives), 2)
    free_gb = round(sum(d["free_gb"] for d in clean_drives), 2)
    used_gb = round(sum(d["used_gb"] for d in clean_drives), 2)
    min_free_gb = round(min(d["free_gb"] for d in clean_drives), 2) if clean_drives else None
    min_free_pct = round(min(d["free_pct"] for d in clean_drives), 2) if clean_drives else None
    max_used_pct = round(max(d["used_pct"] for d in clean_drives), 2) if clean_drives else None
    elapsed = _ms()

    common: dict[str, Any] = {
        "drive_count": drv_cnt,
        "total_gb": tot_gb,
        "free_gb": free_gb,
        "used_gb": used_gb,
        "min_free_gb": min_free_gb,
        "min_free_pct": min_free_pct,
        "max_used_pct": max_used_pct,
        "drives": clean_drives,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.require_drive and drv_cnt == 0:
        return ReadDiskSpaceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="disk_drive_not_found",
            reason=f"read_disk_space expected mounted drive {spec.drive or '(any)'}, found 0 ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_free_gb is not None:
        if min_free_gb is None or min_free_gb < spec.expect_min_free_gb:
            return ReadDiskSpaceOutcome(
                ok=False,
                status="assertion_failed",
                error_code="disk_free_gb_below_min",
                reason=(
                    f"read_disk_space expected free_gb >= {spec.expect_min_free_gb:.2f}, "
                    f"got {min_free_gb} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_min_free_pct is not None:
        if min_free_pct is None or min_free_pct < spec.expect_min_free_pct:
            return ReadDiskSpaceOutcome(
                ok=False,
                status="assertion_failed",
                error_code="disk_free_pct_below_min",
                reason=(
                    f"read_disk_space expected free_pct >= {spec.expect_min_free_pct:.2f}%, "
                    f"got {min_free_pct}% ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_max_used_pct is not None:
        if max_used_pct is None or max_used_pct > spec.expect_max_used_pct:
            return ReadDiskSpaceOutcome(
                ok=False,
                status="assertion_failed",
                error_code="disk_used_pct_above_max",
                reason=(
                    f"read_disk_space expected used_pct <= {spec.expect_max_used_pct:.2f}%, "
                    f"got {max_used_pct}% ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadDiskSpaceOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_disk_space: {drv_cnt} drive(s), {free_gb:.2f}/{tot_gb:.2f} GiB free"
            + (f" (min {min_free_pct:.1f}% free)" if min_free_pct is not None else "")
            + f" in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 53rd Zero-Coordinate Primitive: `read_display_theme` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_VALID_THEME_MODES = frozenset({"", "light", "dark"})
_READ_DISPLAY_THEME_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_apps_theme",
        "expect_system_theme",
        "expect_high_contrast",
        "expect_transparency",
        "expect_animations",
        "expect_taskbar_auto_hide",
    }
)


@dataclass(frozen=True, slots=True)
class ReadDisplayThemeSpec:
    expect_apps_theme: str = ""  # "" | "light" | "dark"
    expect_system_theme: str = ""  # "" | "light" | "dark"
    expect_high_contrast: bool | None = None
    expect_transparency: bool | None = None
    expect_animations: bool | None = None
    expect_taskbar_auto_hide: bool | None = None


_RDT_S0 = ReadDisplayThemeSpec.expect_apps_theme.__set__
_RDT_S1 = ReadDisplayThemeSpec.expect_system_theme.__set__
_RDT_S2 = ReadDisplayThemeSpec.expect_high_contrast.__set__
_RDT_S3 = ReadDisplayThemeSpec.expect_transparency.__set__
_RDT_S4 = ReadDisplayThemeSpec.expect_animations.__set__
_RDT_S5 = ReadDisplayThemeSpec.expect_taskbar_auto_hide.__set__


def _new_read_display_theme_spec(
    expect_apps_theme: str,
    expect_system_theme: str,
    expect_high_contrast: bool | None,
    expect_transparency: bool | None,
    expect_animations: bool | None,
    expect_taskbar_auto_hide: bool | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDisplayThemeSpec,
    _s0: Any = _RDT_S0,
    _s1: Any = _RDT_S1,
    _s2: Any = _RDT_S2,
    _s3: Any = _RDT_S3,
    _s4: Any = _RDT_S4,
    _s5: Any = _RDT_S5,
) -> ReadDisplayThemeSpec:
    obj = _new(_cls)
    _s0(obj, expect_apps_theme)
    _s1(obj, expect_system_theme)
    _s2(obj, expect_high_contrast)
    _s3(obj, expect_transparency)
    _s4(obj, expect_animations)
    _s5(obj, expect_taskbar_auto_hide)
    return obj


@dataclass(slots=True)
class ReadDisplayThemeOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    apps_theme: str = "light"
    system_theme: str = "light"
    is_dark_mode: bool = False
    high_contrast_enabled: bool = False
    transparency_enabled: bool = True
    animations_enabled: bool = True
    accent_color_hex: str = ""
    accent_on_taskbar: bool = False
    accent_on_titlebar: bool = False
    taskbar_auto_hide: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "apps_theme": self.apps_theme,
            "system_theme": self.system_theme,
            "is_dark_mode": self.is_dark_mode,
            "high_contrast_enabled": self.high_contrast_enabled,
            "transparency_enabled": self.transparency_enabled,
            "animations_enabled": self.animations_enabled,
            "accent_color_hex": self.accent_color_hex,
            "accent_on_taskbar": self.accent_on_taskbar,
            "accent_on_titlebar": self.accent_on_titlebar,
            "taskbar_auto_hide": self.taskbar_auto_hide,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_display_theme_spec(raw: dict[str, Any], *, index: int = 0) -> ReadDisplayThemeSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_display_theme":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_display_theme'")
    if len(raw) == 1:
        return _new_read_display_theme_spec("", "", None, None, None, None)
    if not (raw.keys() <= _READ_DISPLAY_THEME_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_DISPLAY_THEME_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    exp_apps = ""
    if "expect_apps_theme" in raw:
        v = raw["expect_apps_theme"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_apps_theme': string required")
            exp_apps = v if v in _VALID_THEME_MODES else v.strip().lower()
            if exp_apps not in _VALID_THEME_MODES:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_apps_theme': must be '', 'light', or 'dark'")

    exp_sys = ""
    if "expect_system_theme" in raw:
        v = raw["expect_system_theme"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_system_theme': string required")
            exp_sys = v if v in _VALID_THEME_MODES else v.strip().lower()
            if exp_sys not in _VALID_THEME_MODES:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_system_theme': must be '', 'light', or 'dark'")

    exp_hc: bool | None = None
    if "expect_high_contrast" in raw:
        exp_hc = raw["expect_high_contrast"]
        if exp_hc is not None and type(exp_hc) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_high_contrast': boolean required")

    exp_tr: bool | None = None
    if "expect_transparency" in raw:
        exp_tr = raw["expect_transparency"]
        if exp_tr is not None and type(exp_tr) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_transparency': boolean required")

    exp_an: bool | None = None
    if "expect_animations" in raw:
        exp_an = raw["expect_animations"]
        if exp_an is not None and type(exp_an) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_animations': boolean required")

    exp_tb: bool | None = None
    if "expect_taskbar_auto_hide" in raw:
        exp_tb = raw["expect_taskbar_auto_hide"]
        if exp_tb is not None and type(exp_tb) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_taskbar_auto_hide': boolean required")

    return _new_read_display_theme_spec(exp_apps, exp_sys, exp_hc, exp_tr, exp_an, exp_tb)


def _default_native_display_theme() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_display_theme

        return read_win32_display_theme()
    except Exception:
        return None


async def execute_read_display_theme(
    spec: ReadDisplayThemeSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_display_theme_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadDisplayThemeOutcome:
    """Zero-screenshot, zero-PII Windows theme, high-contrast, accent & taskbar-state sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadDisplayThemeOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_display_theme: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE reading desktop preferences!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDisplayThemeOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_display_theme blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_display_theme_fn if native_display_theme_fn is not None else _default_native_display_theme
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDisplayThemeOutcome(
            ok=False,
            status="unavailable",
            error_code="display_theme_unavailable",
            reason=f"read_display_theme: Windows theme settings unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    apps_t = "dark" if str(raw.get("apps_theme") or "light").strip().lower() == "dark" else "light"
    sys_t = "dark" if str(raw.get("system_theme") or apps_t).strip().lower() == "dark" else "light"
    is_dark = apps_t == "dark"
    hc = bool(raw.get("high_contrast_enabled", False))
    transp = bool(raw.get("transparency_enabled", True))
    anim = bool(raw.get("animations_enabled", True))
    acc_raw = str(raw.get("accent_color_hex") or "").strip().upper()
    acc_hex = acc_raw if (len(acc_raw) == 7 and acc_raw.startswith("#")) else ""
    acc_tb = bool(raw.get("accent_on_taskbar", False))
    acc_title = bool(raw.get("accent_on_titlebar", False))
    tb_hide = bool(raw.get("taskbar_auto_hide", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "apps_theme": apps_t,
        "system_theme": sys_t,
        "is_dark_mode": is_dark,
        "high_contrast_enabled": hc,
        "transparency_enabled": transp,
        "animations_enabled": anim,
        "accent_color_hex": acc_hex,
        "accent_on_taskbar": acc_tb,
        "accent_on_titlebar": acc_title,
        "taskbar_auto_hide": tb_hide,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_apps_theme and apps_t != spec.expect_apps_theme:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_apps_mismatch",
            reason=f"read_display_theme expected apps_theme={spec.expect_apps_theme!r}, got {apps_t!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_system_theme and sys_t != spec.expect_system_theme:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_system_mismatch",
            reason=f"read_display_theme expected system_theme={spec.expect_system_theme!r}, got {sys_t!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_high_contrast is not None and hc != spec.expect_high_contrast:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_high_contrast_mismatch",
            reason=f"read_display_theme expected high_contrast={spec.expect_high_contrast}, got {hc} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_transparency is not None and transp != spec.expect_transparency:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_transparency_mismatch",
            reason=f"read_display_theme expected transparency={spec.expect_transparency}, got {transp} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_animations is not None and anim != spec.expect_animations:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_animations_mismatch",
            reason=f"read_display_theme expected animations={spec.expect_animations}, got {anim} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_taskbar_auto_hide is not None and tb_hide != spec.expect_taskbar_auto_hide:
        return ReadDisplayThemeOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_theme_taskbar_autohide_mismatch",
            reason=f"read_display_theme expected taskbar_auto_hide={spec.expect_taskbar_auto_hide}, got {tb_hide} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadDisplayThemeOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_display_theme: apps={apps_t}, system={sys_t}, high_contrast={hc}, "
            f"accent={acc_hex or 'none'}, taskbar_auto_hide={tb_hide} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 54th Zero-Coordinate Primitive: `read_system_locale` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_SYSTEM_LOCALE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_ui_language_prefix",
        "expect_user_locale_prefix",
        "expect_is_24h_clock",
        "expect_decimal_separator",
        "expect_utc_offset_minutes",
    }
)


@dataclass(frozen=True, slots=True)
class ReadSystemLocaleSpec:
    expect_ui_language_prefix: str = ""
    expect_user_locale_prefix: str = ""
    expect_is_24h_clock: bool | None = None
    expect_decimal_separator: str = ""
    expect_utc_offset_minutes: int | None = None


_RSL_S0 = ReadSystemLocaleSpec.expect_ui_language_prefix.__set__
_RSL_S1 = ReadSystemLocaleSpec.expect_user_locale_prefix.__set__
_RSL_S2 = ReadSystemLocaleSpec.expect_is_24h_clock.__set__
_RSL_S3 = ReadSystemLocaleSpec.expect_decimal_separator.__set__
_RSL_S4 = ReadSystemLocaleSpec.expect_utc_offset_minutes.__set__


def _new_read_system_locale_spec(
    expect_ui_language_prefix: str,
    expect_user_locale_prefix: str,
    expect_is_24h_clock: bool | None,
    expect_decimal_separator: str,
    expect_utc_offset_minutes: int | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadSystemLocaleSpec,
    _s0: Any = _RSL_S0,
    _s1: Any = _RSL_S1,
    _s2: Any = _RSL_S2,
    _s3: Any = _RSL_S3,
    _s4: Any = _RSL_S4,
) -> ReadSystemLocaleSpec:
    obj = _new(_cls)
    _s0(obj, expect_ui_language_prefix)
    _s1(obj, expect_user_locale_prefix)
    _s2(obj, expect_is_24h_clock)
    _s3(obj, expect_decimal_separator)
    _s4(obj, expect_utc_offset_minutes)
    return obj


@dataclass(slots=True)
class ReadSystemLocaleOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    ui_language: str = ""
    user_locale: str = ""
    system_locale: str = ""
    short_date_format: str = ""
    short_time_format: str = ""
    is_24h_clock: bool = True
    decimal_separator: str = "."
    list_separator: str = ","
    timezone_name: str = ""
    utc_offset_minutes: int = 0
    is_dst: bool = False
    local_date: str = ""
    local_time: str = ""
    local_iso: str = ""
    weekday: str = ""
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "ui_language": self.ui_language,
            "user_locale": self.user_locale,
            "system_locale": self.system_locale,
            "short_date_format": self.short_date_format,
            "short_time_format": self.short_time_format,
            "is_24h_clock": self.is_24h_clock,
            "decimal_separator": self.decimal_separator,
            "list_separator": self.list_separator,
            "timezone_name": self.timezone_name,
            "utc_offset_minutes": self.utc_offset_minutes,
            "is_dst": self.is_dst,
            "local_date": self.local_date,
            "local_time": self.local_time,
            "local_iso": self.local_iso,
            "weekday": self.weekday,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_system_locale_spec(raw: dict[str, Any], *, index: int = 0) -> ReadSystemLocaleSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_system_locale":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_system_locale'")
    if len(raw) == 1:
        return _new_read_system_locale_spec("", "", None, "", None)
    if not (raw.keys() <= _READ_SYSTEM_LOCALE_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_SYSTEM_LOCALE_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    ui_lang = ""
    if "expect_ui_language_prefix" in raw:
        v = raw["expect_ui_language_prefix"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_ui_language_prefix': string required")
            ui_lang = v.strip()
            if len(ui_lang) > 32:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_ui_language_prefix': max length 32")

    usr_loc = ""
    if "expect_user_locale_prefix" in raw:
        v = raw["expect_user_locale_prefix"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_user_locale_prefix': string required")
            usr_loc = v.strip()
            if len(usr_loc) > 32:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_user_locale_prefix': max length 32")

    is_24: bool | None = None
    if "expect_is_24h_clock" in raw:
        is_24 = raw["expect_is_24h_clock"]
        if is_24 is not None and type(is_24) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_is_24h_clock': boolean required")

    dec_sep = ""
    if "expect_decimal_separator" in raw:
        v = raw["expect_decimal_separator"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_decimal_separator': string required")
            dec_sep = v.strip()
            if len(dec_sep) > 4:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_decimal_separator': max length 4")

    off_val: int | None = None
    if "expect_utc_offset_minutes" in raw:
        v = raw["expect_utc_offset_minutes"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < -720 or v > 840:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_utc_offset_minutes': integer in [-720, 840] required"
                )
            off_val = v if type(v) is int else int(v)

    return _new_read_system_locale_spec(ui_lang, usr_loc, is_24, dec_sep, off_val)


def _default_native_system_locale() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_system_locale

        return read_win32_system_locale()
    except Exception:
        return None


async def execute_read_system_locale(
    spec: ReadSystemLocaleSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_system_locale_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadSystemLocaleOutcome:
    """Zero-screenshot, zero-PII Windows UI language, regional formatting, timezone & clock sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadSystemLocaleOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_system_locale: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE reading OS locale & clock!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadSystemLocaleOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_system_locale blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_system_locale_fn if native_system_locale_fn is not None else _default_native_system_locale
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadSystemLocaleOutcome(
            ok=False,
            status="unavailable",
            error_code="system_locale_unavailable",
            reason=f"read_system_locale: Windows locale & timezone metrics unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    ui_lang = str(raw.get("ui_language") or "")[:32]
    user_loc = str(raw.get("user_locale") or "")[:32]
    sys_loc = str(raw.get("system_locale") or "")[:32]
    sd_fmt = str(raw.get("short_date_format") or "")[:32]
    st_fmt = str(raw.get("short_time_format") or "")[:32]
    is_24h = bool(raw.get("is_24h_clock", True))
    dec_sep = str(raw.get("decimal_separator") or ".")[:4]
    list_sep = str(raw.get("list_separator") or ",")[:4]
    tz_name = str(raw.get("timezone_name") or "")[:64]
    utc_off = int(raw.get("utc_offset_minutes") or 0)
    is_dst = bool(raw.get("is_dst", False))
    loc_date = str(raw.get("local_date") or "")[:16]
    loc_time = str(raw.get("local_time") or "")[:16]
    loc_iso = str(raw.get("local_iso") or "")[:40]
    wkday = str(raw.get("weekday") or "")[:16]
    elapsed = _ms()

    common: dict[str, Any] = {
        "ui_language": ui_lang,
        "user_locale": user_loc,
        "system_locale": sys_loc,
        "short_date_format": sd_fmt,
        "short_time_format": st_fmt,
        "is_24h_clock": is_24h,
        "decimal_separator": dec_sep,
        "list_separator": list_sep,
        "timezone_name": tz_name,
        "utc_offset_minutes": utc_off,
        "is_dst": is_dst,
        "local_date": loc_date,
        "local_time": loc_time,
        "local_iso": loc_iso,
        "weekday": wkday,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_ui_language_prefix:
        if not ui_lang.lower().startswith(spec.expect_ui_language_prefix.lower()):
            return ReadSystemLocaleOutcome(
                ok=False,
                status="assertion_failed",
                error_code="system_locale_ui_language_mismatch",
                reason=(
                    f"read_system_locale expected ui_language starting with {spec.expect_ui_language_prefix!r}, "
                    f"got {ui_lang!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_user_locale_prefix:
        if not user_loc.lower().startswith(spec.expect_user_locale_prefix.lower()):
            return ReadSystemLocaleOutcome(
                ok=False,
                status="assertion_failed",
                error_code="system_locale_user_locale_mismatch",
                reason=(
                    f"read_system_locale expected user_locale starting with {spec.expect_user_locale_prefix!r}, "
                    f"got {user_loc!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_is_24h_clock is not None and is_24h != spec.expect_is_24h_clock:
        return ReadSystemLocaleOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_locale_clock_format_mismatch",
            reason=f"read_system_locale expected is_24h_clock={spec.expect_is_24h_clock}, got {is_24h} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_decimal_separator and dec_sep != spec.expect_decimal_separator:
        return ReadSystemLocaleOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_locale_decimal_separator_mismatch",
            reason=(
                f"read_system_locale expected decimal_separator={spec.expect_decimal_separator!r}, "
                f"got {dec_sep!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_utc_offset_minutes is not None and utc_off != spec.expect_utc_offset_minutes:
        return ReadSystemLocaleOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_locale_utc_offset_mismatch",
            reason=(
                f"read_system_locale expected utc_offset_minutes={spec.expect_utc_offset_minutes}, "
                f"got {utc_off} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadSystemLocaleOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_system_locale: ui={ui_lang}, locale={user_loc}, date_fmt={sd_fmt!r}, "
            f"24h={is_24h}, utc_offset={utc_off:+d}m in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 55th Zero-Coordinate Primitive: `read_input_devices` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_INPUT_DEVICES_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_mouse_present",
        "expect_mouse_swapped",
        "expect_touch_supported",
        "expect_min_keyboards",
        "expect_min_mice",
    }
)


@dataclass(frozen=True, slots=True)
class ReadInputDevicesSpec:
    expect_mouse_present: bool | None = None
    expect_mouse_swapped: bool | None = None
    expect_touch_supported: bool | None = None
    expect_min_keyboards: int | None = None
    expect_min_mice: int | None = None


_RID_S0 = ReadInputDevicesSpec.expect_mouse_present.__set__
_RID_S1 = ReadInputDevicesSpec.expect_mouse_swapped.__set__
_RID_S2 = ReadInputDevicesSpec.expect_touch_supported.__set__
_RID_S3 = ReadInputDevicesSpec.expect_min_keyboards.__set__
_RID_S4 = ReadInputDevicesSpec.expect_min_mice.__set__


def _new_read_input_devices_spec(
    expect_mouse_present: bool | None = None,
    expect_mouse_swapped: bool | None = None,
    expect_touch_supported: bool | None = None,
    expect_min_keyboards: int | None = None,
    expect_min_mice: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadInputDevicesSpec,
    _s0: Any = _RID_S0,
    _s1: Any = _RID_S1,
    _s2: Any = _RID_S2,
    _s3: Any = _RID_S3,
    _s4: Any = _RID_S4,
) -> ReadInputDevicesSpec:
    obj = _new(_cls)
    _s0(obj, expect_mouse_present)
    _s1(obj, expect_mouse_swapped)
    _s2(obj, expect_touch_supported)
    _s3(obj, expect_min_keyboards)
    _s4(obj, expect_min_mice)
    return obj


@dataclass(slots=True)
class ReadInputDevicesOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    mouse_present: bool = False
    mouse_swapped_buttons: bool = False
    mouse_buttons: int = 0
    mouse_wheel_present: bool = False
    mouse_horizontal_wheel: bool = False
    touch_supported: bool = False
    multi_touch_supported: bool = False
    pen_supported: bool = False
    max_touch_points: int = 0
    is_tablet_slate_mode: bool = False
    raw_mouse_count: int = 0
    raw_keyboard_count: int = 0
    raw_hid_count: int = 0
    total_raw_devices: int = 0
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "mouse_present": self.mouse_present,
            "mouse_swapped_buttons": self.mouse_swapped_buttons,
            "mouse_buttons": self.mouse_buttons,
            "mouse_wheel_present": self.mouse_wheel_present,
            "mouse_horizontal_wheel": self.mouse_horizontal_wheel,
            "touch_supported": self.touch_supported,
            "multi_touch_supported": self.multi_touch_supported,
            "pen_supported": self.pen_supported,
            "max_touch_points": self.max_touch_points,
            "is_tablet_slate_mode": self.is_tablet_slate_mode,
            "raw_mouse_count": self.raw_mouse_count,
            "raw_keyboard_count": self.raw_keyboard_count,
            "raw_hid_count": self.raw_hid_count,
            "total_raw_devices": self.total_raw_devices,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_input_devices_spec(raw: dict[str, Any], *, index: int = 0) -> ReadInputDevicesSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': object required")
    if raw.get("kind") != "read_input_devices":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_input_devices'")
    if len(raw) == 1:
        return _new_read_input_devices_spec()
    if not (raw.keys() <= _READ_INPUT_DEVICES_ALLOWED_FIELDS):
        extra = sorted(raw.keys() - _READ_INPUT_DEVICES_ALLOWED_FIELDS)
        raise ValueError(f"Validation failed at 'actions[{index}]': unexpected field(s) {extra}")

    exp_mp: bool | None = None
    if "expect_mouse_present" in raw:
        exp_mp = raw["expect_mouse_present"]
        if exp_mp is not None and type(exp_mp) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_mouse_present': boolean required")

    exp_ms: bool | None = None
    if "expect_mouse_swapped" in raw:
        exp_ms = raw["expect_mouse_swapped"]
        if exp_ms is not None and type(exp_ms) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_mouse_swapped': boolean required")

    exp_ts: bool | None = None
    if "expect_touch_supported" in raw:
        exp_ts = raw["expect_touch_supported"]
        if exp_ts is not None and type(exp_ts) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_touch_supported': boolean required")

    min_k: int | None = None
    if "expect_min_keyboards" in raw:
        v = raw["expect_min_keyboards"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_min_keyboards': integer in [0, 100] required")
            min_k = v if type(v) is int else int(v)

    min_m: int | None = None
    if "expect_min_mice" in raw:
        v = raw["expect_min_mice"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_min_mice': integer in [0, 100] required")
            min_m = v if type(v) is int else int(v)

    return _new_read_input_devices_spec(exp_mp, exp_ms, exp_ts, min_k, min_m)


def _default_native_input_devices() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_input_devices

        return read_win32_input_devices()
    except Exception:
        return None


async def execute_read_input_devices(
    spec: ReadInputDevicesSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_input_devices_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadInputDevicesOutcome:
    """Zero-screenshot, zero-serial Windows input hardware capability & RawInput counter."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadInputDevicesOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_input_devices: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE inspecting OS input devices!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadInputDevicesOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_input_devices blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_input_devices_fn if native_input_devices_fn is not None else _default_native_input_devices
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadInputDevicesOutcome(
            ok=False,
            status="unavailable",
            error_code="input_devices_unavailable",
            reason=f"read_input_devices: Windows input device metrics unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    m_pres = bool(raw.get("mouse_present", False))
    m_swap = bool(raw.get("mouse_swapped_buttons", False))
    m_btns = max(0, int(raw.get("mouse_buttons") or 0))
    m_whl = bool(raw.get("mouse_wheel_present", False))
    m_hwhl = bool(raw.get("mouse_horizontal_wheel", False))
    t_sup = bool(raw.get("touch_supported", False))
    mt_sup = bool(raw.get("multi_touch_supported", False))
    p_sup = bool(raw.get("pen_supported", False))
    max_tp = max(0, int(raw.get("max_touch_points") or 0))
    slate = bool(raw.get("is_tablet_slate_mode", False))
    r_mice = max(0, int(raw.get("raw_mouse_count") or 0))
    r_kbds = max(0, int(raw.get("raw_keyboard_count") or 0))
    r_hids = max(0, int(raw.get("raw_hid_count") or 0))
    tot_raw = r_mice + r_kbds + r_hids
    elapsed = _ms()

    common: dict[str, Any] = {
        "mouse_present": m_pres,
        "mouse_swapped_buttons": m_swap,
        "mouse_buttons": m_btns,
        "mouse_wheel_present": m_whl,
        "mouse_horizontal_wheel": m_hwhl,
        "touch_supported": t_sup,
        "multi_touch_supported": mt_sup,
        "pen_supported": p_sup,
        "max_touch_points": max_tp,
        "is_tablet_slate_mode": slate,
        "raw_mouse_count": r_mice,
        "raw_keyboard_count": r_kbds,
        "raw_hid_count": r_hids,
        "total_raw_devices": tot_raw,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_mouse_present is not None and m_pres != spec.expect_mouse_present:
        return ReadInputDevicesOutcome(
            ok=False,
            status="assertion_failed",
            error_code="input_devices_mouse_present_mismatch",
            reason=f"read_input_devices expected mouse_present={spec.expect_mouse_present}, got {m_pres} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_mouse_swapped is not None and m_swap != spec.expect_mouse_swapped:
        return ReadInputDevicesOutcome(
            ok=False,
            status="assertion_failed",
            error_code="input_devices_mouse_swapped_mismatch",
            reason=f"read_input_devices expected mouse_swapped={spec.expect_mouse_swapped}, got {m_swap} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_touch_supported is not None and t_sup != spec.expect_touch_supported:
        return ReadInputDevicesOutcome(
            ok=False,
            status="assertion_failed",
            error_code="input_devices_touch_mismatch",
            reason=f"read_input_devices expected touch_supported={spec.expect_touch_supported}, got {t_sup} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_keyboards is not None and r_kbds < spec.expect_min_keyboards:
        return ReadInputDevicesOutcome(
            ok=False,
            status="assertion_failed",
            error_code="input_devices_keyboards_below_min",
            reason=f"read_input_devices expected raw_keyboard_count >= {spec.expect_min_keyboards}, got {r_kbds} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_mice is not None and r_mice < spec.expect_min_mice:
        return ReadInputDevicesOutcome(
            ok=False,
            status="assertion_failed",
            error_code="input_devices_mice_below_min",
            reason=f"read_input_devices expected raw_mouse_count >= {spec.expect_min_mice}, got {r_mice} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadInputDevicesOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_input_devices: mice={r_mice} (swapped={m_swap}, buttons={m_btns}), "
            f"keyboards={r_kbds}, hid={r_hids}, touch={t_sup} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 56th Zero-Coordinate Semantic Primitive: `read_screen_orientation`
# ---------------------------------------------------------------------------

_VALID_SCREEN_ORIENTATIONS = frozenset({"landscape", "portrait", "landscape_flipped", "portrait_flipped"})
_VALID_ORIENTATION_DEGREES = frozenset({0, 90, 180, 270})


_READ_SCREEN_ORIENTATION_ALLOWED = frozenset(
    (
        "kind",
        "expect_orientation",
        "expect_orientation_degrees",
        "expect_min_refresh_hz",
        "expect_max_refresh_hz",
        "expect_min_monitors",
        "expect_has_rotated_monitor",
        "expect_has_portrait_monitor",
        "expect_has_high_refresh_monitor",
        "expect_is_remote_session",
        "max_monitors",
    )
)


@dataclass(frozen=True, slots=True)
class ReadScreenOrientationSpec:
    expect_orientation: str = ""
    expect_orientation_degrees: int | None = None
    expect_min_refresh_hz: int | None = None
    expect_max_refresh_hz: int | None = None
    expect_min_monitors: int | None = None
    expect_has_rotated_monitor: bool | None = None
    expect_has_portrait_monitor: bool | None = None
    expect_has_high_refresh_monitor: bool | None = None
    expect_is_remote_session: bool | None = None
    max_monitors: int = 16


_RSO_S0 = ReadScreenOrientationSpec.expect_orientation.__set__
_RSO_S1 = ReadScreenOrientationSpec.expect_orientation_degrees.__set__
_RSO_S2 = ReadScreenOrientationSpec.expect_min_refresh_hz.__set__
_RSO_S3 = ReadScreenOrientationSpec.expect_max_refresh_hz.__set__
_RSO_S4 = ReadScreenOrientationSpec.expect_min_monitors.__set__
_RSO_S5 = ReadScreenOrientationSpec.expect_has_rotated_monitor.__set__
_RSO_S6 = ReadScreenOrientationSpec.expect_has_portrait_monitor.__set__
_RSO_S7 = ReadScreenOrientationSpec.expect_has_high_refresh_monitor.__set__
_RSO_S8 = ReadScreenOrientationSpec.expect_is_remote_session.__set__
_RSO_S9 = ReadScreenOrientationSpec.max_monitors.__set__


def _new_read_screen_orientation_spec(
    expect_orientation: str = "",
    expect_orientation_degrees: int | None = None,
    expect_min_refresh_hz: int | None = None,
    expect_max_refresh_hz: int | None = None,
    expect_min_monitors: int | None = None,
    expect_has_rotated_monitor: bool | None = None,
    expect_has_portrait_monitor: bool | None = None,
    expect_has_high_refresh_monitor: bool | None = None,
    expect_is_remote_session: bool | None = None,
    max_monitors: int = 16,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadScreenOrientationSpec,
    _s0: Any = _RSO_S0,
    _s1: Any = _RSO_S1,
    _s2: Any = _RSO_S2,
    _s3: Any = _RSO_S3,
    _s4: Any = _RSO_S4,
    _s5: Any = _RSO_S5,
    _s6: Any = _RSO_S6,
    _s7: Any = _RSO_S7,
    _s8: Any = _RSO_S8,
    _s9: Any = _RSO_S9,
) -> ReadScreenOrientationSpec:
    obj = _new(_cls)
    _s0(obj, expect_orientation)
    _s1(obj, expect_orientation_degrees)
    _s2(obj, expect_min_refresh_hz)
    _s3(obj, expect_max_refresh_hz)
    _s4(obj, expect_min_monitors)
    _s5(obj, expect_has_rotated_monitor)
    _s6(obj, expect_has_portrait_monitor)
    _s7(obj, expect_has_high_refresh_monitor)
    _s8(obj, expect_is_remote_session)
    _s9(obj, max_monitors)
    return obj


@dataclass(slots=True)
class ReadScreenOrientationOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    monitor_count: int = 0
    primary_orientation: str = ""
    primary_orientation_degrees: int = 0
    primary_width_px: int = 0
    primary_height_px: int = 0
    primary_refresh_hz: int = 0
    primary_bits_per_pixel: int = 0
    max_refresh_hz: int = 0
    has_rotated_monitor: bool = False
    has_portrait_monitor: bool = False
    has_high_refresh_monitor: bool = False
    is_remote_session: bool = False
    is_remote_controlled: bool = False
    virtual_width_px: int = 0
    virtual_height_px: int = 0
    monitors: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "monitor_count": self.monitor_count,
            "primary_orientation": self.primary_orientation,
            "primary_orientation_degrees": self.primary_orientation_degrees,
            "primary_width_px": self.primary_width_px,
            "primary_height_px": self.primary_height_px,
            "primary_refresh_hz": self.primary_refresh_hz,
            "primary_bits_per_pixel": self.primary_bits_per_pixel,
            "max_refresh_hz": self.max_refresh_hz,
            "has_rotated_monitor": self.has_rotated_monitor,
            "has_portrait_monitor": self.has_portrait_monitor,
            "has_high_refresh_monitor": self.has_high_refresh_monitor,
            "is_remote_session": self.is_remote_session,
            "is_remote_controlled": self.is_remote_controlled,
            "virtual_width_px": self.virtual_width_px,
            "virtual_height_px": self.virtual_height_px,
            "monitors": self.monitors,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_screen_orientation_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadScreenOrientationSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")
    if len(raw) == 1 and "kind" in raw:
        return _new_read_screen_orientation_spec()
    if not (raw.keys() <= _READ_SCREEN_ORIENTATION_ALLOWED):
        extra = sorted(raw.keys() - _READ_SCREEN_ORIENTATION_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_orient = ""
    if "expect_orientation" in raw:
        v = raw["expect_orientation"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_orientation': string required")
            if v in _VALID_SCREEN_ORIENTATIONS:
                exp_orient = v
            else:
                exp_orient = v.strip().lower()
                if exp_orient and exp_orient not in _VALID_SCREEN_ORIENTATIONS:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].expect_orientation': must be one of {sorted(_VALID_SCREEN_ORIENTATIONS)}"
                    )

    exp_deg: int | None = None
    if "expect_orientation_degrees" in raw:
        v = raw["expect_orientation_degrees"]
        if v is not None:
            if (
                (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int)))
                or v not in _VALID_ORIENTATION_DEGREES
            ):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_orientation_degrees': must be one of [0, 90, 180, 270]"
                )
            exp_deg = v if type(v) is int else int(v)

    min_hz: int | None = None
    if "expect_min_refresh_hz" in raw:
        v = raw["expect_min_refresh_hz"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 1000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_refresh_hz': integer in [1, 1000] required"
                )
            min_hz = v if type(v) is int else int(v)

    max_hz: int | None = None
    if "expect_max_refresh_hz" in raw:
        v = raw["expect_max_refresh_hz"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 1000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_refresh_hz': integer in [1, 1000] required"
                )
            max_hz = v if type(v) is int else int(v)

    if min_hz is not None and max_hz is not None and min_hz > max_hz:
        raise ValueError(
            f"Validation failed at 'actions[{index}].expect_min_refresh_hz': cannot exceed expect_max_refresh_hz"
        )

    min_mons: int | None = None
    if "expect_min_monitors" in raw:
        v = raw["expect_min_monitors"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 32:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_monitors': integer in [1, 32] required"
                )
            min_mons = v if type(v) is int else int(v)

    exp_rot: bool | None = None
    if "expect_has_rotated_monitor" in raw:
        exp_rot = raw["expect_has_rotated_monitor"]
        if exp_rot is not None and type(exp_rot) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_has_rotated_monitor': boolean required")

    exp_port: bool | None = None
    if "expect_has_portrait_monitor" in raw:
        exp_port = raw["expect_has_portrait_monitor"]
        if exp_port is not None and type(exp_port) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_has_portrait_monitor': boolean required")

    exp_high: bool | None = None
    if "expect_has_high_refresh_monitor" in raw:
        exp_high = raw["expect_has_high_refresh_monitor"]
        if exp_high is not None and type(exp_high) is not bool:
            raise ValueError(
                f"Validation failed at 'actions[{index}].expect_has_high_refresh_monitor': boolean required"
            )

    exp_rem: bool | None = None
    if "expect_is_remote_session" in raw:
        exp_rem = raw["expect_is_remote_session"]
        if exp_rem is not None and type(exp_rem) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_is_remote_session': boolean required")

    max_mons = 16
    if "max_monitors" in raw:
        v = raw["max_monitors"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 32:
            raise ValueError(f"Validation failed at 'actions[{index}].max_monitors': integer in [1, 32] required")
        max_mons = v if type(v) is int else int(v)

    return _new_read_screen_orientation_spec(
        exp_orient, exp_deg, min_hz, max_hz, min_mons, exp_rot, exp_port, exp_high, exp_rem, max_mons
    )


def _default_native_screen_orientation(max_monitors: int = 16) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_screen_orientation

        return read_win32_screen_orientation(max_monitors=max_monitors)
    except Exception:
        return None


async def execute_read_screen_orientation(
    spec: ReadScreenOrientationSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_screen_orientation_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadScreenOrientationOutcome:
    """Zero-screenshot, zero-EDID/serial Windows display refresh-rate, orientation & RDP sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadScreenOrientationOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_screen_orientation: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    # Hard-block Tier-3 foreground windows BEFORE inspecting OS display settings!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadScreenOrientationOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_screen_orientation blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_screen_orientation_fn
        if native_screen_orientation_fn is not None
        else _default_native_screen_orientation
    )
    raw = await asyncio.to_thread(reader, spec.max_monitors)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadScreenOrientationOutcome(
            ok=False,
            status="unavailable",
            error_code="screen_orientation_unavailable",
            reason=f"read_screen_orientation: Windows display settings unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    raw_mons = raw.get("monitors") or []
    clean_mons: list[dict[str, Any]] = []
    for idx_m, m in enumerate(raw_mons[: spec.max_monitors]):
        if not isinstance(m, dict):
            continue
        mw = max(0, int(m.get("width_px") or 0))
        mh = max(0, int(m.get("height_px") or 0))
        o_name = str(m.get("orientation") or ("portrait" if mh > mw else "landscape")).strip().lower()
        if o_name not in _VALID_SCREEN_ORIENTATIONS:
            o_name = "portrait" if mh > mw else "landscape"
        o_deg = int(m.get("orientation_degrees") or 0)
        if o_deg not in _VALID_ORIENTATION_DEGREES:
            o_deg = 90 if o_name == "portrait" else (180 if o_name == "landscape_flipped" else (270 if o_name == "portrait_flipped" else 0))
        clean_mons.append(
            {
                "index": idx_m,
                "is_primary": bool(m.get("is_primary", idx_m == 0)),
                "left_px": int(m.get("left_px") or 0),
                "top_px": int(m.get("top_px") or 0),
                "width_px": mw,
                "height_px": mh,
                "refresh_hz": max(0, int(m.get("refresh_hz") or 0)),
                "bits_per_pixel": max(0, int(m.get("bits_per_pixel") or 0)),
                "orientation": o_name,
                "orientation_degrees": o_deg,
            }
        )

    mon_cnt = max(len(clean_mons), max(0, int(raw.get("monitor_count") or 0)))
    pri = clean_mons[0] if clean_mons else None
    pri_orient = str(raw.get("primary_orientation") or (pri["orientation"] if pri else "landscape")).strip().lower()
    pri_deg = int(raw.get("primary_orientation_degrees") if raw.get("primary_orientation_degrees") is not None else (pri["orientation_degrees"] if pri else 0))
    pri_w = max(0, int(raw.get("primary_width_px") or (pri["width_px"] if pri else 0)))
    pri_h = max(0, int(raw.get("primary_height_px") or (pri["height_px"] if pri else 0)))
    pri_hz = max(0, int(raw.get("primary_refresh_hz") or (pri["refresh_hz"] if pri else 0)))
    pri_bpp = max(0, int(raw.get("primary_bits_per_pixel") or (pri["bits_per_pixel"] if pri else 0)))
    max_hz = max(
        pri_hz,
        max((int(m["refresh_hz"]) for m in clean_mons), default=0),
        max(0, int(raw.get("max_refresh_hz") or 0)),
    )
    has_rot = bool(raw.get("has_rotated_monitor", any(m["orientation_degrees"] != 0 for m in clean_mons)))
    has_port = bool(
        raw.get(
            "has_portrait_monitor",
            any(m["height_px"] > m["width_px"] or m["orientation_degrees"] in (90, 270) for m in clean_mons),
        )
    )
    has_high_hz = bool(raw.get("has_high_refresh_monitor", max_hz >= 100))
    is_remote = bool(raw.get("is_remote_session", False))
    is_remote_ctrl = bool(raw.get("is_remote_controlled", False))
    virt_w = max(0, int(raw.get("virtual_width_px") or pri_w))
    virt_h = max(0, int(raw.get("virtual_height_px") or pri_h))
    elapsed = _ms()

    common: dict[str, Any] = {
        "monitor_count": mon_cnt,
        "primary_orientation": pri_orient,
        "primary_orientation_degrees": pri_deg,
        "primary_width_px": pri_w,
        "primary_height_px": pri_h,
        "primary_refresh_hz": pri_hz,
        "primary_bits_per_pixel": pri_bpp,
        "max_refresh_hz": max_hz,
        "has_rotated_monitor": has_rot,
        "has_portrait_monitor": has_port,
        "has_high_refresh_monitor": has_high_hz,
        "is_remote_session": is_remote,
        "is_remote_controlled": is_remote_ctrl,
        "virtual_width_px": virt_w,
        "virtual_height_px": virt_h,
        "monitors": clean_mons,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_orientation and pri_orient != spec.expect_orientation:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_orientation_mismatch",
            reason=f"read_screen_orientation expected primary_orientation={spec.expect_orientation!r}, got {pri_orient!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_orientation_degrees is not None and pri_deg != spec.expect_orientation_degrees:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_orientation_degrees_mismatch",
            reason=f"read_screen_orientation expected primary_orientation_degrees={spec.expect_orientation_degrees}, got {pri_deg} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_refresh_hz is not None and pri_hz < spec.expect_min_refresh_hz:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_refresh_hz_below_min",
            reason=f"read_screen_orientation expected primary_refresh_hz >= {spec.expect_min_refresh_hz}, got {pri_hz} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_refresh_hz is not None and pri_hz > spec.expect_max_refresh_hz:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_refresh_hz_above_max",
            reason=f"read_screen_orientation expected primary_refresh_hz <= {spec.expect_max_refresh_hz}, got {pri_hz} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_monitors is not None and mon_cnt < spec.expect_min_monitors:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_monitors_below_min",
            reason=f"read_screen_orientation expected monitor_count >= {spec.expect_min_monitors}, got {mon_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_has_rotated_monitor is not None and has_rot != spec.expect_has_rotated_monitor:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_rotated_mismatch",
            reason=f"read_screen_orientation expected has_rotated_monitor={spec.expect_has_rotated_monitor}, got {has_rot} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_has_portrait_monitor is not None and has_port != spec.expect_has_portrait_monitor:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_portrait_mismatch",
            reason=f"read_screen_orientation expected has_portrait_monitor={spec.expect_has_portrait_monitor}, got {has_port} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_has_high_refresh_monitor is not None and has_high_hz != spec.expect_has_high_refresh_monitor:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_high_refresh_mismatch",
            reason=f"read_screen_orientation expected has_high_refresh_monitor={spec.expect_has_high_refresh_monitor}, got {has_high_hz} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_is_remote_session is not None and is_remote != spec.expect_is_remote_session:
        return ReadScreenOrientationOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screen_remote_session_mismatch",
            reason=f"read_screen_orientation expected is_remote_session={spec.expect_is_remote_session}, got {is_remote} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadScreenOrientationOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_screen_orientation: {mon_cnt} monitor(s), primary={pri_w}x{pri_h}@{pri_hz}Hz "
            f"{pri_orient}({pri_deg}deg, {pri_bpp}bpp), remote={is_remote} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 57th Zero-Coordinate Semantic Primitive: `read_window_zorder`
# ---------------------------------------------------------------------------


def _zorder_rect_union_area(rects: list[tuple[int, int, int, int]]) -> int:
    """Exact 2D union area of clipped axis-aligned rectangles `(x1, y1, x2, y2)` via O(N log N) sweep-line."""
    n = len(rects)
    if n == 0:
        return 0
    if n == 1:
        x1, y1, x2, y2 = rects[0]
        return (x2 - x1) * (y2 - y1) if (x2 > x1 and y2 > y1) else 0
    if n == 2:
        ax1, ay1, ax2, ay2 = rects[0]
        bx1, by1, bx2, by2 = rects[1]
        a = (ax2 - ax1) * (ay2 - ay1) if (ax2 > ax1 and ay2 > ay1) else 0
        b = (bx2 - bx1) * (by2 - by1) if (bx2 > bx1 and by2 > by1) else 0
        ox = (ax2 if ax2 < bx2 else bx2) - (ax1 if ax1 > bx1 else bx1)
        oy = (ay2 if ay2 < by2 else by2) - (ay1 if ay1 > by1 else by1)
        return a + b - (ox * oy if (ox > 0 and oy > 0 and a > 0 and b > 0) else 0)
    events: list[tuple[int, int, int, int]] = []
    ev_app = events.append
    for x1, y1, x2, y2 in rects:
        if x2 > x1 and y2 > y1:
            ev_app((x1, 1, y1, y2))
            ev_app((x2, 0, y1, y2))
    if not events:
        return 0
    events.sort()
    active: list[tuple[int, int]] = []
    insort = bisect.insort
    bleft = bisect.bisect_left
    total = 0
    prev_x = events[0][0]
    covered_y = 0
    i = 0
    m = len(events)
    while i < m:
        x = events[i][0]
        dx = x - prev_x
        if dx > 0 and covered_y > 0:
            total += dx * covered_y
        prev_x = x
        while i < m and events[i][0] == x:
            _, is_add, y1, y2 = events[i]
            iv = (y1, y2)
            if is_add:
                insort(active, iv)
            else:
                del active[bleft(active, iv)]
            i += 1
        if not active:
            covered_y = 0
        elif len(active) == 1:
            covered_y = active[0][1] - active[0][0]
        else:
            cur_s, cur_e = active[0]
            cy = 0
            for s, e in active[1:]:
                if s <= cur_e:
                    if e > cur_e:
                        cur_e = e
                else:
                    cy += cur_e - cur_s
                    cur_s, cur_e = s, e
            covered_y = cy + (cur_e - cur_s)
    return total


def _proc_stem_eq(have: str, want: str) -> bool:
    h = have.strip().lower()
    w = want.strip().lower()
    if not h or not w:
        return False
    if h == w:
        return True
    hs = h[:-4] if h.endswith(".exe") else h
    ws = w[:-4] if w.endswith(".exe") else w
    return hs == ws


_READ_WINDOW_ZORDER_ALLOWED = frozenset(
    (
        "kind",
        "target_process",
        "target_title",
        "at_x",
        "at_y",
        "max_windows",
        "expect_target_unoccluded",
        "expect_max_occluded_ratio",
        "expect_target_is_top",
        "expect_point_process",
        "expect_max_topmost_count",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWindowZOrderSpec:
    target_process: str = ""
    target_title: str = ""
    at_x: int | None = None
    at_y: int | None = None
    max_windows: int = 25
    expect_target_unoccluded: bool | None = None
    expect_max_occluded_ratio: float | None = None
    expect_target_is_top: bool | None = None
    expect_point_process: str = ""
    expect_max_topmost_count: int | None = None


_RWZ_S0 = ReadWindowZOrderSpec.target_process.__set__
_RWZ_S1 = ReadWindowZOrderSpec.target_title.__set__
_RWZ_S2 = ReadWindowZOrderSpec.at_x.__set__
_RWZ_S3 = ReadWindowZOrderSpec.at_y.__set__
_RWZ_S4 = ReadWindowZOrderSpec.max_windows.__set__
_RWZ_S5 = ReadWindowZOrderSpec.expect_target_unoccluded.__set__
_RWZ_S6 = ReadWindowZOrderSpec.expect_max_occluded_ratio.__set__
_RWZ_S7 = ReadWindowZOrderSpec.expect_target_is_top.__set__
_RWZ_S8 = ReadWindowZOrderSpec.expect_point_process.__set__
_RWZ_S9 = ReadWindowZOrderSpec.expect_max_topmost_count.__set__


def _new_read_window_zorder_spec(
    target_process: str = "",
    target_title: str = "",
    at_x: int | None = None,
    at_y: int | None = None,
    max_windows: int = 25,
    expect_target_unoccluded: bool | None = None,
    expect_max_occluded_ratio: float | None = None,
    expect_target_is_top: bool | None = None,
    expect_point_process: str = "",
    expect_max_topmost_count: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowZOrderSpec,
    _s0: Any = _RWZ_S0,
    _s1: Any = _RWZ_S1,
    _s2: Any = _RWZ_S2,
    _s3: Any = _RWZ_S3,
    _s4: Any = _RWZ_S4,
    _s5: Any = _RWZ_S5,
    _s6: Any = _RWZ_S6,
    _s7: Any = _RWZ_S7,
    _s8: Any = _RWZ_S8,
    _s9: Any = _RWZ_S9,
) -> ReadWindowZOrderSpec:
    obj = _new(_cls)
    _s0(obj, target_process)
    _s1(obj, target_title)
    _s2(obj, at_x)
    _s3(obj, at_y)
    _s4(obj, max_windows)
    _s5(obj, expect_target_unoccluded)
    _s6(obj, expect_max_occluded_ratio)
    _s7(obj, expect_target_is_top)
    _s8(obj, expect_point_process)
    _s9(obj, expect_max_topmost_count)
    return obj


@dataclass(slots=True)
class ReadWindowZOrderOutcome:
    ok: bool
    status: str  # "ok" | "target_not_found" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    window_count: int = 0
    topmost_count: int = 0
    foreground_hwnd: int = 0
    target_hwnd: int = 0
    target_process: str = ""
    target_title: str = ""
    target_z_index: int = -1
    target_is_topmost: bool = False
    target_occluded: bool = False
    target_occluded_by_topmost: bool = False
    target_occluded_ratio: float = 0.0
    occluding_windows: list[dict[str, Any]] = field(default_factory=list)
    window_at_point: dict[str, Any] | None = None
    windows: list[dict[str, Any]] = field(default_factory=list)
    redacted_window_count: int = 0
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "window_count": self.window_count,
            "topmost_count": self.topmost_count,
            "foreground_hwnd": self.foreground_hwnd,
            "target_hwnd": self.target_hwnd,
            "target_process": self.target_process,
            "target_title": self.target_title,
            "target_z_index": self.target_z_index,
            "target_is_topmost": self.target_is_topmost,
            "target_occluded": self.target_occluded,
            "target_occluded_by_topmost": self.target_occluded_by_topmost,
            "target_occluded_ratio": self.target_occluded_ratio,
            "occluding_windows": self.occluding_windows,
            "window_at_point": self.window_at_point,
            "windows": self.windows,
            "redacted_window_count": self.redacted_window_count,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_window_zorder_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadWindowZOrderSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")
    if len(raw) == 1 and "kind" in raw:
        return _new_read_window_zorder_spec()
    if not (raw.keys() <= _READ_WINDOW_ZORDER_ALLOWED):
        extra = sorted(raw.keys() - _READ_WINDOW_ZORDER_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    t_proc = ""
    if "target_process" in raw:
        v = raw["target_process"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                t_proc = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target_process': string required")

    t_title = ""
    if "target_title" in raw:
        v = raw["target_title"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                t_title = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target_title': string required")

    at_x: int | None = None
    if "at_x" in raw:
        v = raw["at_x"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 1000:
                raise ValueError(f"Validation failed at 'actions[{index}].at_x': integer in [0, 1000] required")
            at_x = v if type(v) is int else int(v)

    at_y: int | None = None
    if "at_y" in raw:
        v = raw["at_y"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 1000:
                raise ValueError(f"Validation failed at 'actions[{index}].at_y': integer in [0, 1000] required")
            at_y = v if type(v) is int else int(v)

    if (at_x is None) != (at_y is None):
        raise ValueError(f"Validation failed at 'actions[{index}]': 'at_x' and 'at_y' must be specified together")

    exp_pt_proc = ""
    if "expect_point_process" in raw:
        v = raw["expect_point_process"]
        if v is not None:
            if type(v) is str or isinstance(v, str):
                exp_pt_proc = v.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_point_process': string required")
        if exp_pt_proc and at_x is None:
            raise ValueError(
                f"Validation failed at 'actions[{index}].expect_point_process': requires 'at_x' and 'at_y'"
            )

    max_w = 25
    if "max_windows" in raw:
        v = raw["max_windows"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 80:
            raise ValueError(f"Validation failed at 'actions[{index}].max_windows': integer in [1, 80] required")
        max_w = v if type(v) is int else int(v)

    exp_unocc: bool | None = None
    if "expect_target_unoccluded" in raw:
        exp_unocc = raw["expect_target_unoccluded"]
        if exp_unocc is not None and type(exp_unocc) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_target_unoccluded': boolean required")

    exp_max_ratio: float | None = None
    if "expect_max_occluded_ratio" in raw:
        v = raw["expect_max_occluded_ratio"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_occluded_ratio': number in [0.0, 1.0] required"
                )
            else:
                fv = float(v)
            if fv < 0.0 or fv > 1.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_occluded_ratio': number in [0.0, 1.0] required"
                )
            exp_max_ratio = fv

    exp_top: bool | None = None
    if "expect_target_is_top" in raw:
        exp_top = raw["expect_target_is_top"]
        if exp_top is not None and type(exp_top) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_target_is_top': boolean required")

    max_tm: int | None = None
    if "expect_max_topmost_count" in raw:
        v = raw["expect_max_topmost_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_topmost_count': integer in [0, 100] required"
                )
            max_tm = v if type(v) is int else int(v)

    return _new_read_window_zorder_spec(
        t_proc, t_title, at_x, at_y, max_w, exp_unocc, exp_max_ratio, exp_top, exp_pt_proc, max_tm
    )


def _default_native_window_zorder(max_windows: int = 40) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_window_zorder

        return read_win32_window_zorder(max_windows=max_windows)
    except Exception:
        return None


async def execute_read_window_zorder(
    spec: ReadWindowZOrderSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_window_zorder_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadWindowZOrderOutcome:
    """Zero-screenshot true Z-order stack, exact occlusion ratio, and point-ownership sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowZOrderOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_window_zorder: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None
    dummy_click = ClickAction(x=500, y=500)

    # Hard-block Tier-3 foreground windows BEFORE walking the OS Z-order stack!
    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=dummy_click,
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowZOrderOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_window_zorder blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_window_zorder_fn
        if native_window_zorder_fn is not None
        else _default_native_window_zorder
    )
    fetch_cap = min(80, max(spec.max_windows + 15, 40))
    raw = await asyncio.to_thread(reader, fetch_cap)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowZOrderOutcome(
            ok=False,
            status="unavailable",
            error_code="window_zorder_unavailable",
            reason=f"read_window_zorder: Windows Z-order enumeration unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    fg_hwnd = int(raw.get("foreground_hwnd") or (fg.hwnd if fg is not None else 0))
    mon_w = max(1, int(raw.get("primary_width_px") or 1920))
    mon_h = max(1, int(raw.get("primary_height_px") or 1080))
    raw_wins = raw.get("windows") or []

    # Sanitize & Tier-3 redact EVERY window in the Z-order stack (preserving exact geometry for occlusion!)
    sanitized: list[dict[str, Any]] = []
    redacted_cnt = 0
    for idx_w, w in enumerate(raw_wins):
        if not isinstance(w, dict):
            continue
        whwnd = int(w.get("hwnd") or 0)
        wpid = int(w.get("pid") or 0)
        wproc = str(w.get("process_name") or "").strip()
        wtitle_raw = str(w.get("window_title") or "").strip()
        wfg_shim = ForegroundWindowInfo(hwnd=whwnd, pid=wpid, process_name=wproc, window_title=wtitle_raw)
        w_dec = gatekeeper._check_never_touch(
            action=dummy_click,
            foreground=wfg_shim,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        is_t3 = bool(w_dec is not None and w_dec.verdict == GateVerdict.DENY)
        pub_title = "[REDACTED_TIER3]" if is_t3 else wtitle_raw[:160]
        if is_t3:
            redacted_cnt += 1
        r_px = w.get("rect_px") or [0, 0, 0, 0]
        if len(r_px) != 4:
            r_px = [0, 0, 0, 0]
        rx1, ry1, rx2, ry2 = int(r_px[0]), int(r_px[1]), int(r_px[2]), int(r_px[3])
        b_norm = w.get("bbox_norm")
        if not b_norm or len(b_norm) != 4:
            b_norm = [
                max(0, min(1000, int(round(rx1 * 1000.0 / mon_w)))),
                max(0, min(1000, int(round(ry1 * 1000.0 / mon_h)))),
                max(0, min(1000, int(round(rx2 * 1000.0 / mon_w)))),
                max(0, min(1000, int(round(ry2 * 1000.0 / mon_h)))),
            ]
        sanitized.append(
            {
                "z_index": idx_w,
                "hwnd": whwnd,
                "pid": wpid,
                "process_name": wproc,
                "window_title": pub_title,
                "is_foreground": bool(w.get("is_foreground", whwnd == fg_hwnd and fg_hwnd != 0)),
                "is_topmost": bool(w.get("is_topmost", False)),
                "blocked_tier3": is_t3,
                "rect_px": [rx1, ry1, rx2, ry2],
                "bbox_norm": [int(b_norm[0]), int(b_norm[1]), int(b_norm[2]), int(b_norm[3])],
            }
        )

    topmost_cnt = sum(1 for w in sanitized if w["is_topmost"])

    # Locate target window (explicit filter OR foreground window)
    explicit_target = bool(spec.target_process or spec.target_title)
    target_entry: dict[str, Any] | None = None
    if explicit_target:
        t_title_low = spec.target_title.lower()
        for w in sanitized:
            if spec.target_process and not _proc_stem_eq(w["process_name"], spec.target_process):
                continue
            if t_title_low:
                if w["blocked_tier3"] or t_title_low not in w["window_title"].lower():
                    continue
            target_entry = w
            break
    else:
        for w in sanitized:
            if w["is_foreground"] or (fg_hwnd and w["hwnd"] == fg_hwnd):
                target_entry = w
                break
        if target_entry is None and sanitized:
            target_entry = sanitized[0]

    # Point-ownership hit-test at normalized (at_x, at_y)
    win_at_pt: dict[str, Any] | None = None
    if spec.at_x is not None and spec.at_y is not None:
        px_pt = int(round((spec.at_x / 1000.0) * mon_w))
        py_pt = int(round((spec.at_y / 1000.0) * mon_h))
        for w in sanitized:
            rx1, ry1, rx2, ry2 = w["rect_px"]
            if rx1 <= px_pt < rx2 and ry1 <= py_pt < ry2:
                win_at_pt = {
                    "z_index": w["z_index"],
                    "hwnd": w["hwnd"],
                    "process_name": w["process_name"],
                    "window_title": w["window_title"],
                    "is_topmost": w["is_topmost"],
                    "blocked_tier3": w["blocked_tier3"],
                    "bbox_norm": w["bbox_norm"],
                }
                break

    # Exact 2D rectangle-union occlusion ratio against all windows strictly above target_entry in Z-order
    occluders: list[dict[str, Any]] = []
    occluded_ratio = 0.0
    occluded_by_topmost = False
    if target_entry is not None:
        tx1, ty1, tx2, ty2 = target_entry["rect_px"]
        t_area = max(0, tx2 - tx1) * max(0, ty2 - ty1)
        t_z = int(target_entry["z_index"])
        clipped: list[tuple[int, int, int, int]] = []
        if t_area > 0:
            for w in sanitized[:t_z]:
                wx1, wy1, wx2, wy2 = w["rect_px"]
                ix1 = tx1 if tx1 > wx1 else wx1
                iy1 = ty1 if ty1 > wy1 else wy1
                ix2 = tx2 if tx2 < wx2 else wx2
                iy2 = ty2 if ty2 < wy2 else wy2
                if ix2 > ix1 and iy2 > iy1:
                    clipped.append((ix1, iy1, ix2, iy2))
                    if w["is_topmost"]:
                        occluded_by_topmost = True
                    occluders.append(
                        {
                            "z_index": w["z_index"],
                            "hwnd": w["hwnd"],
                            "process_name": w["process_name"],
                            "window_title": w["window_title"],
                            "is_topmost": w["is_topmost"],
                            "blocked_tier3": w["blocked_tier3"],
                            "overlap_ratio": round(((ix2 - ix1) * (iy2 - iy1)) / t_area, 4),
                        }
                    )
            if clipped:
                occluded_ratio = round(min(1.0, _zorder_rect_union_area(clipped) / t_area), 4)

    pub_windows = [
        {
            "z_index": w["z_index"],
            "hwnd": w["hwnd"],
            "pid": w["pid"],
            "process_name": w["process_name"],
            "window_title": w["window_title"],
            "is_foreground": w["is_foreground"],
            "is_topmost": w["is_topmost"],
            "blocked_tier3": w["blocked_tier3"],
            "bbox_norm": w["bbox_norm"],
        }
        for w in sanitized[: spec.max_windows]
    ]
    elapsed = _ms()

    common: dict[str, Any] = {
        "window_count": len(sanitized),
        "topmost_count": topmost_cnt,
        "foreground_hwnd": fg_hwnd,
        "target_hwnd": int(target_entry["hwnd"]) if target_entry else 0,
        "target_process": str(target_entry["process_name"]) if target_entry else "",
        "target_title": str(target_entry["window_title"]) if target_entry else "",
        "target_z_index": int(target_entry["z_index"]) if target_entry else -1,
        "target_is_topmost": bool(target_entry["is_topmost"]) if target_entry else False,
        "target_occluded": bool(len(occluders) > 0),
        "target_occluded_by_topmost": occluded_by_topmost,
        "target_occluded_ratio": occluded_ratio,
        "occluding_windows": occluders,
        "window_at_point": win_at_pt,
        "windows": pub_windows,
        "redacted_window_count": redacted_cnt,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if explicit_target and target_entry is None:
        return ReadWindowZOrderOutcome(
            ok=False,
            status="target_not_found",
            error_code="window_zorder_target_not_found",
            reason=(
                f"read_window_zorder: target window (process={spec.target_process!r}, "
                f"title={spec.target_title!r}) not found in visible Z-stack ({len(sanitized)} windows, {elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_target_unoccluded is not None:
        is_unocc = len(occluders) == 0
        if is_unocc != spec.expect_target_unoccluded:
            return ReadWindowZOrderOutcome(
                ok=False,
                status="assertion_failed",
                error_code="window_zorder_occlusion_mismatch",
                reason=(
                    f"read_window_zorder expected target_unoccluded={spec.expect_target_unoccluded}, "
                    f"got unoccluded={is_unocc} (ratio={occluded_ratio}, occluders={len(occluders)}, {elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_max_occluded_ratio is not None and occluded_ratio > spec.expect_max_occluded_ratio:
        return ReadWindowZOrderOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_zorder_occluded_ratio_exceeded",
            reason=(
                f"read_window_zorder expected occluded_ratio <= {spec.expect_max_occluded_ratio}, "
                f"got {occluded_ratio} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_target_is_top is not None:
        is_top = bool(target_entry is not None and int(target_entry["z_index"]) == 0)
        if is_top != spec.expect_target_is_top:
            return ReadWindowZOrderOutcome(
                ok=False,
                status="assertion_failed",
                error_code="window_zorder_top_mismatch",
                reason=(
                    f"read_window_zorder expected target_is_top={spec.expect_target_is_top}, "
                    f"got z_index={common['target_z_index']} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_point_process:
        pt_proc = str(win_at_pt["process_name"]) if win_at_pt else ""
        if not _proc_stem_eq(pt_proc, spec.expect_point_process):
            return ReadWindowZOrderOutcome(
                ok=False,
                status="assertion_failed",
                error_code="window_zorder_point_process_mismatch",
                reason=(
                    f"read_window_zorder expected window_at_point({spec.at_x},{spec.at_y}) process "
                    f"{spec.expect_point_process!r}, got {pt_proc!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_max_topmost_count is not None and topmost_cnt > spec.expect_max_topmost_count:
        return ReadWindowZOrderOutcome(
            ok=False,
            status="assertion_failed",
            error_code="window_zorder_topmost_exceeded",
            reason=(
                f"read_window_zorder expected topmost_count <= {spec.expect_max_topmost_count}, "
                f"got {topmost_cnt} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowZOrderOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_window_zorder: {len(sanitized)} visible window(s), topmost={topmost_cnt}, "
            f"target={common['target_process']!r}@z={common['target_z_index']} "
            f"occluded={occluded_ratio:.2%} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 58th Zero-Coordinate Semantic Primitive: `read_power_profile`
# ---------------------------------------------------------------------------

_VALID_POWER_PLANS = frozenset({"balanced", "high_performance", "power_saver", "ultimate_performance", "custom", "unknown"})
_VALID_PLATFORM_ROLES = frozenset(
    {"desktop", "mobile", "workstation", "enterprise_server", "soho_server", "appliance_pc", "performance_server", "slate", "unknown"}
)


_READ_POWER_PROFILE_ALLOWED = frozenset(
    (
        "kind",
        "expect_power_plan",
        "expect_ac_online",
        "expect_battery_saver_active",
        "expect_has_battery",
        "expect_min_battery_percent",
        "expect_platform_role",
        "expect_min_uptime_seconds",
    )
)


@dataclass(frozen=True, slots=True)
class ReadPowerProfileSpec:
    expect_power_plan: str = ""
    expect_ac_online: bool | None = None
    expect_battery_saver_active: bool | None = None
    expect_has_battery: bool | None = None
    expect_min_battery_percent: int | None = None
    expect_platform_role: str = ""
    expect_min_uptime_seconds: int | None = None


_RPP_S0 = ReadPowerProfileSpec.expect_power_plan.__set__
_RPP_S1 = ReadPowerProfileSpec.expect_ac_online.__set__
_RPP_S2 = ReadPowerProfileSpec.expect_battery_saver_active.__set__
_RPP_S3 = ReadPowerProfileSpec.expect_has_battery.__set__
_RPP_S4 = ReadPowerProfileSpec.expect_min_battery_percent.__set__
_RPP_S5 = ReadPowerProfileSpec.expect_platform_role.__set__
_RPP_S6 = ReadPowerProfileSpec.expect_min_uptime_seconds.__set__


def _new_read_power_profile_spec(
    expect_power_plan: str = "",
    expect_ac_online: bool | None = None,
    expect_battery_saver_active: bool | None = None,
    expect_has_battery: bool | None = None,
    expect_min_battery_percent: int | None = None,
    expect_platform_role: str = "",
    expect_min_uptime_seconds: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadPowerProfileSpec,
    _s0: Any = _RPP_S0,
    _s1: Any = _RPP_S1,
    _s2: Any = _RPP_S2,
    _s3: Any = _RPP_S3,
    _s4: Any = _RPP_S4,
    _s5: Any = _RPP_S5,
    _s6: Any = _RPP_S6,
) -> ReadPowerProfileSpec:
    obj = _new(_cls)
    _s0(obj, expect_power_plan)
    _s1(obj, expect_ac_online)
    _s2(obj, expect_battery_saver_active)
    _s3(obj, expect_has_battery)
    _s4(obj, expect_min_battery_percent)
    _s5(obj, expect_platform_role)
    _s6(obj, expect_min_uptime_seconds)
    return obj


@dataclass(slots=True)
class ReadPowerProfileOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    power_plan: str = "unknown"
    ac_line_status: str = "unknown"
    ac_online: bool = False
    has_battery: bool = False
    battery_charging: bool = False
    battery_low: bool = False
    battery_percent: int | None = None
    battery_life_sec: int | None = None
    battery_saver_active: bool = False
    platform_role: str = "unknown"
    uptime_seconds: int = 0
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "power_plan": self.power_plan,
            "ac_line_status": self.ac_line_status,
            "ac_online": self.ac_online,
            "has_battery": self.has_battery,
            "battery_charging": self.battery_charging,
            "battery_low": self.battery_low,
            "battery_percent": self.battery_percent,
            "battery_life_sec": self.battery_life_sec,
            "battery_saver_active": self.battery_saver_active,
            "platform_role": self.platform_role,
            "uptime_seconds": self.uptime_seconds,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_read_power_profile_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadPowerProfileSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")
    if len(raw) == 1 and "kind" in raw:
        return _new_read_power_profile_spec()
    if not (raw.keys() <= _READ_POWER_PROFILE_ALLOWED):
        extra = sorted(raw.keys() - _READ_POWER_PROFILE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_plan = ""
    if "expect_power_plan" in raw:
        v = raw["expect_power_plan"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_power_plan': string required")
            if v in _VALID_POWER_PLANS:
                exp_plan = v
            else:
                exp_plan = v.strip().lower()
                if exp_plan and exp_plan not in _VALID_POWER_PLANS:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].expect_power_plan': must be one of {sorted(_VALID_POWER_PLANS)}"
                    )

    exp_ac: bool | None = None
    if "expect_ac_online" in raw:
        exp_ac = raw["expect_ac_online"]
        if exp_ac is not None and type(exp_ac) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_ac_online': boolean required")

    exp_bs: bool | None = None
    if "expect_battery_saver_active" in raw:
        exp_bs = raw["expect_battery_saver_active"]
        if exp_bs is not None and type(exp_bs) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_battery_saver_active': boolean required")

    exp_hb: bool | None = None
    if "expect_has_battery" in raw:
        exp_hb = raw["expect_has_battery"]
        if exp_hb is not None and type(exp_hb) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_has_battery': boolean required")

    min_bp: int | None = None
    if "expect_min_battery_percent" in raw:
        v = raw["expect_min_battery_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 100:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_battery_percent': integer in [0, 100] required"
                )
            min_bp = v if type(v) is int else int(v)

    exp_role = ""
    if "expect_platform_role" in raw:
        v = raw["expect_platform_role"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_platform_role': string required")
            if v in _VALID_PLATFORM_ROLES:
                exp_role = v
            else:
                exp_role = v.strip().lower()
                if exp_role and exp_role not in _VALID_PLATFORM_ROLES:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].expect_platform_role': must be one of {sorted(_VALID_PLATFORM_ROLES)}"
                    )

    min_up: int | None = None
    if "expect_min_uptime_seconds" in raw:
        v = raw["expect_min_uptime_seconds"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 315_360_000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_uptime_seconds': integer in [0, 315360000] required"
                )
            min_up = v if type(v) is int else int(v)

    return _new_read_power_profile_spec(exp_plan, exp_ac, exp_bs, exp_hb, min_bp, exp_role, min_up)


def _default_native_power_profile() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_power_profile

        return read_win32_power_profile()
    except Exception:
        return None


async def execute_read_power_profile(
    spec: ReadPowerProfileSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_power_profile_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadPowerProfileOutcome:
    """Zero-screenshot, zero-PII Windows power plan, AC/battery, platform role & uptime sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadPowerProfileOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_power_profile: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadPowerProfileOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_power_profile blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_power_profile_fn if native_power_profile_fn is not None else _default_native_power_profile
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadPowerProfileOutcome(
            ok=False,
            status="unavailable",
            error_code="power_profile_unavailable",
            reason=f"read_power_profile: Windows power status unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    p_plan = str(raw.get("power_plan") or "unknown").strip().lower()
    if p_plan not in _VALID_POWER_PLANS:
        p_plan = "custom"
    ac_st = str(raw.get("ac_line_status") or "unknown").strip().lower()
    ac_on = bool(raw.get("ac_online", ac_st == "online"))
    has_bat = bool(raw.get("has_battery", False))
    bat_chg = bool(raw.get("battery_charging", False)) if has_bat else False
    bat_low = bool(raw.get("battery_low", False)) if has_bat else False
    bp_raw = raw.get("battery_percent")
    bat_pct = max(0, min(100, int(bp_raw))) if (has_bat and bp_raw is not None) else None
    bl_raw = raw.get("battery_life_sec")
    bat_life = max(0, int(bl_raw)) if (has_bat and bl_raw is not None) else None
    bat_saver = bool(raw.get("battery_saver_active", False))
    p_role = str(raw.get("platform_role") or "unknown").strip().lower()
    if p_role not in _VALID_PLATFORM_ROLES:
        p_role = "unknown"
    up_sec = max(0, int(raw.get("uptime_seconds") or 0))
    elapsed = _ms()

    common: dict[str, Any] = {
        "power_plan": p_plan,
        "ac_line_status": ac_st,
        "ac_online": ac_on,
        "has_battery": has_bat,
        "battery_charging": bat_chg,
        "battery_low": bat_low,
        "battery_percent": bat_pct,
        "battery_life_sec": bat_life,
        "battery_saver_active": bat_saver,
        "platform_role": p_role,
        "uptime_seconds": up_sec,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_power_plan and p_plan != spec.expect_power_plan:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_plan_mismatch",
            reason=f"read_power_profile expected power_plan={spec.expect_power_plan!r}, got {p_plan!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_ac_online is not None and ac_on != spec.expect_ac_online:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_ac_online_mismatch",
            reason=f"read_power_profile expected ac_online={spec.expect_ac_online}, got {ac_on} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_battery_saver_active is not None and bat_saver != spec.expect_battery_saver_active:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_battery_saver_mismatch",
            reason=f"read_power_profile expected battery_saver_active={spec.expect_battery_saver_active}, got {bat_saver} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_has_battery is not None and has_bat != spec.expect_has_battery:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_has_battery_mismatch",
            reason=f"read_power_profile expected has_battery={spec.expect_has_battery}, got {has_bat} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_battery_percent is not None:
        if bat_pct is None or bat_pct < spec.expect_min_battery_percent:
            return ReadPowerProfileOutcome(
                ok=False,
                status="assertion_failed",
                error_code="power_battery_percent_below_min",
                reason=f"read_power_profile expected battery_percent >= {spec.expect_min_battery_percent}, got {bat_pct} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_platform_role and p_role != spec.expect_platform_role:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_platform_role_mismatch",
            reason=f"read_power_profile expected platform_role={spec.expect_platform_role!r}, got {p_role!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_uptime_seconds is not None and up_sec < spec.expect_min_uptime_seconds:
        return ReadPowerProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="power_uptime_below_min",
            reason=f"read_power_profile expected uptime_seconds >= {spec.expect_min_uptime_seconds}, got {up_sec} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadPowerProfileOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_power_profile: plan={p_plan}, ac={ac_st}, role={p_role}, "
            f"battery={bat_pct}% (saver={bat_saver}), uptime={up_sec}s in {elapsed:.2f} ms"
            if has_bat
            else f"read_power_profile: plan={p_plan}, ac={ac_st}, role={p_role}, "
            f"no_battery (saver={bat_saver}), uptime={up_sec}s in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 59th Zero-Coordinate Semantic Primitive: `kind: "read_virtual_desktop"`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadVirtualDesktopSpec:
    """Zero-screenshot, zero-PII Windows Virtual Desktop topology & window-placement reader."""

    target_process: str = ""
    target_title: str = ""
    expect_min_desktop_count: int | None = None
    expect_max_desktop_count: int | None = None
    expect_current_desktop_index: int | None = None
    expect_multi_desktop_active: bool | None = None
    expect_foreground_on_current_desktop: bool | None = None
    expect_target_on_current_desktop: bool | None = None
    expect_max_other_desktop_windows: int | None = None


_RVD_S0 = ReadVirtualDesktopSpec.target_process.__set__
_RVD_S1 = ReadVirtualDesktopSpec.target_title.__set__
_RVD_S2 = ReadVirtualDesktopSpec.expect_min_desktop_count.__set__
_RVD_S3 = ReadVirtualDesktopSpec.expect_max_desktop_count.__set__
_RVD_S4 = ReadVirtualDesktopSpec.expect_current_desktop_index.__set__
_RVD_S5 = ReadVirtualDesktopSpec.expect_multi_desktop_active.__set__
_RVD_S6 = ReadVirtualDesktopSpec.expect_foreground_on_current_desktop.__set__
_RVD_S7 = ReadVirtualDesktopSpec.expect_target_on_current_desktop.__set__
_RVD_S8 = ReadVirtualDesktopSpec.expect_max_other_desktop_windows.__set__


def _new_read_virtual_desktop_spec(
    target_process: str = "",
    target_title: str = "",
    expect_min_desktop_count: int | None = None,
    expect_max_desktop_count: int | None = None,
    expect_current_desktop_index: int | None = None,
    expect_multi_desktop_active: bool | None = None,
    expect_foreground_on_current_desktop: bool | None = None,
    expect_target_on_current_desktop: bool | None = None,
    expect_max_other_desktop_windows: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadVirtualDesktopSpec,
    _s0: Any = _RVD_S0,
    _s1: Any = _RVD_S1,
    _s2: Any = _RVD_S2,
    _s3: Any = _RVD_S3,
    _s4: Any = _RVD_S4,
    _s5: Any = _RVD_S5,
    _s6: Any = _RVD_S6,
    _s7: Any = _RVD_S7,
    _s8: Any = _RVD_S8,
) -> ReadVirtualDesktopSpec:
    obj = _new(_cls)
    _s0(obj, target_process)
    _s1(obj, target_title)
    _s2(obj, expect_min_desktop_count)
    _s3(obj, expect_max_desktop_count)
    _s4(obj, expect_current_desktop_index)
    _s5(obj, expect_multi_desktop_active)
    _s6(obj, expect_foreground_on_current_desktop)
    _s7(obj, expect_target_on_current_desktop)
    _s8(obj, expect_max_other_desktop_windows)
    return obj


@dataclass(slots=True)
class ReadVirtualDesktopOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    desktop_count: int = 0
    current_desktop_index: int = 0
    multi_desktop_active: bool = False
    foreground_on_current_desktop: bool = False
    visible_windows_on_current_desktop: int = 0
    visible_windows_on_other_desktops: int = 0
    target_found: bool | None = None
    target_on_current_desktop: bool | None = None
    target_same_desktop_as_foreground: bool | None = None
    target_hwnd: int | None = None
    target_process: str = ""
    com_available: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "desktop_count": self.desktop_count,
            "current_desktop_index": self.current_desktop_index,
            "multi_desktop_active": self.multi_desktop_active,
            "foreground_on_current_desktop": self.foreground_on_current_desktop,
            "visible_windows_on_current_desktop": self.visible_windows_on_current_desktop,
            "visible_windows_on_other_desktops": self.visible_windows_on_other_desktops,
            "target_found": self.target_found,
            "target_on_current_desktop": self.target_on_current_desktop,
            "target_same_desktop_as_foreground": self.target_same_desktop_as_foreground,
            "target_hwnd": self.target_hwnd,
            "target_process": self.target_process,
            "com_available": self.com_available,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_VIRTUAL_DESKTOP_ALLOWED = frozenset(
    {
        "kind",
        "target_process",
        "target_title",
        "expect_min_desktop_count",
        "expect_max_desktop_count",
        "expect_current_desktop_index",
        "expect_multi_desktop_active",
        "expect_foreground_on_current_desktop",
        "expect_target_on_current_desktop",
        "expect_max_other_desktop_windows",
    }
)


def parse_read_virtual_desktop_spec(raw: dict[str, Any], *, index: int = 0) -> ReadVirtualDesktopSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_virtual_desktop":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_virtual_desktop'")
    if len(raw) == 1:
        return _new_read_virtual_desktop_spec()
    if not (raw.keys() <= _READ_VIRTUAL_DESKTOP_ALLOWED):
        extra = sorted(raw.keys() - _READ_VIRTUAL_DESKTOP_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    t_proc = ""
    if "target_process" in raw:
        v = raw["target_process"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].target_process': string required")
            t_proc = v.strip()
            if len(t_proc) > 120:
                raise ValueError(f"Validation failed at 'actions[{index}].target_process': max length 120 exceeded")

    t_title = ""
    if "target_title" in raw:
        v = raw["target_title"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].target_title': string required")
            t_title = v.strip()
            if len(t_title) > 160:
                raise ValueError(f"Validation failed at 'actions[{index}].target_title': max length 160 exceeded")

    min_d: int | None = None
    if "expect_min_desktop_count" in raw:
        v = raw["expect_min_desktop_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 64:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_desktop_count': integer in [1, 64] required"
                )
            min_d = v if type(v) is int else int(v)

    max_d: int | None = None
    if "expect_max_desktop_count" in raw:
        v = raw["expect_max_desktop_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 64:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_desktop_count': integer in [1, 64] required"
                )
            max_d = v if type(v) is int else int(v)

    if min_d is not None and max_d is not None and min_d > max_d:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': expect_min_desktop_count ({min_d}) > expect_max_desktop_count ({max_d})"
        )

    cur_idx: int | None = None
    if "expect_current_desktop_index" in raw:
        v = raw["expect_current_desktop_index"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 63:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_current_desktop_index': integer in [0, 63] required"
                )
            cur_idx = v if type(v) is int else int(v)

    exp_multi: bool | None = None
    if "expect_multi_desktop_active" in raw:
        exp_multi = raw["expect_multi_desktop_active"]
        if exp_multi is not None and type(exp_multi) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_multi_desktop_active': boolean required")

    exp_fg: bool | None = None
    if "expect_foreground_on_current_desktop" in raw:
        exp_fg = raw["expect_foreground_on_current_desktop"]
        if exp_fg is not None and type(exp_fg) is not bool:
            raise ValueError(
                f"Validation failed at 'actions[{index}].expect_foreground_on_current_desktop': boolean required"
            )

    exp_tgt: bool | None = None
    if "expect_target_on_current_desktop" in raw:
        exp_tgt = raw["expect_target_on_current_desktop"]
        if exp_tgt is not None:
            if type(exp_tgt) is not bool:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_target_on_current_desktop': boolean required"
                )
            if not (t_proc or t_title):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_target_on_current_desktop': "
                    "requires 'target_process' or 'target_title'"
                )

    max_other: int | None = None
    if "expect_max_other_desktop_windows" in raw:
        v = raw["expect_max_other_desktop_windows"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 500:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_other_desktop_windows': integer in [0, 500] required"
                )
            max_other = v if type(v) is int else int(v)

    return _new_read_virtual_desktop_spec(t_proc, t_title, min_d, max_d, cur_idx, exp_multi, exp_fg, exp_tgt, max_other)


def _default_native_virtual_desktop() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_virtual_desktop

        return read_win32_virtual_desktop()
    except Exception:
        return None


async def execute_read_virtual_desktop(
    spec: ReadVirtualDesktopSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_virtual_desktop_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadVirtualDesktopOutcome:
    """Zero-screenshot, zero-PII Windows Virtual Desktop topology & window-placement reader."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_virtual_desktop: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadVirtualDesktopOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_virtual_desktop blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_virtual_desktop_fn
        if native_virtual_desktop_fn is not None
        else _default_native_virtual_desktop
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="unavailable",
            error_code="virtual_desktop_unavailable",
            reason=f"read_virtual_desktop: Windows Virtual Desktop manager unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    d_count = max(1, int(raw.get("desktop_count") or 1))
    d_idx = max(0, min(d_count - 1, int(raw.get("current_desktop_index") or 0)))
    multi = bool(raw.get("multi_desktop_active", d_count > 1))
    fg_on_cur = bool(raw.get("foreground_on_current_desktop", True))
    on_cur_cnt = max(0, int(raw.get("visible_windows_on_current_desktop") or 0))
    other_cnt = max(0, int(raw.get("visible_windows_on_other_desktops") or 0))
    com_ok = bool(raw.get("com_available", False))

    want_target = bool(spec.target_process or spec.target_title)
    target_found: bool | None = None
    target_on_cur: bool | None = None
    target_same_fg: bool | None = None
    target_hwnd: int | None = None
    target_proc_out = ""

    if want_target:
        target_found = False
        tp_low = spec.target_process.lower()
        tp_stem = tp_low[:-4] if tp_low.endswith(".exe") else tp_low
        tt_low = spec.target_title.lower()
        raw_wins = raw.get("windows") if isinstance(raw.get("windows"), list) else []
        for w in raw_wins:
            if not isinstance(w, dict):
                continue
            wp = str(w.get("process_name") or "")
            wt = str(w.get("window_title") or "")
            wp_low = wp.lower()
            wp_stem = wp_low[:-4] if wp_low.endswith(".exe") else wp_low
            # Never match or leak Tier-3 privacy windows (password managers, banking, UAC, etc.)
            w_fg = ForegroundWindowInfo(
                hwnd=int(w.get("hwnd") or 0),
                pid=int(w.get("pid") or 0),
                process_name=wp,
                window_title=wt,
            )
            w_dec = gatekeeper._check_never_touch(
                action=ClickAction(x=500, y=500),
                foreground=w_fg,
                matched_uia=None,
                target_text="",
                screen_uia=None,
            )
            if w_dec is not None and w_dec.verdict == GateVerdict.DENY:
                continue
            if tp_low and wp_low != tp_low and wp_stem != tp_stem and tp_low not in wp_low:
                continue
            if tt_low and tt_low not in wt.lower():
                continue
            target_found = True
            target_on_cur = bool(w.get("on_current_desktop", False))
            target_same_fg = (
                bool(w.get("same_desktop_as_foreground"))
                if w.get("same_desktop_as_foreground") is not None
                else (target_on_cur == fg_on_cur)
            )
            target_hwnd = int(w.get("hwnd") or 0)
            target_proc_out = wp
            break

    elapsed = _ms()
    common: dict[str, Any] = {
        "desktop_count": d_count,
        "current_desktop_index": d_idx,
        "multi_desktop_active": multi,
        "foreground_on_current_desktop": fg_on_cur,
        "visible_windows_on_current_desktop": on_cur_cnt,
        "visible_windows_on_other_desktops": other_cnt,
        "target_found": target_found,
        "target_on_current_desktop": target_on_cur,
        "target_same_desktop_as_foreground": target_same_fg,
        "target_hwnd": target_hwnd,
        "target_process": target_proc_out,
        "com_available": com_ok,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_min_desktop_count is not None and d_count < spec.expect_min_desktop_count:
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_count_below_min",
            reason=f"read_virtual_desktop expected desktop_count >= {spec.expect_min_desktop_count}, got {d_count} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_desktop_count is not None and d_count > spec.expect_max_desktop_count:
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_count_above_max",
            reason=f"read_virtual_desktop expected desktop_count <= {spec.expect_max_desktop_count}, got {d_count} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_current_desktop_index is not None and d_idx != spec.expect_current_desktop_index:
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_index_mismatch",
            reason=f"read_virtual_desktop expected current_desktop_index={spec.expect_current_desktop_index}, got {d_idx} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_multi_desktop_active is not None and multi != spec.expect_multi_desktop_active:
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_multi_mismatch",
            reason=f"read_virtual_desktop expected multi_desktop_active={spec.expect_multi_desktop_active}, got {multi} ({elapsed:.2f} ms)",
            **common,
        )

    if (
        spec.expect_foreground_on_current_desktop is not None
        and fg_on_cur != spec.expect_foreground_on_current_desktop
    ):
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_foreground_mismatch",
            reason=f"read_virtual_desktop expected foreground_on_current_desktop={spec.expect_foreground_on_current_desktop}, got {fg_on_cur} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_target_on_current_desktop is not None:
        if not target_found:
            return ReadVirtualDesktopOutcome(
                ok=False,
                status="assertion_failed",
                error_code="virtual_desktop_target_not_found",
                reason=f"read_virtual_desktop: target window not found ({elapsed:.2f} ms)",
                **common,
            )
        if target_on_cur != spec.expect_target_on_current_desktop:
            return ReadVirtualDesktopOutcome(
                ok=False,
                status="assertion_failed",
                error_code="virtual_desktop_target_mismatch",
                reason=f"read_virtual_desktop expected target_on_current_desktop={spec.expect_target_on_current_desktop}, got {target_on_cur} ({elapsed:.2f} ms)",
                **common,
            )

    if (
        spec.expect_max_other_desktop_windows is not None
        and other_cnt > spec.expect_max_other_desktop_windows
    ):
        return ReadVirtualDesktopOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_desktop_other_windows_exceeded",
            reason=f"read_virtual_desktop expected visible_windows_on_other_desktops <= {spec.expect_max_other_desktop_windows}, got {other_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    tgt_desc = (
        f", target_found={target_found} (on_current={target_on_cur})"
        if want_target
        else ""
    )
    return ReadVirtualDesktopOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_virtual_desktop: desktop {d_idx + 1}/{d_count} (multi={multi}), "
            f"fg_on_current={fg_on_cur}, windows={on_cur_cnt} cur / {other_cnt} other"
            f"{tgt_desc} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 60th Zero-Coordinate Semantic Primitive Milestone: `kind: "read_notification_dnd"`
# ---------------------------------------------------------------------------

_VALID_NOTIFICATION_STATES = frozenset(
    {
        "not_present",
        "busy",
        "running_d3d_full_screen",
        "presentation_mode",
        "accepts_notifications",
        "quiet_time",
        "app",
        "unknown",
    }
)
_VALID_FOCUS_ASSIST_MODES = frozenset({"off", "priority_only", "alarms_only", "unknown"})


@dataclass(frozen=True, slots=True)
class ReadNotificationDndSpec:
    """Zero-screenshot, zero-PII Windows Focus Assist / DND & Presentation-Mode sentinel."""

    expect_notification_state: str = ""
    expect_focus_assist_mode: str = ""
    expect_accepts_notifications: bool | None = None
    expect_dnd_active: bool | None = None
    expect_fullscreen_or_presentation: bool | None = None
    expect_screensaver_running: bool | None = None
    expect_toasts_enabled: bool | None = None


_RND_S0 = ReadNotificationDndSpec.expect_notification_state.__set__
_RND_S1 = ReadNotificationDndSpec.expect_focus_assist_mode.__set__
_RND_S2 = ReadNotificationDndSpec.expect_accepts_notifications.__set__
_RND_S3 = ReadNotificationDndSpec.expect_dnd_active.__set__
_RND_S4 = ReadNotificationDndSpec.expect_fullscreen_or_presentation.__set__
_RND_S5 = ReadNotificationDndSpec.expect_screensaver_running.__set__
_RND_S6 = ReadNotificationDndSpec.expect_toasts_enabled.__set__


def _new_read_notification_dnd_spec(
    expect_notification_state: str = "",
    expect_focus_assist_mode: str = "",
    expect_accepts_notifications: bool | None = None,
    expect_dnd_active: bool | None = None,
    expect_fullscreen_or_presentation: bool | None = None,
    expect_screensaver_running: bool | None = None,
    expect_toasts_enabled: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadNotificationDndSpec,
    _s0: Any = _RND_S0,
    _s1: Any = _RND_S1,
    _s2: Any = _RND_S2,
    _s3: Any = _RND_S3,
    _s4: Any = _RND_S4,
    _s5: Any = _RND_S5,
    _s6: Any = _RND_S6,
) -> ReadNotificationDndSpec:
    obj = _new(_cls)
    _s0(obj, expect_notification_state)
    _s1(obj, expect_focus_assist_mode)
    _s2(obj, expect_accepts_notifications)
    _s3(obj, expect_dnd_active)
    _s4(obj, expect_fullscreen_or_presentation)
    _s5(obj, expect_screensaver_running)
    _s6(obj, expect_toasts_enabled)
    return obj


@dataclass(slots=True)
class ReadNotificationDndOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    notification_state: str = "unknown"
    focus_assist_mode: str = "unknown"
    accepts_notifications: bool = False
    dnd_active: bool = False
    is_fullscreen_or_presentation: bool = False
    screensaver_running: bool = False
    toasts_enabled: bool = True
    notification_sound_enabled: bool = True
    toast_duration_seconds: int = 5
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "notification_state": self.notification_state,
            "focus_assist_mode": self.focus_assist_mode,
            "accepts_notifications": self.accepts_notifications,
            "dnd_active": self.dnd_active,
            "is_fullscreen_or_presentation": self.is_fullscreen_or_presentation,
            "screensaver_running": self.screensaver_running,
            "toasts_enabled": self.toasts_enabled,
            "notification_sound_enabled": self.notification_sound_enabled,
            "toast_duration_seconds": self.toast_duration_seconds,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_NOTIFICATION_DND_ALLOWED = frozenset(
    {
        "kind",
        "expect_notification_state",
        "expect_focus_assist_mode",
        "expect_accepts_notifications",
        "expect_dnd_active",
        "expect_fullscreen_or_presentation",
        "expect_screensaver_running",
        "expect_toasts_enabled",
    }
)


def parse_read_notification_dnd_spec(raw: dict[str, Any], *, index: int = 0) -> ReadNotificationDndSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_notification_dnd":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_notification_dnd'")
    if len(raw) == 1:
        return _new_read_notification_dnd_spec()
    if not (raw.keys() <= _READ_NOTIFICATION_DND_ALLOWED):
        extra = sorted(raw.keys() - _READ_NOTIFICATION_DND_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_ns = ""
    if "expect_notification_state" in raw:
        v = raw["expect_notification_state"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_notification_state': string required")
            if v in _VALID_NOTIFICATION_STATES:
                exp_ns = v
            else:
                exp_ns = v.strip().lower()
                if exp_ns and exp_ns not in _VALID_NOTIFICATION_STATES:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].expect_notification_state': must be one of {sorted(_VALID_NOTIFICATION_STATES)}"
                    )

    exp_fa = ""
    if "expect_focus_assist_mode" in raw:
        v = raw["expect_focus_assist_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_focus_assist_mode': string required")
            if v in _VALID_FOCUS_ASSIST_MODES:
                exp_fa = v
            else:
                exp_fa = v.strip().lower()
                if exp_fa and exp_fa not in _VALID_FOCUS_ASSIST_MODES:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].expect_focus_assist_mode': must be one of {sorted(_VALID_FOCUS_ASSIST_MODES)}"
                    )

    exp_acc: bool | None = None
    if "expect_accepts_notifications" in raw:
        exp_acc = raw["expect_accepts_notifications"]
        if exp_acc is not None and type(exp_acc) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_accepts_notifications': boolean required")

    exp_dnd: bool | None = None
    if "expect_dnd_active" in raw:
        exp_dnd = raw["expect_dnd_active"]
        if exp_dnd is not None and type(exp_dnd) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_dnd_active': boolean required")

    exp_fs: bool | None = None
    if "expect_fullscreen_or_presentation" in raw:
        exp_fs = raw["expect_fullscreen_or_presentation"]
        if exp_fs is not None and type(exp_fs) is not bool:
            raise ValueError(
                f"Validation failed at 'actions[{index}].expect_fullscreen_or_presentation': boolean required"
            )

    exp_ss: bool | None = None
    if "expect_screensaver_running" in raw:
        exp_ss = raw["expect_screensaver_running"]
        if exp_ss is not None and type(exp_ss) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_screensaver_running': boolean required")

    exp_toasts: bool | None = None
    if "expect_toasts_enabled" in raw:
        exp_toasts = raw["expect_toasts_enabled"]
        if exp_toasts is not None and type(exp_toasts) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_toasts_enabled': boolean required")

    return _new_read_notification_dnd_spec(exp_ns, exp_fa, exp_acc, exp_dnd, exp_fs, exp_ss, exp_toasts)


def _default_native_notification_dnd() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_notification_dnd

        return read_win32_notification_dnd()
    except Exception:
        return None


async def execute_read_notification_dnd(
    spec: ReadNotificationDndSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_notification_dnd_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadNotificationDndOutcome:
    """Zero-screenshot, zero-PII Windows Focus Assist / DND & Presentation-Mode sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadNotificationDndOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_notification_dnd: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadNotificationDndOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_notification_dnd blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_notification_dnd_fn
        if native_notification_dnd_fn is not None
        else _default_native_notification_dnd
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadNotificationDndOutcome(
            ok=False,
            status="unavailable",
            error_code="notification_dnd_unavailable",
            reason=f"read_notification_dnd: Windows notification state unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    n_state = str(raw.get("notification_state") or "unknown").strip().lower()
    if n_state not in _VALID_NOTIFICATION_STATES:
        n_state = "unknown"
    fa_mode = str(raw.get("focus_assist_mode") or "unknown").strip().lower()
    if fa_mode not in _VALID_FOCUS_ASSIST_MODES:
        fa_mode = "unknown"
    accepts = bool(raw.get("accepts_notifications", n_state == "accepts_notifications"))
    fs_pres = bool(
        raw.get(
            "is_fullscreen_or_presentation",
            n_state in ("running_d3d_full_screen", "presentation_mode", "busy"),
        )
    )
    ss_run = bool(raw.get("screensaver_running", False))
    toasts_on = bool(raw.get("toasts_enabled", True))
    sound_on = bool(raw.get("notification_sound_enabled", True))
    toast_dur = max(0, int(raw.get("toast_duration_seconds") if raw.get("toast_duration_seconds") is not None else 5))
    dnd = bool(
        raw.get(
            "dnd_active",
            fa_mode in ("priority_only", "alarms_only")
            or n_state in ("quiet_time", "presentation_mode", "running_d3d_full_screen", "busy")
            or (not toasts_on),
        )
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "notification_state": n_state,
        "focus_assist_mode": fa_mode,
        "accepts_notifications": accepts,
        "dnd_active": dnd,
        "is_fullscreen_or_presentation": fs_pres,
        "screensaver_running": ss_run,
        "toasts_enabled": toasts_on,
        "notification_sound_enabled": sound_on,
        "toast_duration_seconds": toast_dur,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_notification_state and n_state != spec.expect_notification_state:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="notification_state_mismatch",
            reason=f"read_notification_dnd expected notification_state={spec.expect_notification_state!r}, got {n_state!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_focus_assist_mode and fa_mode != spec.expect_focus_assist_mode:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="focus_assist_mode_mismatch",
            reason=f"read_notification_dnd expected focus_assist_mode={spec.expect_focus_assist_mode!r}, got {fa_mode!r} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_accepts_notifications is not None and accepts != spec.expect_accepts_notifications:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="accepts_notifications_mismatch",
            reason=f"read_notification_dnd expected accepts_notifications={spec.expect_accepts_notifications}, got {accepts} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_dnd_active is not None and dnd != spec.expect_dnd_active:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dnd_active_mismatch",
            reason=f"read_notification_dnd expected dnd_active={spec.expect_dnd_active}, got {dnd} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_fullscreen_or_presentation is not None and fs_pres != spec.expect_fullscreen_or_presentation:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="fullscreen_presentation_mismatch",
            reason=f"read_notification_dnd expected is_fullscreen_or_presentation={spec.expect_fullscreen_or_presentation}, got {fs_pres} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_screensaver_running is not None and ss_run != spec.expect_screensaver_running:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="screensaver_running_mismatch",
            reason=f"read_notification_dnd expected screensaver_running={spec.expect_screensaver_running}, got {ss_run} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_toasts_enabled is not None and toasts_on != spec.expect_toasts_enabled:
        return ReadNotificationDndOutcome(
            ok=False,
            status="assertion_failed",
            error_code="toasts_enabled_mismatch",
            reason=f"read_notification_dnd expected toasts_enabled={spec.expect_toasts_enabled}, got {toasts_on} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadNotificationDndOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_notification_dnd: state={n_state}, focus_assist={fa_mode}, "
            f"dnd={dnd}, toasts={toasts_on}, screensaver={ss_run} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 61st Zero-Coordinate Semantic Primitive: `kind: "read_printer_status"`
# ---------------------------------------------------------------------------

_PRINTER_UNC_SAN_RX = re.compile(r"\\\\[^\\/\s]+\\[^\\/\s]+")
_PRINTER_IPV4_SAN_RX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _sanitize_printer_label(name: str) -> str:
    s = str(name or "").strip()
    if not s:
        return ""
    s = _PRINTER_UNC_SAN_RX.sub("[REDACTED_UNC]", s)
    s = _PRINTER_IPV4_SAN_RX.sub("[REDACTED_IP]", s)
    return s[:120]


@dataclass(frozen=True, slots=True)
class ReadPrinterStatusSpec:
    """Zero-screenshot, zero-UNC/IP/job-title Windows printer & spooler queue sentinel."""

    name_filter: str = ""
    max_printers: int = 20
    expect_default_printer: bool | None = None
    expect_default_ready: bool | None = None
    expect_min_ready_count: int | None = None
    expect_max_queued_jobs: int | None = None
    expect_no_errors: bool | None = None
    expect_printer_present: str = ""


_RPS_S0 = ReadPrinterStatusSpec.name_filter.__set__
_RPS_S1 = ReadPrinterStatusSpec.max_printers.__set__
_RPS_S2 = ReadPrinterStatusSpec.expect_default_printer.__set__
_RPS_S3 = ReadPrinterStatusSpec.expect_default_ready.__set__
_RPS_S4 = ReadPrinterStatusSpec.expect_min_ready_count.__set__
_RPS_S5 = ReadPrinterStatusSpec.expect_max_queued_jobs.__set__
_RPS_S6 = ReadPrinterStatusSpec.expect_no_errors.__set__
_RPS_S7 = ReadPrinterStatusSpec.expect_printer_present.__set__


def _new_read_printer_status_spec(
    name_filter: str = "",
    max_printers: int = 20,
    expect_default_printer: bool | None = None,
    expect_default_ready: bool | None = None,
    expect_min_ready_count: int | None = None,
    expect_max_queued_jobs: int | None = None,
    expect_no_errors: bool | None = None,
    expect_printer_present: str = "",
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadPrinterStatusSpec,
    _s0: Any = _RPS_S0,
    _s1: Any = _RPS_S1,
    _s2: Any = _RPS_S2,
    _s3: Any = _RPS_S3,
    _s4: Any = _RPS_S4,
    _s5: Any = _RPS_S5,
    _s6: Any = _RPS_S6,
    _s7: Any = _RPS_S7,
) -> ReadPrinterStatusSpec:
    obj = _new(_cls)
    _s0(obj, name_filter)
    _s1(obj, max_printers)
    _s2(obj, expect_default_printer)
    _s3(obj, expect_default_ready)
    _s4(obj, expect_min_ready_count)
    _s5(obj, expect_max_queued_jobs)
    _s6(obj, expect_no_errors)
    _s7(obj, expect_printer_present)
    return obj


@dataclass(slots=True)
class ReadPrinterStatusOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    default_printer_configured: bool = False
    default_printer_name: str = ""
    default_printer_ready: bool = False
    printer_count: int = 0
    ready_count: int = 0
    offline_count: int = 0
    error_count: int = 0
    virtual_count: int = 0
    total_queued_jobs: int = 0
    printers: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "default_printer_configured": self.default_printer_configured,
            "default_printer_name": self.default_printer_name,
            "default_printer_ready": self.default_printer_ready,
            "printer_count": self.printer_count,
            "ready_count": self.ready_count,
            "offline_count": self.offline_count,
            "error_count": self.error_count,
            "virtual_count": self.virtual_count,
            "total_queued_jobs": self.total_queued_jobs,
            "printers": self.printers,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_PRINTER_STATUS_ALLOWED = frozenset(
    {
        "kind",
        "name_filter",
        "max_printers",
        "expect_default_printer",
        "expect_default_ready",
        "expect_min_ready_count",
        "expect_max_queued_jobs",
        "expect_no_errors",
        "expect_printer_present",
    }
)


def parse_read_printer_status_spec(raw: dict[str, Any], *, index: int = 0) -> ReadPrinterStatusSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_printer_status":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_printer_status'")
    if len(raw) == 1:
        return _new_read_printer_status_spec()
    if not (raw.keys() <= _READ_PRINTER_STATUS_ALLOWED):
        extra = sorted(raw.keys() - _READ_PRINTER_STATUS_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    nf = ""
    if "name_filter" in raw:
        v = raw["name_filter"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].name_filter': string required")
            nf = v.strip()
            if len(nf) > 120:
                raise ValueError(f"Validation failed at 'actions[{index}].name_filter': max length 120 exceeded")

    max_p = 20
    if "max_printers" in raw:
        v = raw["max_printers"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].max_printers': integer in [1, 50] required")
        max_p = v if type(v) is int else int(v)

    exp_dp: bool | None = None
    if "expect_default_printer" in raw:
        exp_dp = raw["expect_default_printer"]
        if exp_dp is not None and type(exp_dp) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_default_printer': boolean required")

    exp_dr: bool | None = None
    if "expect_default_ready" in raw:
        exp_dr = raw["expect_default_ready"]
        if exp_dr is not None and type(exp_dr) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_default_ready': boolean required")

    min_r: int | None = None
    if "expect_min_ready_count" in raw:
        v = raw["expect_min_ready_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 50:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_ready_count': integer in [0, 50] required"
                )
            min_r = v if type(v) is int else int(v)

    max_j: int | None = None
    if "expect_max_queued_jobs" in raw:
        v = raw["expect_max_queued_jobs"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 10000:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_queued_jobs': integer in [0, 10000] required"
                )
            max_j = v if type(v) is int else int(v)

    exp_ne: bool | None = None
    if "expect_no_errors" in raw:
        exp_ne = raw["expect_no_errors"]
        if exp_ne is not None and type(exp_ne) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_no_errors': boolean required")

    exp_pp = ""
    if "expect_printer_present" in raw:
        v = raw["expect_printer_present"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(f"Validation failed at 'actions[{index}].expect_printer_present': string required")
            exp_pp = v.strip()
            if len(exp_pp) > 120:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_printer_present': max length 120 exceeded"
                )

    return _new_read_printer_status_spec(nf, max_p, exp_dp, exp_dr, min_r, max_j, exp_ne, exp_pp)


def _default_native_printer_status(max_printers: int = 20) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_printer_status

        return read_win32_printer_status(max_printers=max_printers)
    except Exception:
        return None


async def execute_read_printer_status(
    spec: ReadPrinterStatusSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_printer_status_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadPrinterStatusOutcome:
    """Zero-screenshot, zero-UNC/IP/job-title Windows printer & spooler queue sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadPrinterStatusOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_printer_status: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadPrinterStatusOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_printer_status blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_printer_status_fn
        if native_printer_status_fn is not None
        else _default_native_printer_status
    )
    fetch_cap = min(50, max(spec.max_printers, 20))
    raw = await asyncio.to_thread(reader, fetch_cap)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadPrinterStatusOutcome(
            ok=False,
            status="unavailable",
            error_code="printer_status_unavailable",
            reason=f"read_printer_status: Windows Print Spooler unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    def_name = _sanitize_printer_label(str(raw.get("default_printer_name") or ""))
    def_cfg = bool(raw.get("default_printer_configured", bool(def_name)))
    raw_list = raw.get("printers") if isinstance(raw.get("printers"), list) else []
    nf_low = spec.name_filter.lower()

    san_printers: list[dict[str, Any]] = []
    for p in raw_list:
        if not isinstance(p, dict):
            continue
        nm = _sanitize_printer_label(str(p.get("name") or ""))
        if not nm:
            continue
        if nf_low and nf_low not in nm.lower():
            continue
        is_off = bool(p.get("is_offline", False))
        is_pau = bool(p.get("is_paused", False))
        has_err = bool(p.get("has_error", False))
        is_rdy = bool(p.get("is_ready", (not is_off) and (not is_pau) and (not has_err)))
        sflags = [str(f) for f in (p.get("status_flags") or [])][:8]
        if not sflags:
            sflags = ["ready"] if is_rdy else ["unavailable"]
        san_printers.append(
            {
                "name": nm,
                "is_default": bool(p.get("is_default", False)),
                "is_local": bool(p.get("is_local", False)),
                "is_network": bool(p.get("is_network", False)),
                "is_shared": bool(p.get("is_shared", False)),
                "is_fax": bool(p.get("is_fax", False)),
                "is_virtual_pdf_or_xps": bool(p.get("is_virtual_pdf_or_xps", False)),
                "is_offline": is_off,
                "is_paused": is_pau,
                "has_error": has_err,
                "is_ready": is_rdy,
                "status_flags": sflags,
                "jobs_count": max(0, int(p.get("jobs_count") or 0)),
            }
        )

    p_cnt = len(san_printers) if nf_low else max(len(san_printers), int(raw.get("printer_count") or 0))
    rdy_cnt = sum(1 for p in san_printers if p["is_ready"])
    off_cnt = sum(1 for p in san_printers if p["is_offline"])
    err_cnt = sum(1 for p in san_printers if p["has_error"])
    virt_cnt = sum(1 for p in san_printers if p["is_virtual_pdf_or_xps"])
    jobs_sum = sum(int(p["jobs_count"]) for p in san_printers)
    def_rdy = (
        any(p["is_default"] and p["is_ready"] for p in san_printers)
        if san_printers
        else bool(raw.get("default_printer_ready", False))
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "default_printer_configured": def_cfg,
        "default_printer_name": def_name,
        "default_printer_ready": def_rdy,
        "printer_count": p_cnt,
        "ready_count": rdy_cnt,
        "offline_count": off_cnt,
        "error_count": err_cnt,
        "virtual_count": virt_cnt,
        "total_queued_jobs": jobs_sum,
        "printers": san_printers[: spec.max_printers],
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_default_printer is not None and def_cfg != spec.expect_default_printer:
        return ReadPrinterStatusOutcome(
            ok=False,
            status="assertion_failed",
            error_code="printer_default_presence_mismatch",
            reason=f"read_printer_status expected default_printer_configured={spec.expect_default_printer}, got {def_cfg} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_default_ready is not None and def_rdy != spec.expect_default_ready:
        return ReadPrinterStatusOutcome(
            ok=False,
            status="assertion_failed",
            error_code="printer_default_ready_mismatch",
            reason=f"read_printer_status expected default_printer_ready={spec.expect_default_ready}, got {def_rdy} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_min_ready_count is not None and rdy_cnt < spec.expect_min_ready_count:
        return ReadPrinterStatusOutcome(
            ok=False,
            status="assertion_failed",
            error_code="printer_ready_count_below_min",
            reason=f"read_printer_status expected ready_count >= {spec.expect_min_ready_count}, got {rdy_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_queued_jobs is not None and jobs_sum > spec.expect_max_queued_jobs:
        return ReadPrinterStatusOutcome(
            ok=False,
            status="assertion_failed",
            error_code="printer_queued_jobs_exceeded",
            reason=f"read_printer_status expected total_queued_jobs <= {spec.expect_max_queued_jobs}, got {jobs_sum} ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_no_errors is not None:
        has_any_err = err_cnt > 0
        if spec.expect_no_errors and has_any_err:
            return ReadPrinterStatusOutcome(
                ok=False,
                status="assertion_failed",
                error_code="printer_errors_detected",
                reason=f"read_printer_status expected 0 printer errors, got {err_cnt} ({elapsed:.2f} ms)",
                **common,
            )
        if (not spec.expect_no_errors) and not has_any_err:
            return ReadPrinterStatusOutcome(
                ok=False,
                status="assertion_failed",
                error_code="printer_expected_error_absent",
                reason=f"read_printer_status expected printer error, got 0 ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_printer_present:
        ep_low = spec.expect_printer_present.lower()
        if not any(ep_low in p["name"].lower() for p in san_printers):
            return ReadPrinterStatusOutcome(
                ok=False,
                status="assertion_failed",
                error_code="printer_not_found",
                reason=f"read_printer_status: printer matching {spec.expect_printer_present!r} not found ({elapsed:.2f} ms)",
                **common,
            )

    return ReadPrinterStatusOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_printer_status: {p_cnt} printer(s) ({rdy_cnt} ready, {off_cnt} offline, {err_cnt} error), "
            f"default={def_name or 'none'} (ready={def_rdy}), jobs={jobs_sum} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 62nd Zero-Coordinate Semantic Primitive: `kind: "read_accessibility_settings"`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadAccessibilitySettingsSpec:
    """Zero-screenshot, zero-PII Windows accessibility, keyboard-assist & text-scale sentinel."""

    expect_screen_reader_active: bool | None = None
    expect_high_contrast_active: bool | None = None
    expect_sticky_keys_enabled: bool | None = None
    expect_filter_keys_enabled: bool | None = None
    expect_keyboard_assist_active: bool | None = None
    expect_magnifier_running: bool | None = None
    expect_max_text_scale_percent: int | None = None
    expect_min_text_scale_percent: int | None = None


_RAS_S0 = ReadAccessibilitySettingsSpec.expect_screen_reader_active.__set__
_RAS_S1 = ReadAccessibilitySettingsSpec.expect_high_contrast_active.__set__
_RAS_S2 = ReadAccessibilitySettingsSpec.expect_sticky_keys_enabled.__set__
_RAS_S3 = ReadAccessibilitySettingsSpec.expect_filter_keys_enabled.__set__
_RAS_S4 = ReadAccessibilitySettingsSpec.expect_keyboard_assist_active.__set__
_RAS_S5 = ReadAccessibilitySettingsSpec.expect_magnifier_running.__set__
_RAS_S6 = ReadAccessibilitySettingsSpec.expect_max_text_scale_percent.__set__
_RAS_S7 = ReadAccessibilitySettingsSpec.expect_min_text_scale_percent.__set__


def _new_read_accessibility_settings_spec(
    expect_screen_reader_active: bool | None = None,
    expect_high_contrast_active: bool | None = None,
    expect_sticky_keys_enabled: bool | None = None,
    expect_filter_keys_enabled: bool | None = None,
    expect_keyboard_assist_active: bool | None = None,
    expect_magnifier_running: bool | None = None,
    expect_max_text_scale_percent: int | None = None,
    expect_min_text_scale_percent: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadAccessibilitySettingsSpec,
    _s0: Any = _RAS_S0,
    _s1: Any = _RAS_S1,
    _s2: Any = _RAS_S2,
    _s3: Any = _RAS_S3,
    _s4: Any = _RAS_S4,
    _s5: Any = _RAS_S5,
    _s6: Any = _RAS_S6,
    _s7: Any = _RAS_S7,
) -> ReadAccessibilitySettingsSpec:
    obj = _new(_cls)
    _s0(obj, expect_screen_reader_active)
    _s1(obj, expect_high_contrast_active)
    _s2(obj, expect_sticky_keys_enabled)
    _s3(obj, expect_filter_keys_enabled)
    _s4(obj, expect_keyboard_assist_active)
    _s5(obj, expect_magnifier_running)
    _s6(obj, expect_max_text_scale_percent)
    _s7(obj, expect_min_text_scale_percent)
    return obj


@dataclass(slots=True)
class ReadAccessibilitySettingsOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    screen_reader_active: bool = False
    high_contrast_active: bool = False
    sticky_keys_enabled: bool = False
    filter_keys_enabled: bool = False
    toggle_keys_enabled: bool = False
    mouse_keys_enabled: bool = False
    keyboard_assist_active: bool = False
    show_sounds_enabled: bool = False
    reduced_motion: bool = False
    caret_width_px: int = 1
    text_scale_percent: int = 100
    cursor_size_level: int = 1
    magnifier_running: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "screen_reader_active": self.screen_reader_active,
            "high_contrast_active": self.high_contrast_active,
            "sticky_keys_enabled": self.sticky_keys_enabled,
            "filter_keys_enabled": self.filter_keys_enabled,
            "toggle_keys_enabled": self.toggle_keys_enabled,
            "mouse_keys_enabled": self.mouse_keys_enabled,
            "keyboard_assist_active": self.keyboard_assist_active,
            "show_sounds_enabled": self.show_sounds_enabled,
            "reduced_motion": self.reduced_motion,
            "caret_width_px": self.caret_width_px,
            "text_scale_percent": self.text_scale_percent,
            "cursor_size_level": self.cursor_size_level,
            "magnifier_running": self.magnifier_running,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_ACCESSIBILITY_SETTINGS_ALLOWED = frozenset(
    {
        "kind",
        "expect_screen_reader_active",
        "expect_high_contrast_active",
        "expect_sticky_keys_enabled",
        "expect_filter_keys_enabled",
        "expect_keyboard_assist_active",
        "expect_magnifier_running",
        "expect_max_text_scale_percent",
        "expect_min_text_scale_percent",
    }
)


def parse_read_accessibility_settings_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadAccessibilitySettingsSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_accessibility_settings":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_accessibility_settings'")
    if len(raw) == 1:
        return _new_read_accessibility_settings_spec()
    if not (raw.keys() <= _READ_ACCESSIBILITY_SETTINGS_ALLOWED):
        extra = sorted(raw.keys() - _READ_ACCESSIBILITY_SETTINGS_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_sr: bool | None = None
    if "expect_screen_reader_active" in raw:
        exp_sr = raw["expect_screen_reader_active"]
        if exp_sr is not None and type(exp_sr) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_screen_reader_active': boolean required")

    exp_hc: bool | None = None
    if "expect_high_contrast_active" in raw:
        exp_hc = raw["expect_high_contrast_active"]
        if exp_hc is not None and type(exp_hc) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_high_contrast_active': boolean required")

    exp_sk: bool | None = None
    if "expect_sticky_keys_enabled" in raw:
        exp_sk = raw["expect_sticky_keys_enabled"]
        if exp_sk is not None and type(exp_sk) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_sticky_keys_enabled': boolean required")

    exp_fk: bool | None = None
    if "expect_filter_keys_enabled" in raw:
        exp_fk = raw["expect_filter_keys_enabled"]
        if exp_fk is not None and type(exp_fk) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_filter_keys_enabled': boolean required")

    exp_ka: bool | None = None
    if "expect_keyboard_assist_active" in raw:
        exp_ka = raw["expect_keyboard_assist_active"]
        if exp_ka is not None and type(exp_ka) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_keyboard_assist_active': boolean required")

    exp_mg: bool | None = None
    if "expect_magnifier_running" in raw:
        exp_mg = raw["expect_magnifier_running"]
        if exp_mg is not None and type(exp_mg) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_magnifier_running': boolean required")

    max_ts: int | None = None
    if "expect_max_text_scale_percent" in raw:
        v = raw["expect_max_text_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 100 or v > 225:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_max_text_scale_percent': integer in [100, 225] required"
                )
            max_ts = v if type(v) is int else int(v)

    min_ts: int | None = None
    if "expect_min_text_scale_percent" in raw:
        v = raw["expect_min_text_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 100 or v > 225:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_text_scale_percent': integer in [100, 225] required"
                )
            min_ts = v if type(v) is int else int(v)

    if min_ts is not None and max_ts is not None and min_ts > max_ts:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': expect_min_text_scale_percent ({min_ts}) > expect_max_text_scale_percent ({max_ts})"
        )

    return _new_read_accessibility_settings_spec(exp_sr, exp_hc, exp_sk, exp_fk, exp_ka, exp_mg, max_ts, min_ts)


def _default_native_accessibility_settings() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_accessibility_settings

        return read_win32_accessibility_settings()
    except Exception:
        return None


async def execute_read_accessibility_settings(
    spec: ReadAccessibilitySettingsSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_accessibility_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadAccessibilitySettingsOutcome:
    """Zero-screenshot, zero-PII Windows accessibility, keyboard-assist & text-scale sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadAccessibilitySettingsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_accessibility_settings: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadAccessibilitySettingsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_accessibility_settings blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_accessibility_fn
        if native_accessibility_fn is not None
        else _default_native_accessibility_settings
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadAccessibilitySettingsOutcome(
            ok=False,
            status="unavailable",
            error_code="accessibility_settings_unavailable",
            reason=f"read_accessibility_settings: Windows accessibility API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    sr = bool(raw.get("screen_reader_active", False))
    hc = bool(raw.get("high_contrast_active", False))
    sk = bool(raw.get("sticky_keys_enabled", False))
    fk = bool(raw.get("filter_keys_enabled", False))
    tk = bool(raw.get("toggle_keys_enabled", False))
    mk = bool(raw.get("mouse_keys_enabled", False))
    ka = bool(raw.get("keyboard_assist_active", sk or fk or tk or mk))
    ss = bool(raw.get("show_sounds_enabled", False))
    rm = bool(raw.get("reduced_motion", False))
    cw = max(1, int(raw.get("caret_width_px") or 1))
    ts = max(100, min(225, int(raw.get("text_scale_percent") or 100)))
    cs = max(1, min(15, int(raw.get("cursor_size_level") or 1)))
    mag = bool(raw.get("magnifier_running", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "screen_reader_active": sr,
        "high_contrast_active": hc,
        "sticky_keys_enabled": sk,
        "filter_keys_enabled": fk,
        "toggle_keys_enabled": tk,
        "mouse_keys_enabled": mk,
        "keyboard_assist_active": ka,
        "show_sounds_enabled": ss,
        "reduced_motion": rm,
        "caret_width_px": cw,
        "text_scale_percent": ts,
        "cursor_size_level": cs,
        "magnifier_running": mag,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    bool_checks = (
        (spec.expect_screen_reader_active, sr, "screen_reader_active", "accessibility_screen_reader_mismatch"),
        (spec.expect_high_contrast_active, hc, "high_contrast_active", "accessibility_high_contrast_mismatch"),
        (spec.expect_sticky_keys_enabled, sk, "sticky_keys_enabled", "accessibility_sticky_keys_mismatch"),
        (spec.expect_filter_keys_enabled, fk, "filter_keys_enabled", "accessibility_filter_keys_mismatch"),
        (spec.expect_keyboard_assist_active, ka, "keyboard_assist_active", "accessibility_keyboard_assist_mismatch"),
        (spec.expect_magnifier_running, mag, "magnifier_running", "accessibility_magnifier_mismatch"),
    )
    for exp_v, got_v, fname, err_code in bool_checks:
        if exp_v is not None and got_v != exp_v:
            return ReadAccessibilitySettingsOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_accessibility_settings expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_min_text_scale_percent is not None and ts < spec.expect_min_text_scale_percent:
        return ReadAccessibilitySettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="accessibility_text_scale_below_min",
            reason=f"read_accessibility_settings expected text_scale_percent >= {spec.expect_min_text_scale_percent}%, got {ts}% ({elapsed:.2f} ms)",
            **common,
        )

    if spec.expect_max_text_scale_percent is not None and ts > spec.expect_max_text_scale_percent:
        return ReadAccessibilitySettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="accessibility_text_scale_above_max",
            reason=f"read_accessibility_settings expected text_scale_percent <= {spec.expect_max_text_scale_percent}%, got {ts}% ({elapsed:.2f} ms)",
            **common,
        )

    return ReadAccessibilitySettingsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_accessibility_settings: text_scale={ts}%, hc={hc}, screen_reader={sr}, "
            f"kbd_assist={ka} (sticky={sk}, filter={fk}), mag={mag} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 63rd Zero-Coordinate Semantic Primitive: `kind: "read_display_hdr_and_nightlight"`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadDisplayHdrAndNightlightSpec:
    """Zero-screenshot, zero-PII Windows Display HDR, WCG, SDR White Level & Night Light sentinel."""

    max_displays: int = 16
    expect_hdr_active: bool | None = None
    expect_hdr_supported: bool | None = None
    expect_night_light_active: bool | None = None
    expect_color_shift_active: bool | None = None
    expect_min_bits_per_channel: int | None = None


_RDHN_S0 = ReadDisplayHdrAndNightlightSpec.max_displays.__set__
_RDHN_S1 = ReadDisplayHdrAndNightlightSpec.expect_hdr_active.__set__
_RDHN_S2 = ReadDisplayHdrAndNightlightSpec.expect_hdr_supported.__set__
_RDHN_S3 = ReadDisplayHdrAndNightlightSpec.expect_night_light_active.__set__
_RDHN_S4 = ReadDisplayHdrAndNightlightSpec.expect_color_shift_active.__set__
_RDHN_S5 = ReadDisplayHdrAndNightlightSpec.expect_min_bits_per_channel.__set__


def _new_read_display_hdr_and_nightlight_spec(
    max_displays: int = 16,
    expect_hdr_active: bool | None = None,
    expect_hdr_supported: bool | None = None,
    expect_night_light_active: bool | None = None,
    expect_color_shift_active: bool | None = None,
    expect_min_bits_per_channel: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDisplayHdrAndNightlightSpec,
    _s0: Any = _RDHN_S0,
    _s1: Any = _RDHN_S1,
    _s2: Any = _RDHN_S2,
    _s3: Any = _RDHN_S3,
    _s4: Any = _RDHN_S4,
    _s5: Any = _RDHN_S5,
) -> ReadDisplayHdrAndNightlightSpec:
    obj = _new(_cls)
    _s0(obj, max_displays)
    _s1(obj, expect_hdr_active)
    _s2(obj, expect_hdr_supported)
    _s3(obj, expect_night_light_active)
    _s4(obj, expect_color_shift_active)
    _s5(obj, expect_min_bits_per_channel)
    return obj


@dataclass(slots=True)
class ReadDisplayHdrAndNightlightOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    display_count: int = 0
    any_hdr_supported: bool = False
    any_hdr_active: bool = False
    any_wide_color_enforced: bool = False
    max_bits_per_channel: int = 0
    night_light_active: bool = False
    night_light_schedule_enabled: bool = False
    night_light_color_temp_kelvin: int | None = None
    color_shift_active: bool = False
    displays: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "display_count": self.display_count,
            "any_hdr_supported": self.any_hdr_supported,
            "any_hdr_active": self.any_hdr_active,
            "any_wide_color_enforced": self.any_wide_color_enforced,
            "max_bits_per_channel": self.max_bits_per_channel,
            "night_light_active": self.night_light_active,
            "night_light_schedule_enabled": self.night_light_schedule_enabled,
            "night_light_color_temp_kelvin": self.night_light_color_temp_kelvin,
            "color_shift_active": self.color_shift_active,
            "displays": self.displays,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_DISPLAY_HDR_NIGHTLIGHT_ALLOWED = frozenset(
    {
        "kind",
        "max_displays",
        "expect_hdr_active",
        "expect_hdr_supported",
        "expect_night_light_active",
        "expect_color_shift_active",
        "expect_min_bits_per_channel",
    }
)


def parse_read_display_hdr_and_nightlight_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadDisplayHdrAndNightlightSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_display_hdr_and_nightlight":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_display_hdr_and_nightlight'")
    if len(raw) == 1:
        return _new_read_display_hdr_and_nightlight_spec()
    if not (raw.keys() <= _READ_DISPLAY_HDR_NIGHTLIGHT_ALLOWED):
        extra = sorted(raw.keys() - _READ_DISPLAY_HDR_NIGHTLIGHT_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    max_d = 16
    if "max_displays" in raw:
        v = raw["max_displays"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 32:
            raise ValueError(f"Validation failed at 'actions[{index}].max_displays': integer in [1, 32] required")
        max_d = v if type(v) is int else int(v)

    exp_ha: bool | None = None
    if "expect_hdr_active" in raw:
        exp_ha = raw["expect_hdr_active"]
        if exp_ha is not None and type(exp_ha) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_hdr_active': boolean required")

    exp_hs: bool | None = None
    if "expect_hdr_supported" in raw:
        exp_hs = raw["expect_hdr_supported"]
        if exp_hs is not None and type(exp_hs) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_hdr_supported': boolean required")

    exp_nl: bool | None = None
    if "expect_night_light_active" in raw:
        exp_nl = raw["expect_night_light_active"]
        if exp_nl is not None and type(exp_nl) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_night_light_active': boolean required")

    exp_cs: bool | None = None
    if "expect_color_shift_active" in raw:
        exp_cs = raw["expect_color_shift_active"]
        if exp_cs is not None and type(exp_cs) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_color_shift_active': boolean required")

    min_bpc: int | None = None
    if "expect_min_bits_per_channel" in raw:
        v = raw["expect_min_bits_per_channel"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 6 or v > 16:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_bits_per_channel': integer in [6, 16] required"
                )
            min_bpc = v if type(v) is int else int(v)

    return _new_read_display_hdr_and_nightlight_spec(max_d, exp_ha, exp_hs, exp_nl, exp_cs, min_bpc)


def _default_native_display_hdr_and_nightlight(*, max_displays: int = 16) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_display_hdr_and_nightlight

        return read_win32_display_hdr_and_nightlight(max_displays=max_displays)
    except Exception:
        return None


async def execute_read_display_hdr_and_nightlight(
    spec: ReadDisplayHdrAndNightlightSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_hdr_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> ReadDisplayHdrAndNightlightOutcome:
    """Zero-screenshot, zero-PII Windows Display HDR, WCG, SDR White Level & Night Light sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadDisplayHdrAndNightlightOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_display_hdr_and_nightlight: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDisplayHdrAndNightlightOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_display_hdr_and_nightlight blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_hdr_fn if native_hdr_fn is not None else _default_native_display_hdr_and_nightlight
    raw = await asyncio.to_thread(reader, max_displays=spec.max_displays)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDisplayHdrAndNightlightOutcome(
            ok=False,
            status="unavailable",
            error_code="display_hdr_nightlight_unavailable",
            reason=f"read_display_hdr_and_nightlight: DisplayConfig API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    displays = list(raw.get("displays") or [])[: spec.max_displays]
    d_cnt = int(raw.get("display_count", len(displays)))
    hdr_sup = bool(raw.get("any_hdr_supported", False))
    hdr_on = bool(raw.get("any_hdr_active", False))
    wcg = bool(raw.get("any_wide_color_enforced", False))
    max_bpc = int(raw.get("max_bits_per_channel") or 0)
    nl_on = bool(raw.get("night_light_active", False))
    nl_sched = bool(raw.get("night_light_schedule_enabled", False))
    nl_k_raw = raw.get("night_light_color_temp_kelvin")
    nl_k = int(nl_k_raw) if isinstance(nl_k_raw, int) and not isinstance(nl_k_raw, bool) else None
    cshift = bool(raw.get("color_shift_active", hdr_on or nl_on))
    elapsed = _ms()

    common: dict[str, Any] = {
        "display_count": d_cnt,
        "any_hdr_supported": hdr_sup,
        "any_hdr_active": hdr_on,
        "any_wide_color_enforced": wcg,
        "max_bits_per_channel": max_bpc,
        "night_light_active": nl_on,
        "night_light_schedule_enabled": nl_sched,
        "night_light_color_temp_kelvin": nl_k,
        "color_shift_active": cshift,
        "displays": displays,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    bool_checks = (
        (spec.expect_hdr_active, hdr_on, "any_hdr_active", "display_hdr_active_mismatch"),
        (spec.expect_hdr_supported, hdr_sup, "any_hdr_supported", "display_hdr_supported_mismatch"),
        (spec.expect_night_light_active, nl_on, "night_light_active", "display_night_light_mismatch"),
        (spec.expect_color_shift_active, cshift, "color_shift_active", "display_color_shift_mismatch"),
    )
    for exp_v, got_v, fname, err_code in bool_checks:
        if exp_v is not None and got_v != exp_v:
            return ReadDisplayHdrAndNightlightOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_display_hdr_and_nightlight expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_min_bits_per_channel is not None and max_bpc < spec.expect_min_bits_per_channel:
        return ReadDisplayHdrAndNightlightOutcome(
            ok=False,
            status="assertion_failed",
            error_code="display_bits_per_channel_below_min",
            reason=(
                f"read_display_hdr_and_nightlight expected max_bits_per_channel >= "
                f"{spec.expect_min_bits_per_channel}, got {max_bpc} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadDisplayHdrAndNightlightOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_display_hdr_and_nightlight: displays={d_cnt}, hdr_active={hdr_on} "
            f"(supported={hdr_sup}, wcg={wcg}, max_bpc={max_bpc}), night_light={nl_on}, "
            f"color_shift={cshift} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 64th Zero-Coordinate Semantic Primitive: `kind: "read_windows_services"`
# ---------------------------------------------------------------------------

_CURATED_WINDOWS_SERVICE_NAMES: dict[str, str] = {
    "spooler": "Spooler",
    "audiosrv": "Audiosrv",
    "audioendpointbuilder": "AudioEndpointBuilder",
    "themes": "Themes",
    "wsearch": "WSearch",
    "windefend": "WinDefend",
    "mpssvc": "mpssvc",
    "nlasvc": "NlaSvc",
    "dnscache": "Dnscache",
    "dhcp": "Dhcp",
    "lanmanworkstation": "LanmanWorkstation",
    "bits": "BITS",
    "wuauserv": "wuauserv",
    "termservice": "TermService",
}


@dataclass(frozen=True, slots=True)
class ReadWindowsServicesSpec:
    """Zero-screenshot, zero-PII curated 14-service Windows core desktop services sentinel."""

    services: tuple[str, ...] = ()
    expect_running: tuple[str, ...] = ()
    expect_stopped: tuple[str, ...] = ()
    expect_audio_ready: bool | None = None
    expect_print_spooler_running: bool | None = None
    expect_firewall_running: bool | None = None


_RWSV_S0 = ReadWindowsServicesSpec.services.__set__
_RWSV_S1 = ReadWindowsServicesSpec.expect_running.__set__
_RWSV_S2 = ReadWindowsServicesSpec.expect_stopped.__set__
_RWSV_S3 = ReadWindowsServicesSpec.expect_audio_ready.__set__
_RWSV_S4 = ReadWindowsServicesSpec.expect_print_spooler_running.__set__
_RWSV_S5 = ReadWindowsServicesSpec.expect_firewall_running.__set__


def _new_read_windows_services_spec(
    services: tuple[str, ...] = (),
    expect_running: tuple[str, ...] = (),
    expect_stopped: tuple[str, ...] = (),
    expect_audio_ready: bool | None = None,
    expect_print_spooler_running: bool | None = None,
    expect_firewall_running: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsServicesSpec,
    _s0: Any = _RWSV_S0,
    _s1: Any = _RWSV_S1,
    _s2: Any = _RWSV_S2,
    _s3: Any = _RWSV_S3,
    _s4: Any = _RWSV_S4,
    _s5: Any = _RWSV_S5,
) -> ReadWindowsServicesSpec:
    obj = _new(_cls)
    _s0(obj, services)
    _s1(obj, expect_running)
    _s2(obj, expect_stopped)
    _s3(obj, expect_audio_ready)
    _s4(obj, expect_print_spooler_running)
    _s5(obj, expect_firewall_running)
    return obj


@dataclass(slots=True)
class ReadWindowsServicesOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    checked_count: int = 0
    running_count: int = 0
    stopped_count: int = 0
    audio_ready: bool = False
    print_spooler_running: bool = False
    windows_search_running: bool = False
    firewall_running: bool = False
    defender_running: bool = False
    windows_update_running: bool = False
    services: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "checked_count": self.checked_count,
            "running_count": self.running_count,
            "stopped_count": self.stopped_count,
            "audio_ready": self.audio_ready,
            "print_spooler_running": self.print_spooler_running,
            "windows_search_running": self.windows_search_running,
            "firewall_running": self.firewall_running,
            "defender_running": self.defender_running,
            "windows_update_running": self.windows_update_running,
            "services": self.services,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_WINDOWS_SERVICES_ALLOWED = frozenset(
    {
        "kind",
        "services",
        "expect_running",
        "expect_stopped",
        "expect_audio_ready",
        "expect_print_spooler_running",
        "expect_firewall_running",
    }
)


def _parse_curated_service_list(raw_val: Any, *, field_path: str) -> tuple[str, ...]:
    if raw_val is None:
        return ()
    if (type(raw_val) is not list and not isinstance(raw_val, list)) or len(raw_val) > 14:
        raise ValueError(f"Validation failed at '{field_path}': list of up to 14 curated service names required")
    if not raw_val:
        return ()
    out: list[str] = []
    seen: set[str] = set()
    get_canon = _CURATED_WINDOWS_SERVICE_NAMES.get
    for i, item in enumerate(raw_val):
        if type(item) is not str and not isinstance(item, str):
            raise ValueError(f"Validation failed at '{field_path}[{i}]': non-empty string required")
        canon = get_canon(item)
        if canon is None:
            s = item.strip()
            if not s:
                raise ValueError(f"Validation failed at '{field_path}[{i}]': non-empty string required")
            canon = get_canon(s.lower())
            if canon is None:
                raise ValueError(
                    f"Validation failed at '{field_path}[{i}]': service '{item}' is not in the curated 14-service Windows core whitelist"
                )
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return tuple(out)


def parse_read_windows_services_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadWindowsServicesSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_windows_services":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_windows_services'")
    if len(raw) == 1:
        return _new_read_windows_services_spec()
    if not (raw.keys() <= _READ_WINDOWS_SERVICES_ALLOWED):
        extra = sorted(raw.keys() - _READ_WINDOWS_SERVICES_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    svcs: tuple[str, ...] = ()
    if "services" in raw:
        svcs = _parse_curated_service_list(raw["services"], field_path=f"actions[{index}].services")

    exp_run: tuple[str, ...] = ()
    if "expect_running" in raw:
        exp_run = _parse_curated_service_list(raw["expect_running"], field_path=f"actions[{index}].expect_running")

    exp_stp: tuple[str, ...] = ()
    if "expect_stopped" in raw:
        exp_stp = _parse_curated_service_list(raw["expect_stopped"], field_path=f"actions[{index}].expect_stopped")

    if exp_run and exp_stp:
        overlap = set(exp_run) & set(exp_stp)
        if overlap:
            raise ValueError(
                f"Validation failed at 'actions[{index}]': service '{sorted(overlap)[0]}' cannot be in both expect_running and expect_stopped"
            )

    exp_ar: bool | None = None
    if "expect_audio_ready" in raw:
        exp_ar = raw["expect_audio_ready"]
        if exp_ar is not None and type(exp_ar) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_audio_ready': boolean required")

    exp_ps: bool | None = None
    if "expect_print_spooler_running" in raw:
        exp_ps = raw["expect_print_spooler_running"]
        if exp_ps is not None and type(exp_ps) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_print_spooler_running': boolean required")

    exp_fw: bool | None = None
    if "expect_firewall_running" in raw:
        exp_fw = raw["expect_firewall_running"]
        if exp_fw is not None and type(exp_fw) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_firewall_running': boolean required")

    return _new_read_windows_services_spec(svcs, exp_run, exp_stp, exp_ar, exp_ps, exp_fw)


def _default_native_windows_services(*, services: tuple[str, ...] | None = None) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_services

        return read_win32_windows_services(services=services)
    except Exception:
        return None


async def execute_read_windows_services(
    spec: ReadWindowsServicesSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_services_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> ReadWindowsServicesOutcome:
    """Zero-screenshot, zero-PII curated Windows core desktop services sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsServicesOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_services: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsServicesOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_windows_services blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    req_set: list[str] | None = None
    if spec.services:
        merged: list[str] = list(spec.services)
        for extra_s in (*spec.expect_running, *spec.expect_stopped):
            if extra_s not in merged:
                merged.append(extra_s)
        if spec.expect_audio_ready is not None:
            for a_s in ("Audiosrv", "AudioEndpointBuilder"):
                if a_s not in merged:
                    merged.append(a_s)
        if spec.expect_print_spooler_running is not None and "Spooler" not in merged:
            merged.append("Spooler")
        if spec.expect_firewall_running is not None and "mpssvc" not in merged:
            merged.append("mpssvc")
        req_set = merged

    reader = native_services_fn if native_services_fn is not None else _default_native_windows_services
    raw = await asyncio.to_thread(reader, services=tuple(req_set) if req_set else None)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsServicesOutcome(
            ok=False,
            status="unavailable",
            error_code="windows_services_unavailable",
            reason=f"read_windows_services: Windows SCM API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    entries = list(raw.get("services") or [])
    by_name = {str(e.get("name", "")): str(e.get("state", "unknown")) for e in entries if isinstance(e, dict)}
    chk_cnt = int(raw.get("checked_count", len(entries)))
    run_cnt = int(raw.get("running_count", sum(1 for e in entries if isinstance(e, dict) and e.get("is_running"))))
    stp_cnt = int(raw.get("stopped_count", sum(1 for e in entries if isinstance(e, dict) and e.get("is_stopped"))))
    aud_ok = bool(raw.get("audio_ready", by_name.get("Audiosrv") == "running" and by_name.get("AudioEndpointBuilder") == "running"))
    spl_ok = bool(raw.get("print_spooler_running", by_name.get("Spooler") == "running"))
    ws_ok = bool(raw.get("windows_search_running", by_name.get("WSearch") == "running"))
    fw_ok = bool(raw.get("firewall_running", by_name.get("mpssvc") == "running"))
    def_ok = bool(raw.get("defender_running", by_name.get("WinDefend") == "running"))
    wu_ok = bool(raw.get("windows_update_running", by_name.get("wuauserv") == "running"))
    elapsed = _ms()

    common: dict[str, Any] = {
        "checked_count": chk_cnt,
        "running_count": run_cnt,
        "stopped_count": stp_cnt,
        "audio_ready": aud_ok,
        "print_spooler_running": spl_ok,
        "windows_search_running": ws_ok,
        "firewall_running": fw_ok,
        "defender_running": def_ok,
        "windows_update_running": wu_ok,
        "services": entries,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for req_s in spec.expect_running:
        got = by_name.get(req_s, "unknown")
        if got != "running":
            return ReadWindowsServicesOutcome(
                ok=False,
                status="assertion_failed",
                error_code="windows_service_not_running",
                reason=f"read_windows_services expected '{req_s}' running, got '{got}' ({elapsed:.2f} ms)",
                **common,
            )

    for req_s in spec.expect_stopped:
        got = by_name.get(req_s, "unknown")
        if got not in ("stopped", "not_installed"):
            return ReadWindowsServicesOutcome(
                ok=False,
                status="assertion_failed",
                error_code="windows_service_not_stopped",
                reason=f"read_windows_services expected '{req_s}' stopped, got '{got}' ({elapsed:.2f} ms)",
                **common,
            )

    for exp_v, got_v, fname, err_code in (
        (spec.expect_audio_ready, aud_ok, "audio_ready", "windows_services_audio_mismatch"),
        (spec.expect_print_spooler_running, spl_ok, "print_spooler_running", "windows_services_spooler_mismatch"),
        (spec.expect_firewall_running, fw_ok, "firewall_running", "windows_services_firewall_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsServicesOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_windows_services expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    return ReadWindowsServicesOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_services: {run_cnt}/{chk_cnt} running "
            f"(audio={aud_ok}, spooler={spl_ok}, firewall={fw_ok}, defender={def_ok}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 65th Zero-Coordinate Semantic Primitive Milestone: `kind: "read_os_and_hardware_profile"`
# ---------------------------------------------------------------------------

_ALLOWED_OS_FAMILIES = frozenset({"windows_11", "windows_10", "windows_legacy"})
_ALLOWED_ARCHS = frozenset({"x64", "arm64", "x86", "arm"})
_ALLOWED_SAC_STATES = frozenset({"enforced", "evaluation", "off", "unknown"})


@dataclass(frozen=True, slots=True)
class ReadOsAndHardwareProfileSpec:
    """Zero-screenshot, zero-PII Windows OS kernel version, Smart App Control, reboot & hardware profile."""

    expect_os_family: str = ""
    expect_min_os_build: int | None = None
    expect_architecture: str = ""
    expect_smart_app_control_state: str = ""
    expect_reboot_pending: bool | None = None
    expect_safe_mode_boot: bool | None = None
    expect_min_ram_gib: float | None = None
    expect_min_logical_cpus: int | None = None


_ROHP_S0 = ReadOsAndHardwareProfileSpec.expect_os_family.__set__
_ROHP_S1 = ReadOsAndHardwareProfileSpec.expect_min_os_build.__set__
_ROHP_S2 = ReadOsAndHardwareProfileSpec.expect_architecture.__set__
_ROHP_S3 = ReadOsAndHardwareProfileSpec.expect_smart_app_control_state.__set__
_ROHP_S4 = ReadOsAndHardwareProfileSpec.expect_reboot_pending.__set__
_ROHP_S5 = ReadOsAndHardwareProfileSpec.expect_safe_mode_boot.__set__
_ROHP_S6 = ReadOsAndHardwareProfileSpec.expect_min_ram_gib.__set__
_ROHP_S7 = ReadOsAndHardwareProfileSpec.expect_min_logical_cpus.__set__


def _new_read_os_and_hardware_profile_spec(
    expect_os_family: str = "",
    expect_min_os_build: int | None = None,
    expect_architecture: str = "",
    expect_smart_app_control_state: str = "",
    expect_reboot_pending: bool | None = None,
    expect_safe_mode_boot: bool | None = None,
    expect_min_ram_gib: float | None = None,
    expect_min_logical_cpus: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadOsAndHardwareProfileSpec,
    _s0: Any = _ROHP_S0,
    _s1: Any = _ROHP_S1,
    _s2: Any = _ROHP_S2,
    _s3: Any = _ROHP_S3,
    _s4: Any = _ROHP_S4,
    _s5: Any = _ROHP_S5,
    _s6: Any = _ROHP_S6,
    _s7: Any = _ROHP_S7,
) -> ReadOsAndHardwareProfileSpec:
    obj = _new(_cls)
    _s0(obj, expect_os_family)
    _s1(obj, expect_min_os_build)
    _s2(obj, expect_architecture)
    _s3(obj, expect_smart_app_control_state)
    _s4(obj, expect_reboot_pending)
    _s5(obj, expect_safe_mode_boot)
    _s6(obj, expect_min_ram_gib)
    _s7(obj, expect_min_logical_cpus)
    return obj


@dataclass(slots=True)
class ReadOsAndHardwareProfileOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    os_family: str = ""
    os_version: str = ""
    os_major: int = 0
    os_minor: int = 0
    os_build: int = 0
    os_ubr: int = 0
    os_display_version: str = ""
    architecture: str = "unknown"
    logical_cpu_count: int = 0
    total_ram_gib: float = 0.0
    firmware_type: str = "unknown"
    boot_mode: str = "normal"
    safe_mode_boot: bool = False
    virtualization_firmware_enabled: bool = False
    smart_app_control_state: str = "unknown"
    smart_app_control_enforced: bool = False
    reboot_pending: bool = False
    windows_update_reboot_required: bool = False
    cbs_reboot_pending: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "os_family": self.os_family,
            "os_version": self.os_version,
            "os_major": self.os_major,
            "os_minor": self.os_minor,
            "os_build": self.os_build,
            "os_ubr": self.os_ubr,
            "os_display_version": self.os_display_version,
            "architecture": self.architecture,
            "logical_cpu_count": self.logical_cpu_count,
            "total_ram_gib": self.total_ram_gib,
            "firmware_type": self.firmware_type,
            "boot_mode": self.boot_mode,
            "safe_mode_boot": self.safe_mode_boot,
            "virtualization_firmware_enabled": self.virtualization_firmware_enabled,
            "smart_app_control_state": self.smart_app_control_state,
            "smart_app_control_enforced": self.smart_app_control_enforced,
            "reboot_pending": self.reboot_pending,
            "windows_update_reboot_required": self.windows_update_reboot_required,
            "cbs_reboot_pending": self.cbs_reboot_pending,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_OS_HW_ALLOWED = frozenset(
    {
        "kind",
        "expect_os_family",
        "expect_min_os_build",
        "expect_architecture",
        "expect_smart_app_control_state",
        "expect_reboot_pending",
        "expect_safe_mode_boot",
        "expect_min_ram_gib",
        "expect_min_logical_cpus",
    }
)


def parse_read_os_and_hardware_profile_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadOsAndHardwareProfileSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_os_and_hardware_profile":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_os_and_hardware_profile'")
    if len(raw) == 1:
        return _new_read_os_and_hardware_profile_spec()
    if not (raw.keys() <= _READ_OS_HW_ALLOWED):
        extra = sorted(raw.keys() - _READ_OS_HW_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_fam = ""
    if "expect_os_family" in raw:
        v = raw["expect_os_family"]
        if v is not None and v != "":
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_os_family': must be one of {sorted(_ALLOWED_OS_FAMILIES)}"
                )
            exp_fam = v if v in _ALLOWED_OS_FAMILIES else v.strip().lower()
            if exp_fam not in _ALLOWED_OS_FAMILIES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_os_family': must be one of {sorted(_ALLOWED_OS_FAMILIES)}"
                )

    min_build: int | None = None
    if "expect_min_os_build" in raw:
        v = raw["expect_min_os_build"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 10240 or v > 999999:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_os_build': integer in [10240, 999999] required"
                )
            min_build = v if type(v) is int else int(v)

    exp_arch = ""
    if "expect_architecture" in raw:
        v = raw["expect_architecture"]
        if v is not None and v != "":
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_architecture': must be one of {sorted(_ALLOWED_ARCHS)}"
                )
            exp_arch = v if v in _ALLOWED_ARCHS else v.strip().lower()
            if exp_arch not in _ALLOWED_ARCHS:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_architecture': must be one of {sorted(_ALLOWED_ARCHS)}"
                )

    exp_sac = ""
    if "expect_smart_app_control_state" in raw:
        v = raw["expect_smart_app_control_state"]
        if v is not None and v != "":
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_smart_app_control_state': must be one of {sorted(_ALLOWED_SAC_STATES)}"
                )
            exp_sac = v if v in _ALLOWED_SAC_STATES else v.strip().lower()
            if exp_sac not in _ALLOWED_SAC_STATES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_smart_app_control_state': must be one of {sorted(_ALLOWED_SAC_STATES)}"
                )

    exp_rb: bool | None = None
    if "expect_reboot_pending" in raw:
        exp_rb = raw["expect_reboot_pending"]
        if exp_rb is not None and type(exp_rb) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_reboot_pending': boolean required")

    exp_sm: bool | None = None
    if "expect_safe_mode_boot" in raw:
        exp_sm = raw["expect_safe_mode_boot"]
        if exp_sm is not None and type(exp_sm) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_safe_mode_boot': boolean required")

    min_ram: float | None = None
    if "expect_min_ram_gib" in raw:
        v = raw["expect_min_ram_gib"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_ram_gib': number in (0, 16384] required"
                )
            else:
                fv = float(v)
            if fv <= 0.0 or fv > 16384.0:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_ram_gib': number in (0, 16384] required"
                )
            min_ram = fv

    min_cpus: int | None = None
    if "expect_min_logical_cpus" in raw:
        v = raw["expect_min_logical_cpus"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 1024:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].expect_min_logical_cpus': integer in [1, 1024] required"
                )
            min_cpus = v if type(v) is int else int(v)

    return _new_read_os_and_hardware_profile_spec(exp_fam, min_build, exp_arch, exp_sac, exp_rb, exp_sm, min_ram, min_cpus)


def _default_native_os_and_hardware_profile() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_os_and_hardware_profile

        return read_win32_os_and_hardware_profile()
    except Exception:
        return None


async def execute_read_os_and_hardware_profile(
    spec: ReadOsAndHardwareProfileSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_oshw_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadOsAndHardwareProfileOutcome:
    """Zero-screenshot, zero-PII Windows OS kernel version, Smart App Control, reboot & hardware profile."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_os_and_hardware_profile: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadOsAndHardwareProfileOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_os_and_hardware_profile blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_oshw_fn if native_oshw_fn is not None else _default_native_os_and_hardware_profile
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="unavailable",
            error_code="os_hardware_profile_unavailable",
            reason=f"read_os_and_hardware_profile: OS/hardware API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    fam = str(raw.get("os_family") or "")
    ver = str(raw.get("os_version") or "")
    maj = int(raw.get("os_major") or 0)
    mnr = int(raw.get("os_minor") or 0)
    bld = int(raw.get("os_build") or 0)
    ubr = int(raw.get("os_ubr") or 0)
    dver = str(raw.get("os_display_version") or "")
    arch = str(raw.get("architecture") or "unknown")
    cpus = int(raw.get("logical_cpu_count") or 0)
    ram = float(raw.get("total_ram_gib") or 0.0)
    fw = str(raw.get("firmware_type") or "unknown")
    bm = str(raw.get("boot_mode") or "normal")
    sm = bool(raw.get("safe_mode_boot", False))
    vfw = bool(raw.get("virtualization_firmware_enabled", False))
    sac = str(raw.get("smart_app_control_state") or "unknown")
    sac_enf = bool(raw.get("smart_app_control_enforced", sac == "enforced"))
    reb = bool(raw.get("reboot_pending", False))
    reb_wu = bool(raw.get("windows_update_reboot_required", False))
    reb_cbs = bool(raw.get("cbs_reboot_pending", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "os_family": fam,
        "os_version": ver,
        "os_major": maj,
        "os_minor": mnr,
        "os_build": bld,
        "os_ubr": ubr,
        "os_display_version": dver,
        "architecture": arch,
        "logical_cpu_count": cpus,
        "total_ram_gib": ram,
        "firmware_type": fw,
        "boot_mode": bm,
        "safe_mode_boot": sm,
        "virtualization_firmware_enabled": vfw,
        "smart_app_control_state": sac,
        "smart_app_control_enforced": sac_enf,
        "reboot_pending": reb,
        "windows_update_reboot_required": reb_wu,
        "cbs_reboot_pending": reb_cbs,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_os_family and fam.lower() != spec.expect_os_family:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="os_family_mismatch",
            reason=f"read_os_and_hardware_profile expected os_family='{spec.expect_os_family}', got '{fam}' ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_min_os_build is not None and bld < spec.expect_min_os_build:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="os_build_below_min",
            reason=f"read_os_and_hardware_profile expected os_build >= {spec.expect_min_os_build}, got {bld} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_architecture and arch.lower() != spec.expect_architecture:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="os_architecture_mismatch",
            reason=f"read_os_and_hardware_profile expected architecture='{spec.expect_architecture}', got '{arch}' ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_smart_app_control_state and sac.lower() != spec.expect_smart_app_control_state:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="smart_app_control_state_mismatch",
            reason=f"read_os_and_hardware_profile expected smart_app_control_state='{spec.expect_smart_app_control_state}', got '{sac}' ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_reboot_pending is not None and reb != spec.expect_reboot_pending:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="reboot_pending_mismatch",
            reason=f"read_os_and_hardware_profile expected reboot_pending={spec.expect_reboot_pending}, got {reb} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_safe_mode_boot is not None and sm != spec.expect_safe_mode_boot:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="safe_mode_boot_mismatch",
            reason=f"read_os_and_hardware_profile expected safe_mode_boot={spec.expect_safe_mode_boot}, got {sm} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_min_ram_gib is not None and ram < spec.expect_min_ram_gib:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="ram_below_min",
            reason=f"read_os_and_hardware_profile expected total_ram_gib >= {spec.expect_min_ram_gib}, got {ram} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_min_logical_cpus is not None and cpus < spec.expect_min_logical_cpus:
        return ReadOsAndHardwareProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="logical_cpus_below_min",
            reason=f"read_os_and_hardware_profile expected logical_cpu_count >= {spec.expect_min_logical_cpus}, got {cpus} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadOsAndHardwareProfileOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_os_and_hardware_profile: {fam} ({ver}, {dver}), {arch}, {cpus} CPUs, "
            f"{ram} GiB, {fw}, sac={sac}, reboot_pending={reb} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 66th Zero-Coordinate Semantic Primitive: `kind: "read_default_apps"`
# ---------------------------------------------------------------------------

_CURATED_DEFAULT_APP_TARGETS: dict[str, str] = {
    "http": "http",
    "https": "https",
    "mailto": "mailto",
    ".txt": ".txt",
    ".pdf": ".pdf",
    ".html": ".html",
    ".png": ".png",
    ".jpg": ".jpg",
    ".csv": ".csv",
    ".json": ".json",
    ".xlsx": ".xlsx",
    ".docx": ".docx",
    ".zip": ".zip",
}


@dataclass(frozen=True, slots=True)
class ReadDefaultAppsSpec:
    """Zero-screenshot, zero-path Windows default protocol & file-extension handler sentinel."""

    targets: tuple[str, ...] = ()
    expect_browser_contains: str = ""
    expect_pdf_viewer_contains: str = ""
    expect_text_editor_contains: str = ""
    expect_handled: tuple[str, ...] = ()


_RDA_S0 = ReadDefaultAppsSpec.targets.__set__
_RDA_S1 = ReadDefaultAppsSpec.expect_browser_contains.__set__
_RDA_S2 = ReadDefaultAppsSpec.expect_pdf_viewer_contains.__set__
_RDA_S3 = ReadDefaultAppsSpec.expect_text_editor_contains.__set__
_RDA_S4 = ReadDefaultAppsSpec.expect_handled.__set__


def _new_read_default_apps_spec(
    targets: tuple[str, ...] = (),
    expect_browser_contains: str = "",
    expect_pdf_viewer_contains: str = "",
    expect_text_editor_contains: str = "",
    expect_handled: tuple[str, ...] = (),
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDefaultAppsSpec,
    _s0: Any = _RDA_S0,
    _s1: Any = _RDA_S1,
    _s2: Any = _RDA_S2,
    _s3: Any = _RDA_S3,
    _s4: Any = _RDA_S4,
) -> ReadDefaultAppsSpec:
    obj = _new(_cls)
    _s0(obj, targets)
    _s1(obj, expect_browser_contains)
    _s2(obj, expect_pdf_viewer_contains)
    _s3(obj, expect_text_editor_contains)
    _s4(obj, expect_handled)
    return obj


@dataclass(slots=True)
class ReadDefaultAppsOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    checked_count: int = 0
    handled_count: int = 0
    unhandled_count: int = 0
    default_browser: str = ""
    default_email_client: str = ""
    default_pdf_viewer: str = ""
    default_text_editor: str = ""
    associations: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "checked_count": self.checked_count,
            "handled_count": self.handled_count,
            "unhandled_count": self.unhandled_count,
            "default_browser": self.default_browser,
            "default_email_client": self.default_email_client,
            "default_pdf_viewer": self.default_pdf_viewer,
            "default_text_editor": self.default_text_editor,
            "associations": self.associations,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_DEFAULT_APPS_ALLOWED = frozenset(
    {
        "kind",
        "targets",
        "expect_browser_contains",
        "expect_pdf_viewer_contains",
        "expect_text_editor_contains",
        "expect_handled",
    }
)


def _parse_curated_default_targets(raw_val: Any, *, field_path: str) -> tuple[str, ...]:
    if raw_val is None:
        return ()
    if (type(raw_val) is not list and not isinstance(raw_val, list)) or len(raw_val) > 13:
        raise ValueError(f"Validation failed at '{field_path}': list of up to 13 curated targets required")
    if not raw_val:
        return ()
    out: list[str] = []
    seen: set[str] = set()
    get_canon = _CURATED_DEFAULT_APP_TARGETS.get
    for i, item in enumerate(raw_val):
        if type(item) is not str and not isinstance(item, str):
            raise ValueError(f"Validation failed at '{field_path}[{i}]': non-empty string required")
        canon = get_canon(item)
        if canon is None:
            s = item.strip()
            if not s:
                raise ValueError(f"Validation failed at '{field_path}[{i}]': non-empty string required")
            canon = get_canon(s.lower())
            if canon is None:
                raise ValueError(
                    f"Validation failed at '{field_path}[{i}]': target '{item}' is not in the curated 13-target standard desktop whitelist"
                )
        if canon not in seen:
            seen.add(canon)
            out.append(canon)
    return tuple(out)


def parse_read_default_apps_spec(raw: dict[str, Any], *, index: int = 0) -> ReadDefaultAppsSpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_default_apps":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_default_apps'")
    if len(raw) == 1:
        return _new_read_default_apps_spec()
    if not (raw.keys() <= _READ_DEFAULT_APPS_ALLOWED):
        extra = sorted(raw.keys() - _READ_DEFAULT_APPS_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    tgts: tuple[str, ...] = ()
    if "targets" in raw:
        tgts = _parse_curated_default_targets(raw["targets"], field_path=f"actions[{index}].targets")

    exp_br = ""
    if "expect_browser_contains" in raw:
        v = raw["expect_browser_contains"]
        if v is not None:
            if (type(v) is not str and not isinstance(v, str)) or len(v) > 120:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_browser_contains': string <= 120 chars required")
            exp_br = v.strip()

    exp_pdf = ""
    if "expect_pdf_viewer_contains" in raw:
        v = raw["expect_pdf_viewer_contains"]
        if v is not None:
            if (type(v) is not str and not isinstance(v, str)) or len(v) > 120:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_pdf_viewer_contains': string <= 120 chars required")
            exp_pdf = v.strip()

    exp_txt = ""
    if "expect_text_editor_contains" in raw:
        v = raw["expect_text_editor_contains"]
        if v is not None:
            if (type(v) is not str and not isinstance(v, str)) or len(v) > 120:
                raise ValueError(f"Validation failed at 'actions[{index}].expect_text_editor_contains': string <= 120 chars required")
            exp_txt = v.strip()

    exp_h: tuple[str, ...] = ()
    if "expect_handled" in raw:
        exp_h = _parse_curated_default_targets(raw["expect_handled"], field_path=f"actions[{index}].expect_handled")

    return _new_read_default_apps_spec(tgts, exp_br, exp_pdf, exp_txt, exp_h)


def _default_native_default_apps(*, targets: tuple[str, ...] | None = None) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_default_apps

        return read_win32_default_apps(targets=targets)
    except Exception:
        return None


async def execute_read_default_apps(
    spec: ReadDefaultAppsSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_defapps_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> ReadDefaultAppsOutcome:
    """Zero-screenshot, zero-path Windows default protocol & file-extension handler sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadDefaultAppsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_default_apps: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDefaultAppsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_default_apps blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    req_set: list[str] | None = None
    if spec.targets:
        merged: list[str] = list(spec.targets)
        for t in spec.expect_handled:
            if t not in merged:
                merged.append(t)
        if spec.expect_browser_contains and "https" not in merged:
            merged.append("https")
        if spec.expect_pdf_viewer_contains and ".pdf" not in merged:
            merged.append(".pdf")
        if spec.expect_text_editor_contains and ".txt" not in merged:
            merged.append(".txt")
        req_set = merged

    reader = native_defapps_fn if native_defapps_fn is not None else _default_native_default_apps
    raw = await asyncio.to_thread(reader, targets=tuple(req_set) if req_set else None)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDefaultAppsOutcome(
            ok=False,
            status="unavailable",
            error_code="default_apps_unavailable",
            reason=f"read_default_apps: AssocQueryStringW API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    assocs = list(raw.get("associations") or [])
    by_t = {str(a.get("target", "")): a for a in assocs if isinstance(a, dict)}
    chk_cnt = int(raw.get("checked_count", len(assocs)))
    h_cnt = int(raw.get("handled_count", sum(1 for a in assocs if isinstance(a, dict) and a.get("has_handler"))))
    u_cnt = int(raw.get("unhandled_count", chk_cnt - h_cnt))
    browser = str(raw.get("default_browser") or "")
    email = str(raw.get("default_email_client") or "")
    pdf_v = str(raw.get("default_pdf_viewer") or "")
    txt_e = str(raw.get("default_text_editor") or "")
    elapsed = _ms()

    common: dict[str, Any] = {
        "checked_count": chk_cnt,
        "handled_count": h_cnt,
        "unhandled_count": u_cnt,
        "default_browser": browser,
        "default_email_client": email,
        "default_pdf_viewer": pdf_v,
        "default_text_editor": txt_e,
        "associations": assocs,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_sub, got_val, fname, err_code in (
        (spec.expect_browser_contains, browser, "default_browser", "default_browser_mismatch"),
        (spec.expect_pdf_viewer_contains, pdf_v, "default_pdf_viewer", "default_pdf_viewer_mismatch"),
        (spec.expect_text_editor_contains, txt_e, "default_text_editor", "default_text_editor_mismatch"),
    ):
        if exp_sub and exp_sub.lower() not in got_val.lower():
            return ReadDefaultAppsOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_default_apps expected {fname} containing '{exp_sub}', got '{got_val}' ({elapsed:.2f} ms)",
                **common,
            )

    for req_t in spec.expect_handled:
        rec = by_t.get(req_t)
        if not (isinstance(rec, dict) and rec.get("has_handler")):
            return ReadDefaultAppsOutcome(
                ok=False,
                status="assertion_failed",
                error_code="default_app_target_unhandled",
                reason=f"read_default_apps expected target '{req_t}' to have a default handler, but it is unassigned ({elapsed:.2f} ms)",
                **common,
            )

    return ReadDefaultAppsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_default_apps: {h_cnt}/{chk_cnt} handled "
            f"(browser='{browser}', pdf='{pdf_v}', txt='{txt_e}') in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 67th Zero-Coordinate Semantic Primitive: `kind: "read_media_and_camera_privacy"`
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadMediaAndCameraPrivacySpec:
    """Zero-screenshot, zero-PII Windows camera/mic/location privacy & live active-use sentinel."""

    expect_webcam_in_use: bool | None = None
    expect_microphone_in_use: bool | None = None
    expect_in_active_call_or_recording: bool | None = None
    expect_webcam_allowed: bool | None = None
    expect_microphone_allowed: bool | None = None
    expect_location_allowed: bool | None = None


_RMCP_S0 = ReadMediaAndCameraPrivacySpec.expect_webcam_in_use.__set__
_RMCP_S1 = ReadMediaAndCameraPrivacySpec.expect_microphone_in_use.__set__
_RMCP_S2 = ReadMediaAndCameraPrivacySpec.expect_in_active_call_or_recording.__set__
_RMCP_S3 = ReadMediaAndCameraPrivacySpec.expect_webcam_allowed.__set__
_RMCP_S4 = ReadMediaAndCameraPrivacySpec.expect_microphone_allowed.__set__
_RMCP_S5 = ReadMediaAndCameraPrivacySpec.expect_location_allowed.__set__


def _new_read_media_and_camera_privacy_spec(
    expect_webcam_in_use: bool | None = None,
    expect_microphone_in_use: bool | None = None,
    expect_in_active_call_or_recording: bool | None = None,
    expect_webcam_allowed: bool | None = None,
    expect_microphone_allowed: bool | None = None,
    expect_location_allowed: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadMediaAndCameraPrivacySpec,
    _s0: Any = _RMCP_S0,
    _s1: Any = _RMCP_S1,
    _s2: Any = _RMCP_S2,
    _s3: Any = _RMCP_S3,
    _s4: Any = _RMCP_S4,
    _s5: Any = _RMCP_S5,
) -> ReadMediaAndCameraPrivacySpec:
    obj = _new(_cls)
    _s0(obj, expect_webcam_in_use)
    _s1(obj, expect_microphone_in_use)
    _s2(obj, expect_in_active_call_or_recording)
    _s3(obj, expect_webcam_allowed)
    _s4(obj, expect_microphone_allowed)
    _s5(obj, expect_location_allowed)
    return obj


@dataclass(slots=True)
class ReadMediaAndCameraPrivacyOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    webcam_policy: str = "unknown"
    webcam_allowed: bool = False
    webcam_in_use: bool = False
    webcam_active_count: int = 0
    microphone_policy: str = "unknown"
    microphone_allowed: bool = False
    microphone_in_use: bool = False
    microphone_active_count: int = 0
    location_policy: str = "unknown"
    location_allowed: bool = False
    location_in_use: bool = False
    location_active_count: int = 0
    in_active_call_or_recording: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "webcam_policy": self.webcam_policy,
            "webcam_allowed": self.webcam_allowed,
            "webcam_in_use": self.webcam_in_use,
            "webcam_active_count": self.webcam_active_count,
            "microphone_policy": self.microphone_policy,
            "microphone_allowed": self.microphone_allowed,
            "microphone_in_use": self.microphone_in_use,
            "microphone_active_count": self.microphone_active_count,
            "location_policy": self.location_policy,
            "location_allowed": self.location_allowed,
            "location_in_use": self.location_in_use,
            "location_active_count": self.location_active_count,
            "in_active_call_or_recording": self.in_active_call_or_recording,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_MEDIA_PRIVACY_ALLOWED = frozenset(
    {
        "kind",
        "expect_webcam_in_use",
        "expect_microphone_in_use",
        "expect_in_active_call_or_recording",
        "expect_webcam_allowed",
        "expect_microphone_allowed",
        "expect_location_allowed",
    }
)


def parse_read_media_and_camera_privacy_spec(
    raw: dict[str, Any], *, index: int = 0
) -> ReadMediaAndCameraPrivacySpec:
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': action must be an object")
    if raw.get("kind") != "read_media_and_camera_privacy":
        raise ValueError(f"Validation failed at 'actions[{index}].kind': expected 'read_media_and_camera_privacy'")
    if len(raw) == 1:
        return _new_read_media_and_camera_privacy_spec()
    if not (raw.keys() <= _READ_MEDIA_PRIVACY_ALLOWED):
        extra = sorted(raw.keys() - _READ_MEDIA_PRIVACY_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    exp_wu: bool | None = None
    if "expect_webcam_in_use" in raw:
        exp_wu = raw["expect_webcam_in_use"]
        if exp_wu is not None and type(exp_wu) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_webcam_in_use': boolean required")

    exp_mu: bool | None = None
    if "expect_microphone_in_use" in raw:
        exp_mu = raw["expect_microphone_in_use"]
        if exp_mu is not None and type(exp_mu) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_microphone_in_use': boolean required")

    exp_call: bool | None = None
    if "expect_in_active_call_or_recording" in raw:
        exp_call = raw["expect_in_active_call_or_recording"]
        if exp_call is not None and type(exp_call) is not bool:
            raise ValueError(
                f"Validation failed at 'actions[{index}].expect_in_active_call_or_recording': boolean required"
            )

    exp_wa: bool | None = None
    if "expect_webcam_allowed" in raw:
        exp_wa = raw["expect_webcam_allowed"]
        if exp_wa is not None and type(exp_wa) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_webcam_allowed': boolean required")

    exp_ma: bool | None = None
    if "expect_microphone_allowed" in raw:
        exp_ma = raw["expect_microphone_allowed"]
        if exp_ma is not None and type(exp_ma) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_microphone_allowed': boolean required")

    exp_la: bool | None = None
    if "expect_location_allowed" in raw:
        exp_la = raw["expect_location_allowed"]
        if exp_la is not None and type(exp_la) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].expect_location_allowed': boolean required")

    return _new_read_media_and_camera_privacy_spec(exp_wu, exp_mu, exp_call, exp_wa, exp_ma, exp_la)


def _default_native_media_and_camera_privacy() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_media_and_camera_privacy

        return read_win32_media_and_camera_privacy()
    except Exception:
        return None


async def execute_read_media_and_camera_privacy(
    spec: ReadMediaAndCameraPrivacySpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_privacy_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadMediaAndCameraPrivacyOutcome:
    """Zero-screenshot, zero-PII Windows camera/mic/location privacy & live active-use sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadMediaAndCameraPrivacyOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_media_and_camera_privacy: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0)
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadMediaAndCameraPrivacyOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_media_and_camera_privacy blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_privacy_fn if native_privacy_fn is not None else _default_native_media_and_camera_privacy
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadMediaAndCameraPrivacyOutcome(
            ok=False,
            status="unavailable",
            error_code="media_camera_privacy_unavailable",
            reason=f"read_media_and_camera_privacy: Windows ConsentStore unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    cam_pol = str(raw.get("webcam_policy") or "unknown")
    cam_ok = bool(raw.get("webcam_allowed", False))
    cam_use = bool(raw.get("webcam_in_use", False))
    cam_cnt = max(0, int(raw.get("webcam_active_count") or 0))
    mic_pol = str(raw.get("microphone_policy") or "unknown")
    mic_ok = bool(raw.get("microphone_allowed", False))
    mic_use = bool(raw.get("microphone_in_use", False))
    mic_cnt = max(0, int(raw.get("microphone_active_count") or 0))
    loc_pol = str(raw.get("location_policy") or "unknown")
    loc_ok = bool(raw.get("location_allowed", False))
    loc_use = bool(raw.get("location_in_use", False))
    loc_cnt = max(0, int(raw.get("location_active_count") or 0))
    in_call = bool(raw.get("in_active_call_or_recording", cam_use or mic_use))
    elapsed = _ms()

    common: dict[str, Any] = {
        "webcam_policy": cam_pol,
        "webcam_allowed": cam_ok,
        "webcam_in_use": cam_use,
        "webcam_active_count": cam_cnt,
        "microphone_policy": mic_pol,
        "microphone_allowed": mic_ok,
        "microphone_in_use": mic_use,
        "microphone_active_count": mic_cnt,
        "location_policy": loc_pol,
        "location_allowed": loc_ok,
        "location_in_use": loc_use,
        "location_active_count": loc_cnt,
        "in_active_call_or_recording": in_call,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_webcam_in_use, cam_use, "webcam_in_use", "webcam_in_use_mismatch"),
        (spec.expect_microphone_in_use, mic_use, "microphone_in_use", "microphone_in_use_mismatch"),
        (spec.expect_in_active_call_or_recording, in_call, "in_active_call_or_recording", "active_call_or_recording_mismatch"),
        (spec.expect_webcam_allowed, cam_ok, "webcam_allowed", "webcam_policy_mismatch"),
        (spec.expect_microphone_allowed, mic_ok, "microphone_allowed", "microphone_policy_mismatch"),
        (spec.expect_location_allowed, loc_ok, "location_allowed", "location_policy_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadMediaAndCameraPrivacyOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_media_and_camera_privacy expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    return ReadMediaAndCameraPrivacyOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_media_and_camera_privacy: webcam={cam_pol}(in_use={cam_use}), "
            f"mic={mic_pol}(in_use={mic_use}), location={loc_pol}(in_use={loc_use}), "
            f"in_call_or_rec={in_call} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 68th Zero-Coordinate Primitive: `read_sleep_and_display_timeouts` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_SLEEP_TIMEOUTS_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_system_never_sleeps",
        "expect_display_never_off",
        "expect_safe_for_unattended",
        "expect_screensaver_inactive",
        "min_active_sleep_sec",
        "min_active_display_off_sec",
    }
)


@dataclass(frozen=True, slots=True)
class ReadSleepAndDisplayTimeoutsSpec:
    expect_system_never_sleeps: bool | None = None
    expect_display_never_off: bool | None = None
    expect_safe_for_unattended: bool | None = None
    expect_screensaver_inactive: bool | None = None
    min_active_sleep_sec: int | None = None
    min_active_display_off_sec: int | None = None


_RSDT_S0 = ReadSleepAndDisplayTimeoutsSpec.expect_system_never_sleeps.__set__
_RSDT_S1 = ReadSleepAndDisplayTimeoutsSpec.expect_display_never_off.__set__
_RSDT_S2 = ReadSleepAndDisplayTimeoutsSpec.expect_safe_for_unattended.__set__
_RSDT_S3 = ReadSleepAndDisplayTimeoutsSpec.expect_screensaver_inactive.__set__
_RSDT_S4 = ReadSleepAndDisplayTimeoutsSpec.min_active_sleep_sec.__set__
_RSDT_S5 = ReadSleepAndDisplayTimeoutsSpec.min_active_display_off_sec.__set__


def _new_read_sleep_and_display_timeouts_spec(
    expect_system_never_sleeps: bool | None = None,
    expect_display_never_off: bool | None = None,
    expect_safe_for_unattended: bool | None = None,
    expect_screensaver_inactive: bool | None = None,
    min_active_sleep_sec: int | None = None,
    min_active_display_off_sec: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadSleepAndDisplayTimeoutsSpec,
    _s0: Any = _RSDT_S0,
    _s1: Any = _RSDT_S1,
    _s2: Any = _RSDT_S2,
    _s3: Any = _RSDT_S3,
    _s4: Any = _RSDT_S4,
    _s5: Any = _RSDT_S5,
) -> ReadSleepAndDisplayTimeoutsSpec:
    obj = _new(_cls)
    _s0(obj, expect_system_never_sleeps)
    _s1(obj, expect_display_never_off)
    _s2(obj, expect_safe_for_unattended)
    _s3(obj, expect_screensaver_inactive)
    _s4(obj, min_active_sleep_sec)
    _s5(obj, min_active_display_off_sec)
    return obj


@dataclass(slots=True)
class ReadSleepAndDisplayTimeoutsOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    on_ac_power: bool | None = None
    display_off_ac_sec: int | None = None
    display_off_dc_sec: int | None = None
    active_display_off_sec: int | None = None
    sleep_ac_sec: int | None = None
    sleep_dc_sec: int | None = None
    active_sleep_sec: int | None = None
    hibernate_ac_sec: int | None = None
    hibernate_dc_sec: int | None = None
    active_hibernate_sec: int | None = None
    wake_timers_ac: str = "unknown"
    wake_timers_dc: str = "unknown"
    lid_close_ac_action: str = "unknown"
    lid_close_dc_action: str = "unknown"
    hibernation_supported: bool = False
    suspend_supported: bool = False
    screensaver_active: bool = False
    screensaver_timeout_sec: int = 0
    screensaver_locks_session: bool = False
    display_never_turns_off: bool = False
    system_never_sleeps: bool = False
    safe_for_unattended_run: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "on_ac_power": self.on_ac_power,
            "display_off_ac_sec": self.display_off_ac_sec,
            "display_off_dc_sec": self.display_off_dc_sec,
            "active_display_off_sec": self.active_display_off_sec,
            "sleep_ac_sec": self.sleep_ac_sec,
            "sleep_dc_sec": self.sleep_dc_sec,
            "active_sleep_sec": self.active_sleep_sec,
            "hibernate_ac_sec": self.hibernate_ac_sec,
            "hibernate_dc_sec": self.hibernate_dc_sec,
            "active_hibernate_sec": self.active_hibernate_sec,
            "wake_timers_ac": self.wake_timers_ac,
            "wake_timers_dc": self.wake_timers_dc,
            "lid_close_ac_action": self.lid_close_ac_action,
            "lid_close_dc_action": self.lid_close_dc_action,
            "hibernation_supported": self.hibernation_supported,
            "suspend_supported": self.suspend_supported,
            "screensaver_active": self.screensaver_active,
            "screensaver_timeout_sec": self.screensaver_timeout_sec,
            "screensaver_locks_session": self.screensaver_locks_session,
            "display_never_turns_off": self.display_never_turns_off,
            "system_never_sleeps": self.system_never_sleeps,
            "safe_for_unattended_run": self.safe_for_unattended_run,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_sleep_and_display_timeouts_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadSleepAndDisplayTimeoutsSpec:
    """Validates a `kind: 'read_sleep_and_display_timeouts'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_sleep_and_display_timeouts action must be an object")
    kv = raw.get("kind")
    if (type(kv) is not str and not isinstance(kv, str)) or (
        kv != "read_sleep_and_display_timeouts" and kv.strip().lower() != "read_sleep_and_display_timeouts"
    ):
        raise ValueError("action kind must be 'read_sleep_and_display_timeouts'")
    if len(raw) == 1:
        return _new_read_sleep_and_display_timeouts_spec()
    if not (raw.keys() <= _READ_SLEEP_TIMEOUTS_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_SLEEP_TIMEOUTS_ALLOWED_FIELDS)
        raise ValueError(f"read_sleep_and_display_timeouts has unsupported fields: {', '.join(unknown)}")

    exp_ns: bool | None = None
    if "expect_system_never_sleeps" in raw:
        exp_ns = raw["expect_system_never_sleeps"]
        if exp_ns is not None and type(exp_ns) is not bool:
            raise ValueError("read_sleep_and_display_timeouts.expect_system_never_sleeps must be a boolean")

    exp_do: bool | None = None
    if "expect_display_never_off" in raw:
        exp_do = raw["expect_display_never_off"]
        if exp_do is not None and type(exp_do) is not bool:
            raise ValueError("read_sleep_and_display_timeouts.expect_display_never_off must be a boolean")

    exp_su: bool | None = None
    if "expect_safe_for_unattended" in raw:
        exp_su = raw["expect_safe_for_unattended"]
        if exp_su is not None and type(exp_su) is not bool:
            raise ValueError("read_sleep_and_display_timeouts.expect_safe_for_unattended must be a boolean")

    exp_ss: bool | None = None
    if "expect_screensaver_inactive" in raw:
        exp_ss = raw["expect_screensaver_inactive"]
        if exp_ss is not None and type(exp_ss) is not bool:
            raise ValueError("read_sleep_and_display_timeouts.expect_screensaver_inactive must be a boolean")

    min_slp: int | None = None
    if "min_active_sleep_sec" in raw:
        v = raw["min_active_sleep_sec"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 604800:
                raise ValueError("read_sleep_and_display_timeouts.min_active_sleep_sec must be an integer in [0, 604800]")
            min_slp = v if type(v) is int else int(v)

    min_disp: int | None = None
    if "min_active_display_off_sec" in raw:
        v = raw["min_active_display_off_sec"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 604800:
                raise ValueError("read_sleep_and_display_timeouts.min_active_display_off_sec must be an integer in [0, 604800]")
            min_disp = v if type(v) is int else int(v)

    return _new_read_sleep_and_display_timeouts_spec(exp_ns, exp_do, exp_su, exp_ss, min_slp, min_disp)


def _default_native_sleep_and_display_timeouts() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_sleep_and_display_timeouts

        return read_win32_sleep_and_display_timeouts()
    except Exception:
        return None


async def execute_read_sleep_and_display_timeouts(
    spec: ReadSleepAndDisplayTimeoutsSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_sleep_timeouts_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadSleepAndDisplayTimeoutsOutcome:
    """Executes `kind: 'read_sleep_and_display_timeouts'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadSleepAndDisplayTimeoutsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_sleep_and_display_timeouts",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadSleepAndDisplayTimeoutsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_sleep_and_display_timeouts blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_sleep_timeouts_fn
        if native_sleep_timeouts_fn is not None
        else _default_native_sleep_and_display_timeouts
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadSleepAndDisplayTimeoutsOutcome(
            ok=False,
            status="unavailable",
            error_code="sleep_display_timeouts_unavailable",
            reason=f"read_sleep_and_display_timeouts: Windows power scheme unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    def _opt_int_field(k: str) -> int | None:
        v = raw.get(k)
        if isinstance(v, bool) or not isinstance(v, int):
            return None
        return v

    on_ac = raw.get("on_ac_power") if isinstance(raw.get("on_ac_power"), bool) else None
    vid_ac = _opt_int_field("display_off_ac_sec")
    vid_dc = _opt_int_field("display_off_dc_sec")
    act_vid = _opt_int_field("active_display_off_sec")
    slp_ac = _opt_int_field("sleep_ac_sec")
    slp_dc = _opt_int_field("sleep_dc_sec")
    act_slp = _opt_int_field("active_sleep_sec")
    hib_ac = _opt_int_field("hibernate_ac_sec")
    hib_dc = _opt_int_field("hibernate_dc_sec")
    act_hib = _opt_int_field("active_hibernate_sec")
    wak_ac = str(raw.get("wake_timers_ac") or "unknown")
    wak_dc = str(raw.get("wake_timers_dc") or "unknown")
    lid_ac = str(raw.get("lid_close_ac_action") or "unknown")
    lid_dc = str(raw.get("lid_close_dc_action") or "unknown")
    hib_sup = bool(raw.get("hibernation_supported", False))
    sus_sup = bool(raw.get("suspend_supported", False))
    ss_act = bool(raw.get("screensaver_active", False))
    ss_to = max(0, int(raw.get("screensaver_timeout_sec") or 0))
    ss_lock = bool(raw.get("screensaver_locks_session", False))
    disp_never = bool(raw.get("display_never_turns_off", act_vid == 0))
    sys_never = bool(raw.get("system_never_sleeps", act_slp == 0))
    safe_run = bool(
        raw.get(
            "safe_for_unattended_run",
            (on_ac is True)
            and (act_slp == 0 or (act_slp is not None and act_slp >= 3600))
            and (not (ss_act and ss_lock)),
        )
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "on_ac_power": on_ac,
        "display_off_ac_sec": vid_ac,
        "display_off_dc_sec": vid_dc,
        "active_display_off_sec": act_vid,
        "sleep_ac_sec": slp_ac,
        "sleep_dc_sec": slp_dc,
        "active_sleep_sec": act_slp,
        "hibernate_ac_sec": hib_ac,
        "hibernate_dc_sec": hib_dc,
        "active_hibernate_sec": act_hib,
        "wake_timers_ac": wak_ac,
        "wake_timers_dc": wak_dc,
        "lid_close_ac_action": lid_ac,
        "lid_close_dc_action": lid_dc,
        "hibernation_supported": hib_sup,
        "suspend_supported": sus_sup,
        "screensaver_active": ss_act,
        "screensaver_timeout_sec": ss_to,
        "screensaver_locks_session": ss_lock,
        "display_never_turns_off": disp_never,
        "system_never_sleeps": sys_never,
        "safe_for_unattended_run": safe_run,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_system_never_sleeps, sys_never, "system_never_sleeps", "system_sleep_timeout_mismatch"),
        (spec.expect_display_never_off, disp_never, "display_never_turns_off", "display_off_timeout_mismatch"),
        (spec.expect_safe_for_unattended, safe_run, "safe_for_unattended_run", "unattended_safety_mismatch"),
        (spec.expect_screensaver_inactive, not ss_act, "screensaver_inactive", "screensaver_active_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadSleepAndDisplayTimeoutsOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_sleep_and_display_timeouts expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.min_active_sleep_sec is not None:
        if act_slp is None or (act_slp != 0 and act_slp < spec.min_active_sleep_sec):
            return ReadSleepAndDisplayTimeoutsOutcome(
                ok=False,
                status="assertion_failed",
                error_code="active_sleep_below_min",
                reason=(
                    f"read_sleep_and_display_timeouts expected active_sleep_sec == 0 or >= {spec.min_active_sleep_sec}, "
                    f"got {act_slp!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.min_active_display_off_sec is not None:
        if act_vid is None or (act_vid != 0 and act_vid < spec.min_active_display_off_sec):
            return ReadSleepAndDisplayTimeoutsOutcome(
                ok=False,
                status="assertion_failed",
                error_code="active_display_off_below_min",
                reason=(
                    f"read_sleep_and_display_timeouts expected active_display_off_sec == 0 or >= {spec.min_active_display_off_sec}, "
                    f"got {act_vid!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadSleepAndDisplayTimeoutsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_sleep_and_display_timeouts: ac={on_ac}, display_off={act_vid}s, sleep={act_slp}s, "
            f"hibernate={act_hib}s, screensaver={ss_act}, safe_unattended={safe_run} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 69th Zero-Coordinate Primitive: `read_gpu_and_graphics_adapters` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_GPU_ADAPTERS_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "include_software",
        "expect_hardware_gpu",
        "expect_dxgi_capture_ready",
        "expect_not_warp_only",
        "expect_vendor",
        "min_vram_gb",
        "min_attached_outputs",
    }
)

_VALID_GPU_VENDORS = frozenset(
    {
        "",
        "nvidia",
        "amd",
        "intel",
        "microsoft_warp",
        "qualcomm",
        "vmware",
        "parallels",
        "virtio_qemu",
        "other",
    }
)


@dataclass(frozen=True, slots=True)
class ReadGpuAndGraphicsAdaptersSpec:
    include_software: bool = True
    expect_hardware_gpu: bool | None = None
    expect_dxgi_capture_ready: bool | None = None
    expect_not_warp_only: bool | None = None
    expect_vendor: str = ""
    min_vram_gb: float | None = None
    min_attached_outputs: int | None = None


_RGGA_S0 = ReadGpuAndGraphicsAdaptersSpec.include_software.__set__
_RGGA_S1 = ReadGpuAndGraphicsAdaptersSpec.expect_hardware_gpu.__set__
_RGGA_S2 = ReadGpuAndGraphicsAdaptersSpec.expect_dxgi_capture_ready.__set__
_RGGA_S3 = ReadGpuAndGraphicsAdaptersSpec.expect_not_warp_only.__set__
_RGGA_S4 = ReadGpuAndGraphicsAdaptersSpec.expect_vendor.__set__
_RGGA_S5 = ReadGpuAndGraphicsAdaptersSpec.min_vram_gb.__set__
_RGGA_S6 = ReadGpuAndGraphicsAdaptersSpec.min_attached_outputs.__set__


def _new_read_gpu_and_graphics_adapters_spec(
    include_software: bool = True,
    expect_hardware_gpu: bool | None = None,
    expect_dxgi_capture_ready: bool | None = None,
    expect_not_warp_only: bool | None = None,
    expect_vendor: str = "",
    min_vram_gb: float | None = None,
    min_attached_outputs: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadGpuAndGraphicsAdaptersSpec,
    _s0: Any = _RGGA_S0,
    _s1: Any = _RGGA_S1,
    _s2: Any = _RGGA_S2,
    _s3: Any = _RGGA_S3,
    _s4: Any = _RGGA_S4,
    _s5: Any = _RGGA_S5,
    _s6: Any = _RGGA_S6,
) -> ReadGpuAndGraphicsAdaptersSpec:
    obj = _new(_cls)
    _s0(obj, include_software)
    _s1(obj, expect_hardware_gpu)
    _s2(obj, expect_dxgi_capture_ready)
    _s3(obj, expect_not_warp_only)
    _s4(obj, expect_vendor)
    _s5(obj, min_vram_gb)
    _s6(obj, min_attached_outputs)
    return obj


@dataclass(slots=True)
class ReadGpuAndGraphicsAdaptersOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    adapter_count: int = 0
    hardware_gpu_count: int = 0
    software_adapter_count: int = 0
    hardware_gpu_present: bool = False
    software_warp_only: bool = False
    dxgi_capture_ready: bool = False
    total_attached_outputs: int = 0
    primary_gpu_name: str = ""
    primary_gpu_vendor: str = "unknown"
    primary_gpu_vram_mb: float = 0.0
    primary_gpu_vram_gb: float = 0.0
    total_dedicated_vram_gb: float = 0.0
    adapters: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "adapter_count": self.adapter_count,
            "hardware_gpu_count": self.hardware_gpu_count,
            "software_adapter_count": self.software_adapter_count,
            "hardware_gpu_present": self.hardware_gpu_present,
            "software_warp_only": self.software_warp_only,
            "dxgi_capture_ready": self.dxgi_capture_ready,
            "total_attached_outputs": self.total_attached_outputs,
            "primary_gpu_name": self.primary_gpu_name,
            "primary_gpu_vendor": self.primary_gpu_vendor,
            "primary_gpu_vram_mb": self.primary_gpu_vram_mb,
            "primary_gpu_vram_gb": self.primary_gpu_vram_gb,
            "total_dedicated_vram_gb": self.total_dedicated_vram_gb,
            "adapters": self.adapters,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_gpu_and_graphics_adapters_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadGpuAndGraphicsAdaptersSpec:
    """Validates a `kind: 'read_gpu_and_graphics_adapters'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_gpu_and_graphics_adapters action must be an object")
    kv = raw.get("kind")
    if (type(kv) is not str and not isinstance(kv, str)) or (
        kv != "read_gpu_and_graphics_adapters" and kv.strip().lower() != "read_gpu_and_graphics_adapters"
    ):
        raise ValueError("action kind must be 'read_gpu_and_graphics_adapters'")
    if len(raw) == 1:
        return _new_read_gpu_and_graphics_adapters_spec()
    if not (raw.keys() <= _READ_GPU_ADAPTERS_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_GPU_ADAPTERS_ALLOWED_FIELDS)
        raise ValueError(f"read_gpu_and_graphics_adapters has unsupported fields: {', '.join(unknown)}")

    inc_sw = True
    if "include_software" in raw:
        inc_sw = raw["include_software"]
        if type(inc_sw) is not bool:
            raise ValueError("read_gpu_and_graphics_adapters.include_software must be a boolean")

    exp_hw: bool | None = None
    if "expect_hardware_gpu" in raw:
        exp_hw = raw["expect_hardware_gpu"]
        if exp_hw is not None and type(exp_hw) is not bool:
            raise ValueError("read_gpu_and_graphics_adapters.expect_hardware_gpu must be a boolean")

    exp_dxgi: bool | None = None
    if "expect_dxgi_capture_ready" in raw:
        exp_dxgi = raw["expect_dxgi_capture_ready"]
        if exp_dxgi is not None and type(exp_dxgi) is not bool:
            raise ValueError("read_gpu_and_graphics_adapters.expect_dxgi_capture_ready must be a boolean")

    exp_nw: bool | None = None
    if "expect_not_warp_only" in raw:
        exp_nw = raw["expect_not_warp_only"]
        if exp_nw is not None and type(exp_nw) is not bool:
            raise ValueError("read_gpu_and_graphics_adapters.expect_not_warp_only must be a boolean")

    exp_vendor = ""
    if "expect_vendor" in raw:
        v = raw["expect_vendor"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_gpu_and_graphics_adapters.expect_vendor must be a string")
            exp_vendor = v if v in _VALID_GPU_VENDORS else v.strip().lower()
            if exp_vendor not in _VALID_GPU_VENDORS:
                raise ValueError(
                    f"read_gpu_and_graphics_adapters.expect_vendor must be one of {sorted(x for x in _VALID_GPU_VENDORS if x)}"
                )

    min_vram: float | None = None
    if "min_vram_gb" in raw:
        v = raw["min_vram_gb"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError("read_gpu_and_graphics_adapters.min_vram_gb must be a number in [0, 2048]")
            else:
                fv = float(v)
            if fv < 0.0 or fv > 2048.0:
                raise ValueError("read_gpu_and_graphics_adapters.min_vram_gb must be a number in [0, 2048]")
            min_vram = fv

    min_out: int | None = None
    if "min_attached_outputs" in raw:
        v = raw["min_attached_outputs"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 32:
                raise ValueError("read_gpu_and_graphics_adapters.min_attached_outputs must be an integer in [0, 32]")
            min_out = v if type(v) is int else int(v)

    return _new_read_gpu_and_graphics_adapters_spec(inc_sw, exp_hw, exp_dxgi, exp_nw, exp_vendor, min_vram, min_out)


def _default_native_gpu_and_graphics_adapters(include_software: bool = True) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_gpu_and_graphics_adapters

        return read_win32_gpu_and_graphics_adapters(include_software=include_software)
    except Exception:
        return None


async def execute_read_gpu_and_graphics_adapters(
    spec: ReadGpuAndGraphicsAdaptersSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_gpu_adapters_fn: Callable[[bool], dict[str, Any] | None] | None = None,
) -> ReadGpuAndGraphicsAdaptersOutcome:
    """Executes `kind: 'read_gpu_and_graphics_adapters'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadGpuAndGraphicsAdaptersOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_gpu_and_graphics_adapters",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadGpuAndGraphicsAdaptersOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_gpu_and_graphics_adapters blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_gpu_adapters_fn
        if native_gpu_adapters_fn is not None
        else _default_native_gpu_and_graphics_adapters
    )
    raw = await asyncio.to_thread(reader, spec.include_software)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadGpuAndGraphicsAdaptersOutcome(
            ok=False,
            status="unavailable",
            error_code="gpu_adapters_unavailable",
            reason=f"read_gpu_and_graphics_adapters: DXGI factory unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    adapters = list(raw.get("adapters") or [])
    adp_cnt = max(0, int(raw.get("adapter_count") or len(adapters)))
    hw_cnt = max(0, int(raw.get("hardware_gpu_count") or 0))
    sw_cnt = max(0, int(raw.get("software_adapter_count") or 0))
    hw_present = bool(raw.get("hardware_gpu_present", hw_cnt > 0))
    warp_only = bool(raw.get("software_warp_only", hw_cnt == 0 and sw_cnt > 0))
    dxgi_ready = bool(raw.get("dxgi_capture_ready", False))
    tot_outs = max(0, int(raw.get("total_attached_outputs") or 0))
    pri_name = str(raw.get("primary_gpu_name") or "")[:120]
    pri_vendor = str(raw.get("primary_gpu_vendor") or "unknown").lower()
    pri_vram_mb = float(raw.get("primary_gpu_vram_mb") or 0.0)
    pri_vram_gb = float(raw.get("primary_gpu_vram_gb") or 0.0)
    tot_vram_gb = float(raw.get("total_dedicated_vram_gb") or 0.0)
    elapsed = _ms()

    common: dict[str, Any] = {
        "adapter_count": adp_cnt,
        "hardware_gpu_count": hw_cnt,
        "software_adapter_count": sw_cnt,
        "hardware_gpu_present": hw_present,
        "software_warp_only": warp_only,
        "dxgi_capture_ready": dxgi_ready,
        "total_attached_outputs": tot_outs,
        "primary_gpu_name": pri_name,
        "primary_gpu_vendor": pri_vendor,
        "primary_gpu_vram_mb": pri_vram_mb,
        "primary_gpu_vram_gb": pri_vram_gb,
        "total_dedicated_vram_gb": tot_vram_gb,
        "adapters": adapters,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_hardware_gpu, hw_present, "hardware_gpu_present", "hardware_gpu_mismatch"),
        (spec.expect_dxgi_capture_ready, dxgi_ready, "dxgi_capture_ready", "dxgi_capture_readiness_mismatch"),
        (spec.expect_not_warp_only, not warp_only, "not_warp_only", "software_warp_only_detected"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadGpuAndGraphicsAdaptersOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_gpu_and_graphics_adapters expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_vendor and pri_vendor != spec.expect_vendor:
        return ReadGpuAndGraphicsAdaptersOutcome(
            ok=False,
            status="assertion_failed",
            error_code="gpu_vendor_mismatch",
            reason=(
                f"read_gpu_and_graphics_adapters expected primary_gpu_vendor={spec.expect_vendor!r}, "
                f"got {pri_vendor!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.min_vram_gb is not None and pri_vram_gb < spec.min_vram_gb:
        return ReadGpuAndGraphicsAdaptersOutcome(
            ok=False,
            status="assertion_failed",
            error_code="gpu_vram_below_min",
            reason=(
                f"read_gpu_and_graphics_adapters expected primary_gpu_vram_gb >= {spec.min_vram_gb}, "
                f"got {pri_vram_gb} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.min_attached_outputs is not None and tot_outs < spec.min_attached_outputs:
        return ReadGpuAndGraphicsAdaptersOutcome(
            ok=False,
            status="assertion_failed",
            error_code="gpu_outputs_below_min",
            reason=(
                f"read_gpu_and_graphics_adapters expected total_attached_outputs >= {spec.min_attached_outputs}, "
                f"got {tot_outs} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadGpuAndGraphicsAdaptersOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_gpu_and_graphics_adapters: primary={pri_name or 'none'} ({pri_vendor}, {pri_vram_gb} GiB), "
            f"hw_gpus={hw_cnt}, outputs={tot_outs}, dxgi_ready={dxgi_ready} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 70th Zero-Coordinate Primitive Milestone: `read_security_and_defender_posture` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_SEC_POSTURE_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_uac_enabled",
        "expect_not_elevated",
        "expect_firewall_all_enabled",
        "expect_defender_realtime",
        "expect_tamper_protection",
        "expect_smart_app_control_state",
        "expect_rdp_enabled",
    }
)
_VALID_SAC_EXPECT = frozenset({"", "enforced", "evaluation", "off"})


@dataclass(frozen=True, slots=True)
class ReadSecurityAndDefenderPostureSpec:
    expect_uac_enabled: bool | None = None
    expect_not_elevated: bool | None = None
    expect_firewall_all_enabled: bool | None = None
    expect_defender_realtime: bool | None = None
    expect_tamper_protection: bool | None = None
    expect_smart_app_control_state: str = ""
    expect_rdp_enabled: bool | None = None


_RSDP_S0 = ReadSecurityAndDefenderPostureSpec.expect_uac_enabled.__set__
_RSDP_S1 = ReadSecurityAndDefenderPostureSpec.expect_not_elevated.__set__
_RSDP_S2 = ReadSecurityAndDefenderPostureSpec.expect_firewall_all_enabled.__set__
_RSDP_S3 = ReadSecurityAndDefenderPostureSpec.expect_defender_realtime.__set__
_RSDP_S4 = ReadSecurityAndDefenderPostureSpec.expect_tamper_protection.__set__
_RSDP_S5 = ReadSecurityAndDefenderPostureSpec.expect_smart_app_control_state.__set__
_RSDP_S6 = ReadSecurityAndDefenderPostureSpec.expect_rdp_enabled.__set__


def _new_read_security_and_defender_posture_spec(
    expect_uac_enabled: bool | None = None,
    expect_not_elevated: bool | None = None,
    expect_firewall_all_enabled: bool | None = None,
    expect_defender_realtime: bool | None = None,
    expect_tamper_protection: bool | None = None,
    expect_smart_app_control_state: str = "",
    expect_rdp_enabled: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadSecurityAndDefenderPostureSpec,
    _s0: Any = _RSDP_S0,
    _s1: Any = _RSDP_S1,
    _s2: Any = _RSDP_S2,
    _s3: Any = _RSDP_S3,
    _s4: Any = _RSDP_S4,
    _s5: Any = _RSDP_S5,
    _s6: Any = _RSDP_S6,
) -> ReadSecurityAndDefenderPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_uac_enabled)
    _s1(obj, expect_not_elevated)
    _s2(obj, expect_firewall_all_enabled)
    _s3(obj, expect_defender_realtime)
    _s4(obj, expect_tamper_protection)
    _s5(obj, expect_smart_app_control_state)
    _s6(obj, expect_rdp_enabled)
    return obj


@dataclass(slots=True)
class ReadSecurityAndDefenderPostureOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    uac_enabled: bool = False
    uac_secure_desktop_prompts: bool = False
    uac_consent_level: str = "unknown"
    current_process_elevated: bool = False
    uipi_admin_windows_isolated: bool = False
    firewall_domain_enabled: bool = False
    firewall_private_enabled: bool = False
    firewall_public_enabled: bool = False
    firewall_all_profiles_enabled: bool = False
    defender_realtime_enabled: bool = False
    defender_tamper_protection_enabled: bool = False
    smart_app_control_state: str = "unknown"
    rdp_server_enabled: bool = False
    developer_mode_enabled: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "uac_enabled": self.uac_enabled,
            "uac_secure_desktop_prompts": self.uac_secure_desktop_prompts,
            "uac_consent_level": self.uac_consent_level,
            "current_process_elevated": self.current_process_elevated,
            "uipi_admin_windows_isolated": self.uipi_admin_windows_isolated,
            "firewall_domain_enabled": self.firewall_domain_enabled,
            "firewall_private_enabled": self.firewall_private_enabled,
            "firewall_public_enabled": self.firewall_public_enabled,
            "firewall_all_profiles_enabled": self.firewall_all_profiles_enabled,
            "defender_realtime_enabled": self.defender_realtime_enabled,
            "defender_tamper_protection_enabled": self.defender_tamper_protection_enabled,
            "smart_app_control_state": self.smart_app_control_state,
            "rdp_server_enabled": self.rdp_server_enabled,
            "developer_mode_enabled": self.developer_mode_enabled,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_security_and_defender_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadSecurityAndDefenderPostureSpec:
    """Validates a `kind: 'read_security_and_defender_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_security_and_defender_posture action must be an object")
    kv = raw.get("kind")
    if (type(kv) is not str and not isinstance(kv, str)) or (
        kv != "read_security_and_defender_posture" and kv.strip().lower() != "read_security_and_defender_posture"
    ):
        raise ValueError("action kind must be 'read_security_and_defender_posture'")
    if len(raw) == 1:
        return _new_read_security_and_defender_posture_spec()
    if not (raw.keys() <= _READ_SEC_POSTURE_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_SEC_POSTURE_ALLOWED_FIELDS)
        raise ValueError(f"read_security_and_defender_posture has unsupported fields: {', '.join(unknown)}")

    exp_uac: bool | None = None
    if "expect_uac_enabled" in raw:
        exp_uac = raw["expect_uac_enabled"]
        if exp_uac is not None and type(exp_uac) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_uac_enabled must be a boolean")

    exp_ne: bool | None = None
    if "expect_not_elevated" in raw:
        exp_ne = raw["expect_not_elevated"]
        if exp_ne is not None and type(exp_ne) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_not_elevated must be a boolean")

    exp_fw: bool | None = None
    if "expect_firewall_all_enabled" in raw:
        exp_fw = raw["expect_firewall_all_enabled"]
        if exp_fw is not None and type(exp_fw) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_firewall_all_enabled must be a boolean")

    exp_dr: bool | None = None
    if "expect_defender_realtime" in raw:
        exp_dr = raw["expect_defender_realtime"]
        if exp_dr is not None and type(exp_dr) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_defender_realtime must be a boolean")

    exp_tp: bool | None = None
    if "expect_tamper_protection" in raw:
        exp_tp = raw["expect_tamper_protection"]
        if exp_tp is not None and type(exp_tp) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_tamper_protection must be a boolean")

    sac_s = ""
    if "expect_smart_app_control_state" in raw:
        v = raw["expect_smart_app_control_state"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_security_and_defender_posture.expect_smart_app_control_state must be a string")
            sac_s = v if v in _VALID_SAC_EXPECT else v.strip().lower()
            if sac_s not in _VALID_SAC_EXPECT:
                raise ValueError(
                    "read_security_and_defender_posture.expect_smart_app_control_state must be one of ['enforced', 'evaluation', 'off']"
                )

    exp_rdp: bool | None = None
    if "expect_rdp_enabled" in raw:
        exp_rdp = raw["expect_rdp_enabled"]
        if exp_rdp is not None and type(exp_rdp) is not bool:
            raise ValueError("read_security_and_defender_posture.expect_rdp_enabled must be a boolean")

    return _new_read_security_and_defender_posture_spec(exp_uac, exp_ne, exp_fw, exp_dr, exp_tp, sac_s, exp_rdp)


def _default_native_security_and_defender_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_security_and_defender_posture

        return read_win32_security_and_defender_posture()
    except Exception:
        return None


async def execute_read_security_and_defender_posture(
    spec: ReadSecurityAndDefenderPostureSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_security_posture_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadSecurityAndDefenderPostureOutcome:
    """Executes `kind: 'read_security_and_defender_posture'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadSecurityAndDefenderPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_security_and_defender_posture",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadSecurityAndDefenderPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_security_and_defender_posture blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_security_posture_fn
        if native_security_posture_fn is not None
        else _default_native_security_and_defender_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadSecurityAndDefenderPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="security_posture_unavailable",
            reason=f"read_security_and_defender_posture: Windows security posture unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    uac_en = bool(raw.get("uac_enabled", False))
    uac_sd = bool(raw.get("uac_secure_desktop_prompts", False))
    uac_lvl = str(raw.get("uac_consent_level") or "unknown")
    elev = bool(raw.get("current_process_elevated", False))
    uipi = bool(raw.get("uipi_admin_windows_isolated", uac_en and not elev))
    fw_dom = bool(raw.get("firewall_domain_enabled", False))
    fw_prv = bool(raw.get("firewall_private_enabled", False))
    fw_pub = bool(raw.get("firewall_public_enabled", False))
    fw_all = bool(raw.get("firewall_all_profiles_enabled", fw_dom and fw_prv and fw_pub))
    def_rt = bool(raw.get("defender_realtime_enabled", False))
    def_tp = bool(raw.get("defender_tamper_protection_enabled", False))
    sac_st = str(raw.get("smart_app_control_state") or "unknown").lower()
    rdp_en = bool(raw.get("rdp_server_enabled", False))
    dev_en = bool(raw.get("developer_mode_enabled", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "uac_enabled": uac_en,
        "uac_secure_desktop_prompts": uac_sd,
        "uac_consent_level": uac_lvl,
        "current_process_elevated": elev,
        "uipi_admin_windows_isolated": uipi,
        "firewall_domain_enabled": fw_dom,
        "firewall_private_enabled": fw_prv,
        "firewall_public_enabled": fw_pub,
        "firewall_all_profiles_enabled": fw_all,
        "defender_realtime_enabled": def_rt,
        "defender_tamper_protection_enabled": def_tp,
        "smart_app_control_state": sac_st,
        "rdp_server_enabled": rdp_en,
        "developer_mode_enabled": dev_en,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_uac_enabled, uac_en, "uac_enabled", "uac_enabled_mismatch"),
        (spec.expect_not_elevated, not elev, "not_elevated", "process_elevation_mismatch"),
        (spec.expect_firewall_all_enabled, fw_all, "firewall_all_profiles_enabled", "firewall_posture_mismatch"),
        (spec.expect_defender_realtime, def_rt, "defender_realtime_enabled", "defender_realtime_mismatch"),
        (spec.expect_tamper_protection, def_tp, "defender_tamper_protection_enabled", "tamper_protection_mismatch"),
        (spec.expect_rdp_enabled, rdp_en, "rdp_server_enabled", "rdp_posture_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadSecurityAndDefenderPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_security_and_defender_posture expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_smart_app_control_state and sac_st != spec.expect_smart_app_control_state:
        return ReadSecurityAndDefenderPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="smart_app_control_state_mismatch",
            reason=(
                f"read_security_and_defender_posture expected smart_app_control_state={spec.expect_smart_app_control_state!r}, "
                f"got {sac_st!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadSecurityAndDefenderPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_security_and_defender_posture: uac={uac_en}, elevated={elev}, fw_all={fw_all}, "
            f"defender_rt={def_rt}, tamper={def_tp}, sac={sac_st}, rdp={rdp_en} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 71st Zero-Coordinate Primitive: `read_windows_session_info` (Read-Only Safe!)
# ---------------------------------------------------------------------------

_READ_WIN_SESSION_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_console_session",
        "expect_not_rdp",
        "expect_unlocked",
        "expect_interactive_ready",
        "expect_connect_state",
    }
)
_VALID_WTS_EXPECT_STATES = frozenset(
    {"", "active", "connected", "connect_query", "shadow", "disconnected", "idle", "listen", "reset", "down", "init"}
)


@dataclass(frozen=True, slots=True)
class ReadWindowsSessionInfoSpec:
    expect_console_session: bool | None = None
    expect_not_rdp: bool | None = None
    expect_unlocked: bool | None = None
    expect_interactive_ready: bool | None = None
    expect_connect_state: str = ""


_RWSI_S0 = ReadWindowsSessionInfoSpec.expect_console_session.__set__
_RWSI_S1 = ReadWindowsSessionInfoSpec.expect_not_rdp.__set__
_RWSI_S2 = ReadWindowsSessionInfoSpec.expect_unlocked.__set__
_RWSI_S3 = ReadWindowsSessionInfoSpec.expect_interactive_ready.__set__
_RWSI_S4 = ReadWindowsSessionInfoSpec.expect_connect_state.__set__


def _new_read_windows_session_info_spec(
    expect_console_session: bool | None = None,
    expect_not_rdp: bool | None = None,
    expect_unlocked: bool | None = None,
    expect_interactive_ready: bool | None = None,
    expect_connect_state: str = "",
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsSessionInfoSpec,
    _s0: Any = _RWSI_S0,
    _s1: Any = _RWSI_S1,
    _s2: Any = _RWSI_S2,
    _s3: Any = _RWSI_S3,
    _s4: Any = _RWSI_S4,
) -> ReadWindowsSessionInfoSpec:
    obj = _new(_cls)
    _s0(obj, expect_console_session)
    _s1(obj, expect_not_rdp)
    _s2(obj, expect_unlocked)
    _s3(obj, expect_interactive_ready)
    _s4(obj, expect_connect_state)
    return obj


@dataclass(slots=True)
class ReadWindowsSessionInfoOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    current_session_id: int = -1
    active_console_session_id: int = -1
    is_console_session: bool = False
    is_rdp_session: bool = False
    protocol_type: str = "unknown"
    connect_state: str = "unknown"
    session_locked: bool | None = None
    rdp_client_resolution: list[int] = field(default_factory=lambda: [0, 0])
    total_session_count: int = 0
    active_session_count: int = 0
    disconnected_session_count: int = 0
    interactive_desktop_ready: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "current_session_id": self.current_session_id,
            "active_console_session_id": self.active_console_session_id,
            "is_console_session": self.is_console_session,
            "is_rdp_session": self.is_rdp_session,
            "protocol_type": self.protocol_type,
            "connect_state": self.connect_state,
            "session_locked": self.session_locked,
            "rdp_client_resolution": self.rdp_client_resolution,
            "total_session_count": self.total_session_count,
            "active_session_count": self.active_session_count,
            "disconnected_session_count": self.disconnected_session_count,
            "interactive_desktop_ready": self.interactive_desktop_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_session_info_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsSessionInfoSpec:
    """Validates a `kind: 'read_windows_session_info'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_session_info action must be an object")
    kv = raw.get("kind")
    if (type(kv) is not str and not isinstance(kv, str)) or (
        kv != "read_windows_session_info" and kv.strip().lower() != "read_windows_session_info"
    ):
        raise ValueError("action kind must be 'read_windows_session_info'")
    if len(raw) == 1:
        return _new_read_windows_session_info_spec()
    if not (raw.keys() <= _READ_WIN_SESSION_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_WIN_SESSION_ALLOWED_FIELDS)
        raise ValueError(f"read_windows_session_info has unsupported fields: {', '.join(unknown)}")

    exp_cs: bool | None = None
    if "expect_console_session" in raw:
        exp_cs = raw["expect_console_session"]
        if exp_cs is not None and type(exp_cs) is not bool:
            raise ValueError("read_windows_session_info.expect_console_session must be a boolean")

    exp_nr: bool | None = None
    if "expect_not_rdp" in raw:
        exp_nr = raw["expect_not_rdp"]
        if exp_nr is not None and type(exp_nr) is not bool:
            raise ValueError("read_windows_session_info.expect_not_rdp must be a boolean")

    exp_ul: bool | None = None
    if "expect_unlocked" in raw:
        exp_ul = raw["expect_unlocked"]
        if exp_ul is not None and type(exp_ul) is not bool:
            raise ValueError("read_windows_session_info.expect_unlocked must be a boolean")

    exp_ir: bool | None = None
    if "expect_interactive_ready" in raw:
        exp_ir = raw["expect_interactive_ready"]
        if exp_ir is not None and type(exp_ir) is not bool:
            raise ValueError("read_windows_session_info.expect_interactive_ready must be a boolean")

    cs_s = ""
    if "expect_connect_state" in raw:
        v = raw["expect_connect_state"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_windows_session_info.expect_connect_state must be a string")
            cs_s = v if v in _VALID_WTS_EXPECT_STATES else v.strip().lower()
            if cs_s not in _VALID_WTS_EXPECT_STATES:
                raise ValueError(
                    f"read_windows_session_info.expect_connect_state must be one of {sorted(x for x in _VALID_WTS_EXPECT_STATES if x)}"
                )

    return _new_read_windows_session_info_spec(exp_cs, exp_nr, exp_ul, exp_ir, cs_s)


def _default_native_windows_session_info() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_session_info

        return read_win32_windows_session_info()
    except Exception:
        return None


async def execute_read_windows_session_info(
    spec: ReadWindowsSessionInfoSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_session_info_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsSessionInfoOutcome:
    """Executes `kind: 'read_windows_session_info'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadWindowsSessionInfoOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_windows_session_info",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsSessionInfoOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_windows_session_info blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_session_info_fn if native_session_info_fn is not None else _default_native_windows_session_info
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsSessionInfoOutcome(
            ok=False,
            status="unavailable",
            error_code="windows_session_info_unavailable",
            reason=f"read_windows_session_info: WTS session info unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    cur_sid = int(raw.get("current_session_id", -1))
    con_sid = int(raw.get("active_console_session_id", -1))
    is_con = bool(raw.get("is_console_session", False))
    is_rdp = bool(raw.get("is_rdp_session", False))
    proto = str(raw.get("protocol_type") or "unknown").lower()
    cstate = str(raw.get("connect_state") or "unknown").lower()
    locked_raw = raw.get("session_locked")
    locked = locked_raw if isinstance(locked_raw, bool) else None
    res_raw = raw.get("rdp_client_resolution")
    rdp_res = (
        [int(res_raw[0]), int(res_raw[1])]
        if isinstance(res_raw, (list, tuple)) and len(res_raw) == 2
        else [0, 0]
    )
    tot_s = max(0, int(raw.get("total_session_count") or 0))
    act_s = max(0, int(raw.get("active_session_count") or 0))
    disc_s = max(0, int(raw.get("disconnected_session_count") or 0))
    ready = bool(raw.get("interactive_desktop_ready", cstate == "active" and locked is not True))
    elapsed = _ms()

    common: dict[str, Any] = {
        "current_session_id": cur_sid,
        "active_console_session_id": con_sid,
        "is_console_session": is_con,
        "is_rdp_session": is_rdp,
        "protocol_type": proto,
        "connect_state": cstate,
        "session_locked": locked,
        "rdp_client_resolution": rdp_res,
        "total_session_count": tot_s,
        "active_session_count": act_s,
        "disconnected_session_count": disc_s,
        "interactive_desktop_ready": ready,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_console_session, is_con, "is_console_session", "console_session_mismatch"),
        (spec.expect_not_rdp, not is_rdp, "not_rdp", "rdp_session_detected"),
        (spec.expect_interactive_ready, ready, "interactive_desktop_ready", "interactive_desktop_not_ready"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsSessionInfoOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=f"read_windows_session_info expected {fname}={exp_v}, got {got_v} ({elapsed:.2f} ms)",
                **common,
            )

    if spec.expect_unlocked is not None:
        unlocked_ok = (locked is False) if spec.expect_unlocked else (locked is True)
        if not unlocked_ok:
            return ReadWindowsSessionInfoOutcome(
                ok=False,
                status="assertion_failed",
                error_code="session_lock_state_mismatch",
                reason=(
                    f"read_windows_session_info expected unlocked={spec.expect_unlocked}, "
                    f"got session_locked={locked!r} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_connect_state and cstate != spec.expect_connect_state:
        return ReadWindowsSessionInfoOutcome(
            ok=False,
            status="assertion_failed",
            error_code="session_connect_state_mismatch",
            reason=(
                f"read_windows_session_info expected connect_state={spec.expect_connect_state!r}, "
                f"got {cstate!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowsSessionInfoOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_session_info: session={cur_sid} (console={con_sid}, proto={proto}, "
            f"state={cstate}, locked={locked}, ready={ready}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 72nd Zero-Coordinate Primitive: read_wireless_and_bluetooth_radios
# ---------------------------------------------------------------------------

_READ_WIRELESS_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "expect_not_airplane_mode",
        "expect_wifi_connected",
        "expect_wifi_radio_on",
        "expect_bluetooth_present",
        "expect_bluetooth_connectable",
        "expect_wireless_ready",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWirelessAndBluetoothRadiosSpec:
    expect_not_airplane_mode: bool | None = None
    expect_wifi_connected: bool | None = None
    expect_wifi_radio_on: bool | None = None
    expect_bluetooth_present: bool | None = None
    expect_bluetooth_connectable: bool | None = None
    expect_wireless_ready: bool | None = None


_RWBR_S0 = ReadWirelessAndBluetoothRadiosSpec.expect_not_airplane_mode.__set__
_RWBR_S1 = ReadWirelessAndBluetoothRadiosSpec.expect_wifi_connected.__set__
_RWBR_S2 = ReadWirelessAndBluetoothRadiosSpec.expect_wifi_radio_on.__set__
_RWBR_S3 = ReadWirelessAndBluetoothRadiosSpec.expect_bluetooth_present.__set__
_RWBR_S4 = ReadWirelessAndBluetoothRadiosSpec.expect_bluetooth_connectable.__set__
_RWBR_S5 = ReadWirelessAndBluetoothRadiosSpec.expect_wireless_ready.__set__


def _new_read_wireless_and_bluetooth_radios_spec(
    expect_not_airplane_mode: bool | None = None,
    expect_wifi_connected: bool | None = None,
    expect_wifi_radio_on: bool | None = None,
    expect_bluetooth_present: bool | None = None,
    expect_bluetooth_connectable: bool | None = None,
    expect_wireless_ready: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWirelessAndBluetoothRadiosSpec,
    _s0: Any = _RWBR_S0,
    _s1: Any = _RWBR_S1,
    _s2: Any = _RWBR_S2,
    _s3: Any = _RWBR_S3,
    _s4: Any = _RWBR_S4,
    _s5: Any = _RWBR_S5,
) -> ReadWirelessAndBluetoothRadiosSpec:
    obj = _new(_cls)
    _s0(obj, expect_not_airplane_mode)
    _s1(obj, expect_wifi_connected)
    _s2(obj, expect_wifi_radio_on)
    _s3(obj, expect_bluetooth_present)
    _s4(obj, expect_bluetooth_connectable)
    _s5(obj, expect_wireless_ready)
    return obj


@dataclass(slots=True)
class ReadWirelessAndBluetoothRadiosOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    airplane_mode_enabled: bool = False
    wifi_service_running: bool = False
    wifi_adapter_count: int = 0
    wifi_connected_count: int = 0
    wifi_connected: bool = False
    wifi_radio_on: bool = False
    wifi_hardware_off: bool = False
    wifi_software_off: bool = False
    bluetooth_radio_present: bool = False
    bluetooth_radio_count: int = 0
    bluetooth_connectable: bool = False
    bluetooth_discoverable: bool = False
    any_radio_present: bool = False
    wireless_ready: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "airplane_mode_enabled": self.airplane_mode_enabled,
            "wifi_service_running": self.wifi_service_running,
            "wifi_adapter_count": self.wifi_adapter_count,
            "wifi_connected_count": self.wifi_connected_count,
            "wifi_connected": self.wifi_connected,
            "wifi_radio_on": self.wifi_radio_on,
            "wifi_hardware_off": self.wifi_hardware_off,
            "wifi_software_off": self.wifi_software_off,
            "bluetooth_radio_present": self.bluetooth_radio_present,
            "bluetooth_radio_count": self.bluetooth_radio_count,
            "bluetooth_connectable": self.bluetooth_connectable,
            "bluetooth_discoverable": self.bluetooth_discoverable,
            "any_radio_present": self.any_radio_present,
            "wireless_ready": self.wireless_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_wireless_and_bluetooth_radios_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWirelessAndBluetoothRadiosSpec:
    """Validates a `kind: 'read_wireless_and_bluetooth_radios'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_wireless_and_bluetooth_radios action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_wireless_and_bluetooth_radios"
        and kind_v.strip().lower() != "read_wireless_and_bluetooth_radios"
    ):
        raise ValueError("action kind must be 'read_wireless_and_bluetooth_radios'")
    if len(raw) == 1:
        return _new_read_wireless_and_bluetooth_radios_spec()
    if not (raw.keys() <= _READ_WIRELESS_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_WIRELESS_ALLOWED_FIELDS)
        raise ValueError(
            f"read_wireless_and_bluetooth_radios has unsupported fields: {', '.join(unknown)}"
        )

    exp_not_ap: bool | None = None
    if "expect_not_airplane_mode" in raw:
        v = raw["expect_not_airplane_mode"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_not_airplane_mode must be a boolean")
            exp_not_ap = v

    exp_wifi_conn: bool | None = None
    if "expect_wifi_connected" in raw:
        v = raw["expect_wifi_connected"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_wifi_connected must be a boolean")
            exp_wifi_conn = v

    exp_wifi_on: bool | None = None
    if "expect_wifi_radio_on" in raw:
        v = raw["expect_wifi_radio_on"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_wifi_radio_on must be a boolean")
            exp_wifi_on = v

    exp_bt_pres: bool | None = None
    if "expect_bluetooth_present" in raw:
        v = raw["expect_bluetooth_present"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_bluetooth_present must be a boolean")
            exp_bt_pres = v

    exp_bt_conn: bool | None = None
    if "expect_bluetooth_connectable" in raw:
        v = raw["expect_bluetooth_connectable"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_bluetooth_connectable must be a boolean")
            exp_bt_conn = v

    exp_ready: bool | None = None
    if "expect_wireless_ready" in raw:
        v = raw["expect_wireless_ready"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_wireless_and_bluetooth_radios.expect_wireless_ready must be a boolean")
            exp_ready = v

    return _new_read_wireless_and_bluetooth_radios_spec(
        exp_not_ap,
        exp_wifi_conn,
        exp_wifi_on,
        exp_bt_pres,
        exp_bt_conn,
        exp_ready,
    )


def _default_native_wireless_and_bluetooth_radios() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_wireless_and_bluetooth_radios

        return read_win32_wireless_and_bluetooth_radios()
    except Exception:
        return None


async def execute_read_wireless_and_bluetooth_radios(
    spec: ReadWirelessAndBluetoothRadiosSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_wireless_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWirelessAndBluetoothRadiosOutcome:
    """Executes `kind: 'read_wireless_and_bluetooth_radios'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadWirelessAndBluetoothRadiosOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_wireless_and_bluetooth_radios",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWirelessAndBluetoothRadiosOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_wireless_and_bluetooth_radios blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_wireless_fn if native_wireless_fn is not None else _default_native_wireless_and_bluetooth_radios
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWirelessAndBluetoothRadiosOutcome(
            ok=False,
            status="unavailable",
            error_code="wireless_radios_unavailable",
            reason=f"read_wireless_and_bluetooth_radios: Win32 radio API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    ap_on = bool(raw.get("airplane_mode_enabled", False))
    wifi_svc = bool(raw.get("wifi_service_running", False))
    wifi_cnt = max(0, int(raw.get("wifi_adapter_count") or 0))
    wifi_ccnt = max(0, int(raw.get("wifi_connected_count") or 0))
    wifi_conn = bool(raw.get("wifi_connected", wifi_ccnt > 0))
    wifi_on = bool(raw.get("wifi_radio_on", wifi_conn))
    wifi_hw_off = bool(raw.get("wifi_hardware_off", False))
    wifi_sw_off = bool(raw.get("wifi_software_off", False))
    bt_cnt = max(0, int(raw.get("bluetooth_radio_count") or 0))
    bt_pres = bool(raw.get("bluetooth_radio_present", bt_cnt > 0))
    bt_conn = bool(raw.get("bluetooth_connectable", False))
    bt_disc = bool(raw.get("bluetooth_discoverable", False))
    any_r = bool(raw.get("any_radio_present", wifi_cnt > 0 or bt_pres))
    ready = bool(raw.get("wireless_ready", (not ap_on) and (wifi_conn or wifi_on or bt_conn)))
    elapsed = _ms()

    common: dict[str, Any] = {
        "airplane_mode_enabled": ap_on,
        "wifi_service_running": wifi_svc,
        "wifi_adapter_count": wifi_cnt,
        "wifi_connected_count": wifi_ccnt,
        "wifi_connected": wifi_conn,
        "wifi_radio_on": wifi_on,
        "wifi_hardware_off": wifi_hw_off,
        "wifi_software_off": wifi_sw_off,
        "bluetooth_radio_present": bt_pres,
        "bluetooth_radio_count": bt_cnt,
        "bluetooth_connectable": bt_conn,
        "bluetooth_discoverable": bt_disc,
        "any_radio_present": any_r,
        "wireless_ready": ready,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_not_airplane_mode, not ap_on, "not_airplane_mode", "airplane_mode_mismatch"),
        (spec.expect_wifi_connected, wifi_conn, "wifi_connected", "wifi_connected_mismatch"),
        (spec.expect_wifi_radio_on, wifi_on, "wifi_radio_on", "wifi_radio_state_mismatch"),
        (spec.expect_bluetooth_present, bt_pres, "bluetooth_radio_present", "bluetooth_presence_mismatch"),
        (spec.expect_bluetooth_connectable, bt_conn, "bluetooth_connectable", "bluetooth_connectable_mismatch"),
        (spec.expect_wireless_ready, ready, "wireless_ready", "wireless_ready_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWirelessAndBluetoothRadiosOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_wireless_and_bluetooth_radios expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadWirelessAndBluetoothRadiosOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_wireless_and_bluetooth_radios: airplane={ap_on}, wifi_svc={wifi_svc} "
            f"adapters={wifi_cnt} connected={wifi_conn}, bt_radios={bt_cnt} connectable={bt_conn} "
            f"in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 73rd Zero-Coordinate Primitive: read_font_and_cleartype_settings
# ---------------------------------------------------------------------------

_READ_FONT_CT_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "expect_font_smoothing",
        "expect_cleartype",
        "expect_subpixel_orientation",
        "expect_min_dpi_scale_percent",
        "expect_max_dpi_scale_percent",
        "expect_min_ui_font_pt",
    )
)
_VALID_SUBPIXEL_ORIENTS: frozenset[str] = frozenset(("", "rgb", "bgr"))


@dataclass(frozen=True, slots=True)
class ReadFontAndClearTypeSettingsSpec:
    expect_font_smoothing: bool | None = None
    expect_cleartype: bool | None = None
    expect_subpixel_orientation: str = ""
    expect_min_dpi_scale_percent: int | None = None
    expect_max_dpi_scale_percent: int | None = None
    expect_min_ui_font_pt: float | None = None


_RFCT_S0 = ReadFontAndClearTypeSettingsSpec.expect_font_smoothing.__set__
_RFCT_S1 = ReadFontAndClearTypeSettingsSpec.expect_cleartype.__set__
_RFCT_S2 = ReadFontAndClearTypeSettingsSpec.expect_subpixel_orientation.__set__
_RFCT_S3 = ReadFontAndClearTypeSettingsSpec.expect_min_dpi_scale_percent.__set__
_RFCT_S4 = ReadFontAndClearTypeSettingsSpec.expect_max_dpi_scale_percent.__set__
_RFCT_S5 = ReadFontAndClearTypeSettingsSpec.expect_min_ui_font_pt.__set__


def _new_read_font_and_cleartype_settings_spec(
    expect_font_smoothing: bool | None = None,
    expect_cleartype: bool | None = None,
    expect_subpixel_orientation: str = "",
    expect_min_dpi_scale_percent: int | None = None,
    expect_max_dpi_scale_percent: int | None = None,
    expect_min_ui_font_pt: float | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadFontAndClearTypeSettingsSpec,
    _s0: Any = _RFCT_S0,
    _s1: Any = _RFCT_S1,
    _s2: Any = _RFCT_S2,
    _s3: Any = _RFCT_S3,
    _s4: Any = _RFCT_S4,
    _s5: Any = _RFCT_S5,
) -> ReadFontAndClearTypeSettingsSpec:
    obj = _new(_cls)
    _s0(obj, expect_font_smoothing)
    _s1(obj, expect_cleartype)
    _s2(obj, expect_subpixel_orientation)
    _s3(obj, expect_min_dpi_scale_percent)
    _s4(obj, expect_max_dpi_scale_percent)
    _s5(obj, expect_min_ui_font_pt)
    return obj


@dataclass(slots=True)
class ReadFontAndClearTypeSettingsOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    font_smoothing_enabled: bool = False
    smoothing_type: str = "unknown"
    cleartype_enabled: bool = False
    cleartype_contrast: int = 1200
    subpixel_orientation: str = "unknown"
    system_dpi_x: int = 96
    system_dpi_y: int = 96
    dpi_scale_percent: int = 100
    ui_message_font_size_pt: float = 9.0
    ui_menu_font_size_pt: float = 9.0
    ui_caption_font_size_pt: float = 9.0
    scrollbar_width_px: int = 17
    caption_height_px: int = 22
    ocr_text_rendering_quality: str = "unknown"
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "font_smoothing_enabled": self.font_smoothing_enabled,
            "smoothing_type": self.smoothing_type,
            "cleartype_enabled": self.cleartype_enabled,
            "cleartype_contrast": self.cleartype_contrast,
            "subpixel_orientation": self.subpixel_orientation,
            "system_dpi_x": self.system_dpi_x,
            "system_dpi_y": self.system_dpi_y,
            "dpi_scale_percent": self.dpi_scale_percent,
            "ui_message_font_size_pt": self.ui_message_font_size_pt,
            "ui_menu_font_size_pt": self.ui_menu_font_size_pt,
            "ui_caption_font_size_pt": self.ui_caption_font_size_pt,
            "scrollbar_width_px": self.scrollbar_width_px,
            "caption_height_px": self.caption_height_px,
            "ocr_text_rendering_quality": self.ocr_text_rendering_quality,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_font_and_cleartype_settings_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadFontAndClearTypeSettingsSpec:
    """Validates a `kind: 'read_font_and_cleartype_settings'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_font_and_cleartype_settings action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_font_and_cleartype_settings"
        and kind_v.strip().lower() != "read_font_and_cleartype_settings"
    ):
        raise ValueError("action kind must be 'read_font_and_cleartype_settings'")
    if len(raw) == 1:
        return _new_read_font_and_cleartype_settings_spec()
    if not (raw.keys() <= _READ_FONT_CT_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_FONT_CT_ALLOWED_FIELDS)
        raise ValueError(
            f"read_font_and_cleartype_settings has unsupported fields: {', '.join(unknown)}"
        )

    exp_fs: bool | None = None
    if "expect_font_smoothing" in raw:
        v = raw["expect_font_smoothing"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_font_and_cleartype_settings.expect_font_smoothing must be a boolean")
            exp_fs = v

    exp_ct: bool | None = None
    if "expect_cleartype" in raw:
        v = raw["expect_cleartype"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_font_and_cleartype_settings.expect_cleartype must be a boolean")
            exp_ct = v

    exp_ori = ""
    if "expect_subpixel_orientation" in raw:
        v = raw["expect_subpixel_orientation"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_font_and_cleartype_settings.expect_subpixel_orientation must be a string")
            exp_ori = v.strip().lower()
            if exp_ori not in _VALID_SUBPIXEL_ORIENTS:
                raise ValueError(
                    "read_font_and_cleartype_settings.expect_subpixel_orientation must be 'rgb' or 'bgr'"
                )

    exp_min_dpi: int | None = None
    if "expect_min_dpi_scale_percent" in raw:
        v = raw["expect_min_dpi_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 500:
                raise ValueError(
                    "read_font_and_cleartype_settings.expect_min_dpi_scale_percent must be an integer in [50, 500]"
                )
            exp_min_dpi = v if type(v) is int else int(v)

    exp_max_dpi: int | None = None
    if "expect_max_dpi_scale_percent" in raw:
        v = raw["expect_max_dpi_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 500:
                raise ValueError(
                    "read_font_and_cleartype_settings.expect_max_dpi_scale_percent must be an integer in [50, 500]"
                )
            exp_max_dpi = v if type(v) is int else int(v)

    if exp_min_dpi is not None and exp_max_dpi is not None and exp_min_dpi > exp_max_dpi:
        raise ValueError(
            "read_font_and_cleartype_settings.expect_min_dpi_scale_percent cannot exceed expect_max_dpi_scale_percent"
        )

    exp_min_pt: float | None = None
    if "expect_min_ui_font_pt" in raw:
        v = raw["expect_min_ui_font_pt"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    "read_font_and_cleartype_settings.expect_min_ui_font_pt must be a number in [4, 72]"
                )
            else:
                fv = float(v)
            if fv < 4.0 or fv > 72.0:
                raise ValueError(
                    "read_font_and_cleartype_settings.expect_min_ui_font_pt must be a number in [4, 72]"
                )
            exp_min_pt = fv

    return _new_read_font_and_cleartype_settings_spec(
        exp_fs,
        exp_ct,
        exp_ori,
        exp_min_dpi,
        exp_max_dpi,
        exp_min_pt,
    )


def _default_native_font_and_cleartype_settings() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_font_and_cleartype_settings

        return read_win32_font_and_cleartype_settings()
    except Exception:
        return None


async def execute_read_font_and_cleartype_settings(
    spec: ReadFontAndClearTypeSettingsSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_font_ct_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadFontAndClearTypeSettingsOutcome:
    """Executes `kind: 'read_font_and_cleartype_settings'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_font_and_cleartype_settings",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadFontAndClearTypeSettingsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_font_and_cleartype_settings blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_font_ct_fn if native_font_ct_fn is not None else _default_native_font_and_cleartype_settings
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="unavailable",
            error_code="font_cleartype_unavailable",
            reason=f"read_font_and_cleartype_settings: Win32 font/ClearType API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    fs_on = bool(raw.get("font_smoothing_enabled", False))
    s_type = str(raw.get("smoothing_type") or "unknown").lower()
    ct_on = bool(raw.get("cleartype_enabled", fs_on and s_type == "cleartype"))
    ct_con = max(0, int(raw.get("cleartype_contrast") or 1200))
    sub_ori = str(raw.get("subpixel_orientation") or "unknown").lower()
    dpi_x = max(72, int(raw.get("system_dpi_x") or 96))
    dpi_y = max(72, int(raw.get("system_dpi_y") or 96))
    dpi_pct = max(50, int(raw.get("dpi_scale_percent") or round(dpi_x * 100.0 / 96.0)))
    msg_pt = round(float(raw.get("ui_message_font_size_pt") or 9.0), 1)
    menu_pt = round(float(raw.get("ui_menu_font_size_pt") or 9.0), 1)
    cap_pt = round(float(raw.get("ui_caption_font_size_pt") or 9.0), 1)
    scr_w = max(1, int(raw.get("scrollbar_width_px") or 17))
    cap_h = max(1, int(raw.get("caption_height_px") or 22))
    ocr_q = str(
        raw.get("ocr_text_rendering_quality")
        or ("crisp_cleartype" if ct_on else ("standard_grayscale" if fs_on else "aliased_unsmoothed"))
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "font_smoothing_enabled": fs_on,
        "smoothing_type": s_type,
        "cleartype_enabled": ct_on,
        "cleartype_contrast": ct_con,
        "subpixel_orientation": sub_ori,
        "system_dpi_x": dpi_x,
        "system_dpi_y": dpi_y,
        "dpi_scale_percent": dpi_pct,
        "ui_message_font_size_pt": msg_pt,
        "ui_menu_font_size_pt": menu_pt,
        "ui_caption_font_size_pt": cap_pt,
        "scrollbar_width_px": scr_w,
        "caption_height_px": cap_h,
        "ocr_text_rendering_quality": ocr_q,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_font_smoothing is not None and fs_on != spec.expect_font_smoothing:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="font_smoothing_mismatch",
            reason=(
                f"read_font_and_cleartype_settings expected font_smoothing_enabled={spec.expect_font_smoothing}, "
                f"got {fs_on} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_cleartype is not None and ct_on != spec.expect_cleartype:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cleartype_mismatch",
            reason=(
                f"read_font_and_cleartype_settings expected cleartype_enabled={spec.expect_cleartype}, "
                f"got {ct_on} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_subpixel_orientation and sub_ori != spec.expect_subpixel_orientation:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="subpixel_orientation_mismatch",
            reason=(
                f"read_font_and_cleartype_settings expected subpixel_orientation={spec.expect_subpixel_orientation!r}, "
                f"got {sub_ori!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_min_dpi_scale_percent is not None and dpi_pct < spec.expect_min_dpi_scale_percent:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dpi_scale_below_min",
            reason=(
                f"read_font_and_cleartype_settings expected dpi_scale_percent >= {spec.expect_min_dpi_scale_percent}, "
                f"got {dpi_pct} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_max_dpi_scale_percent is not None and dpi_pct > spec.expect_max_dpi_scale_percent:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dpi_scale_above_max",
            reason=(
                f"read_font_and_cleartype_settings expected dpi_scale_percent <= {spec.expect_max_dpi_scale_percent}, "
                f"got {dpi_pct} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_min_ui_font_pt is not None and msg_pt < spec.expect_min_ui_font_pt:
        return ReadFontAndClearTypeSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="ui_font_size_below_min",
            reason=(
                f"read_font_and_cleartype_settings expected ui_message_font_size_pt >= {spec.expect_min_ui_font_pt}, "
                f"got {msg_pt} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadFontAndClearTypeSettingsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_font_and_cleartype_settings: smoothing={s_type} (cleartype={ct_on}, "
            f"contrast={ct_con}, subpixel={sub_ori}), dpi={dpi_pct}% ({dpi_x}x{dpi_y}), "
            f"ui_font={msg_pt}pt ({ocr_q}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 74th Zero-Coordinate Primitive: read_taskbar_and_shell_settings
# ---------------------------------------------------------------------------

_READ_TASKBAR_SHELL_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "expect_taskbar_edge",
        "expect_auto_hide",
        "expect_alignment",
        "expect_show_file_extensions",
        "expect_show_hidden_files",
    )
)
_VALID_TASKBAR_EDGES: frozenset[str] = frozenset(("", "bottom", "top", "left", "right"))
_VALID_TASKBAR_ALIGNS: frozenset[str] = frozenset(("", "center", "left"))


@dataclass(frozen=True, slots=True)
class ReadTaskbarAndShellSettingsSpec:
    expect_taskbar_edge: str = ""
    expect_auto_hide: bool | None = None
    expect_alignment: str = ""
    expect_show_file_extensions: bool | None = None
    expect_show_hidden_files: bool | None = None


_RTSS_S0 = ReadTaskbarAndShellSettingsSpec.expect_taskbar_edge.__set__
_RTSS_S1 = ReadTaskbarAndShellSettingsSpec.expect_auto_hide.__set__
_RTSS_S2 = ReadTaskbarAndShellSettingsSpec.expect_alignment.__set__
_RTSS_S3 = ReadTaskbarAndShellSettingsSpec.expect_show_file_extensions.__set__
_RTSS_S4 = ReadTaskbarAndShellSettingsSpec.expect_show_hidden_files.__set__


def _new_read_taskbar_and_shell_settings_spec(
    expect_taskbar_edge: str = "",
    expect_auto_hide: bool | None = None,
    expect_alignment: str = "",
    expect_show_file_extensions: bool | None = None,
    expect_show_hidden_files: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadTaskbarAndShellSettingsSpec,
    _s0: Any = _RTSS_S0,
    _s1: Any = _RTSS_S1,
    _s2: Any = _RTSS_S2,
    _s3: Any = _RTSS_S3,
    _s4: Any = _RTSS_S4,
) -> ReadTaskbarAndShellSettingsSpec:
    obj = _new(_cls)
    _s0(obj, expect_taskbar_edge)
    _s1(obj, expect_auto_hide)
    _s2(obj, expect_alignment)
    _s3(obj, expect_show_file_extensions)
    _s4(obj, expect_show_hidden_files)
    return obj


@dataclass(slots=True)
class ReadTaskbarAndShellSettingsOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    taskbar_edge: str = "unknown"
    taskbar_rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    taskbar_rect_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    taskbar_width_px: int = 0
    taskbar_height_px: int = 0
    taskbar_auto_hide: bool = False
    taskbar_alignment: str = "center"
    taskbar_size_mode: str = "medium"
    multi_monitor_taskbar_enabled: bool = True
    search_box_mode: str = "search_box"
    task_view_button_visible: bool = True
    widgets_button_visible: bool = True
    show_file_extensions: bool = False
    show_hidden_files: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "taskbar_edge": self.taskbar_edge,
            "taskbar_rect_px": self.taskbar_rect_px,
            "taskbar_rect_norm": self.taskbar_rect_norm,
            "taskbar_width_px": self.taskbar_width_px,
            "taskbar_height_px": self.taskbar_height_px,
            "taskbar_auto_hide": self.taskbar_auto_hide,
            "taskbar_alignment": self.taskbar_alignment,
            "taskbar_size_mode": self.taskbar_size_mode,
            "multi_monitor_taskbar_enabled": self.multi_monitor_taskbar_enabled,
            "search_box_mode": self.search_box_mode,
            "task_view_button_visible": self.task_view_button_visible,
            "widgets_button_visible": self.widgets_button_visible,
            "show_file_extensions": self.show_file_extensions,
            "show_hidden_files": self.show_hidden_files,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_taskbar_and_shell_settings_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadTaskbarAndShellSettingsSpec:
    """Validates a `kind: 'read_taskbar_and_shell_settings'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_taskbar_and_shell_settings action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_taskbar_and_shell_settings"
        and kind_v.strip().lower() != "read_taskbar_and_shell_settings"
    ):
        raise ValueError("action kind must be 'read_taskbar_and_shell_settings'")
    if len(raw) == 1:
        return _new_read_taskbar_and_shell_settings_spec()
    if not (raw.keys() <= _READ_TASKBAR_SHELL_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_TASKBAR_SHELL_ALLOWED_FIELDS)
        raise ValueError(
            f"read_taskbar_and_shell_settings has unsupported fields: {', '.join(unknown)}"
        )

    exp_edge = ""
    if "expect_taskbar_edge" in raw:
        v = raw["expect_taskbar_edge"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_taskbar_and_shell_settings.expect_taskbar_edge must be a string")
            exp_edge = v.strip().lower()
            if exp_edge not in _VALID_TASKBAR_EDGES:
                raise ValueError(
                    "read_taskbar_and_shell_settings.expect_taskbar_edge must be one of bottom, left, right, top"
                )

    exp_ah: bool | None = None
    if "expect_auto_hide" in raw:
        v = raw["expect_auto_hide"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_taskbar_and_shell_settings.expect_auto_hide must be a boolean")
            exp_ah = v

    exp_align = ""
    if "expect_alignment" in raw:
        v = raw["expect_alignment"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_taskbar_and_shell_settings.expect_alignment must be a string")
            exp_align = v.strip().lower()
            if exp_align not in _VALID_TASKBAR_ALIGNS:
                raise ValueError("read_taskbar_and_shell_settings.expect_alignment must be 'center' or 'left'")

    exp_ext: bool | None = None
    if "expect_show_file_extensions" in raw:
        v = raw["expect_show_file_extensions"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_taskbar_and_shell_settings.expect_show_file_extensions must be a boolean")
            exp_ext = v

    exp_hid: bool | None = None
    if "expect_show_hidden_files" in raw:
        v = raw["expect_show_hidden_files"]
        if v is not None:
            if type(v) is not bool:
                raise ValueError("read_taskbar_and_shell_settings.expect_show_hidden_files must be a boolean")
            exp_hid = v

    return _new_read_taskbar_and_shell_settings_spec(exp_edge, exp_ah, exp_align, exp_ext, exp_hid)


def _default_native_taskbar_and_shell_settings() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_taskbar_and_shell_settings

        return read_win32_taskbar_and_shell_settings()
    except Exception:
        return None


async def execute_read_taskbar_and_shell_settings(
    spec: ReadTaskbarAndShellSettingsSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_taskbar_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadTaskbarAndShellSettingsOutcome:
    """Executes `kind: 'read_taskbar_and_shell_settings'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_taskbar_and_shell_settings",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadTaskbarAndShellSettingsOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_taskbar_and_shell_settings blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_taskbar_fn if native_taskbar_fn is not None else _default_native_taskbar_and_shell_settings
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="unavailable",
            error_code="taskbar_shell_unavailable",
            reason=f"read_taskbar_and_shell_settings: Win32 Taskbar/Shell API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    edge = str(raw.get("taskbar_edge") or "unknown").lower()
    rc_px = list(raw.get("taskbar_rect_px") or [0, 0, 0, 0])
    rc_norm = list(raw.get("taskbar_rect_norm") or [0, 0, 0, 0])
    tb_w = max(0, int(raw.get("taskbar_width_px") or 0))
    tb_h = max(0, int(raw.get("taskbar_height_px") or 0))
    auto_hide = bool(raw.get("taskbar_auto_hide", False))
    align = str(raw.get("taskbar_alignment") or "center").lower()
    sz_mode = str(raw.get("taskbar_size_mode") or "medium").lower()
    mm_tb = bool(raw.get("multi_monitor_taskbar_enabled", True))
    sb_mode = str(raw.get("search_box_mode") or "search_box").lower()
    tv_vis = bool(raw.get("task_view_button_visible", True))
    wd_vis = bool(raw.get("widgets_button_visible", True))
    show_ext = bool(raw.get("show_file_extensions", False))
    show_hid = bool(raw.get("show_hidden_files", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "taskbar_edge": edge,
        "taskbar_rect_px": rc_px,
        "taskbar_rect_norm": rc_norm,
        "taskbar_width_px": tb_w,
        "taskbar_height_px": tb_h,
        "taskbar_auto_hide": auto_hide,
        "taskbar_alignment": align,
        "taskbar_size_mode": sz_mode,
        "multi_monitor_taskbar_enabled": mm_tb,
        "search_box_mode": sb_mode,
        "task_view_button_visible": tv_vis,
        "widgets_button_visible": wd_vis,
        "show_file_extensions": show_ext,
        "show_hidden_files": show_hid,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_taskbar_edge and edge != spec.expect_taskbar_edge:
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="taskbar_edge_mismatch",
            reason=(
                f"read_taskbar_and_shell_settings expected taskbar_edge={spec.expect_taskbar_edge!r}, "
                f"got {edge!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_auto_hide is not None and auto_hide != spec.expect_auto_hide:
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="taskbar_auto_hide_mismatch",
            reason=(
                f"read_taskbar_and_shell_settings expected taskbar_auto_hide={spec.expect_auto_hide}, "
                f"got {auto_hide} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_alignment and align != spec.expect_alignment:
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="taskbar_alignment_mismatch",
            reason=(
                f"read_taskbar_and_shell_settings expected taskbar_alignment={spec.expect_alignment!r}, "
                f"got {align!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_show_file_extensions is not None and show_ext != spec.expect_show_file_extensions:
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="show_file_extensions_mismatch",
            reason=(
                f"read_taskbar_and_shell_settings expected show_file_extensions={spec.expect_show_file_extensions}, "
                f"got {show_ext} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_show_hidden_files is not None and show_hid != spec.expect_show_hidden_files:
        return ReadTaskbarAndShellSettingsOutcome(
            ok=False,
            status="assertion_failed",
            error_code="show_hidden_files_mismatch",
            reason=(
                f"read_taskbar_and_shell_settings expected show_hidden_files={spec.expect_show_hidden_files}, "
                f"got {show_hid} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadTaskbarAndShellSettingsOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_taskbar_and_shell_settings: edge={edge} ({tb_w}x{tb_h}px, auto_hide={auto_hide}, "
            f"align={align}, search={sb_mode}, show_ext={show_ext}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 75th Zero-Coordinate Primitive Milestone: read_cpu_and_memory_load
# ---------------------------------------------------------------------------

_READ_CPU_MEM_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "sample_window_ms",
        "expect_max_cpu_percent",
        "expect_max_memory_load_percent",
        "expect_min_available_ram_gib",
        "expect_pressure_level",
    )
)
_VALID_PRESSURE_LEVELS: frozenset[str] = frozenset(("", "normal", "elevated", "high"))


@dataclass(frozen=True, slots=True)
class ReadCpuAndMemoryLoadSpec:
    sample_window_ms: int = 0
    expect_max_cpu_percent: float | None = None
    expect_max_memory_load_percent: int | None = None
    expect_min_available_ram_gib: float | None = None
    expect_pressure_level: str = ""


_RCML_S0 = ReadCpuAndMemoryLoadSpec.sample_window_ms.__set__
_RCML_S1 = ReadCpuAndMemoryLoadSpec.expect_max_cpu_percent.__set__
_RCML_S2 = ReadCpuAndMemoryLoadSpec.expect_max_memory_load_percent.__set__
_RCML_S3 = ReadCpuAndMemoryLoadSpec.expect_min_available_ram_gib.__set__
_RCML_S4 = ReadCpuAndMemoryLoadSpec.expect_pressure_level.__set__


def _new_read_cpu_and_memory_load_spec(
    sample_window_ms: int = 0,
    expect_max_cpu_percent: float | None = None,
    expect_max_memory_load_percent: int | None = None,
    expect_min_available_ram_gib: float | None = None,
    expect_pressure_level: str = "",
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadCpuAndMemoryLoadSpec,
    _s0: Any = _RCML_S0,
    _s1: Any = _RCML_S1,
    _s2: Any = _RCML_S2,
    _s3: Any = _RCML_S3,
    _s4: Any = _RCML_S4,
) -> ReadCpuAndMemoryLoadSpec:
    obj = _new(_cls)
    _s0(obj, sample_window_ms)
    _s1(obj, expect_max_cpu_percent)
    _s2(obj, expect_max_memory_load_percent)
    _s3(obj, expect_min_available_ram_gib)
    _s4(obj, expect_pressure_level)
    return obj


@dataclass(slots=True)
class ReadCpuAndMemoryLoadOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    cpu_usage_percent: float = 0.0
    memory_load_percent: int = 0
    total_ram_gib: float = 0.0
    available_ram_gib: float = 0.0
    used_ram_gib: float = 0.0
    commit_used_gib: float = 0.0
    commit_limit_gib: float = 0.0
    commit_load_percent: float = 0.0
    kernel_paged_mb: float = 0.0
    kernel_nonpaged_mb: float = 0.0
    system_handle_count: int = 0
    system_process_count: int = 0
    system_thread_count: int = 0
    pressure_level: str = "unknown"
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "cpu_usage_percent": self.cpu_usage_percent,
            "memory_load_percent": self.memory_load_percent,
            "total_ram_gib": self.total_ram_gib,
            "available_ram_gib": self.available_ram_gib,
            "used_ram_gib": self.used_ram_gib,
            "commit_used_gib": self.commit_used_gib,
            "commit_limit_gib": self.commit_limit_gib,
            "commit_load_percent": self.commit_load_percent,
            "kernel_paged_mb": self.kernel_paged_mb,
            "kernel_nonpaged_mb": self.kernel_nonpaged_mb,
            "system_handle_count": self.system_handle_count,
            "system_process_count": self.system_process_count,
            "system_thread_count": self.system_thread_count,
            "pressure_level": self.pressure_level,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_cpu_and_memory_load_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadCpuAndMemoryLoadSpec:
    """Validates a `kind: 'read_cpu_and_memory_load'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_cpu_and_memory_load action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_cpu_and_memory_load"
        and kind_v.strip().lower() != "read_cpu_and_memory_load"
    ):
        raise ValueError("action kind must be 'read_cpu_and_memory_load'")
    if len(raw) == 1:
        return _new_read_cpu_and_memory_load_spec()
    if not (raw.keys() <= _READ_CPU_MEM_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_CPU_MEM_ALLOWED_FIELDS)
        raise ValueError(f"read_cpu_and_memory_load has unsupported fields: {', '.join(unknown)}")

    win_ms = 0
    if "sample_window_ms" in raw:
        v = raw["sample_window_ms"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 500:
                raise ValueError("read_cpu_and_memory_load.sample_window_ms must be an integer in [0, 500]")
            win_ms = v if type(v) is int else int(v)

    max_cpu: float | None = None
    if "expect_max_cpu_percent" in raw:
        v = raw["expect_max_cpu_percent"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError("read_cpu_and_memory_load.expect_max_cpu_percent must be a number in [0, 100]")
            else:
                fv = float(v)
            if fv < 0.0 or fv > 100.0:
                raise ValueError("read_cpu_and_memory_load.expect_max_cpu_percent must be a number in [0, 100]")
            max_cpu = fv

    max_mem: int | None = None
    if "expect_max_memory_load_percent" in raw:
        v = raw["expect_max_memory_load_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 100:
                raise ValueError(
                    "read_cpu_and_memory_load.expect_max_memory_load_percent must be an integer in [1, 100]"
                )
            max_mem = v if type(v) is int else int(v)

    min_ram: float | None = None
    if "expect_min_available_ram_gib" in raw:
        v = raw["expect_min_available_ram_gib"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError("read_cpu_and_memory_load.expect_min_available_ram_gib must be a number in (0, 16384]")
            else:
                fv = float(v)
            if fv <= 0.0 or fv > 16384.0:
                raise ValueError("read_cpu_and_memory_load.expect_min_available_ram_gib must be a number in (0, 16384]")
            min_ram = fv

    exp_pl = ""
    if "expect_pressure_level" in raw:
        v = raw["expect_pressure_level"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_cpu_and_memory_load.expect_pressure_level must be a string")
            exp_pl = v.strip().lower()
            if exp_pl not in _VALID_PRESSURE_LEVELS:
                raise ValueError("read_cpu_and_memory_load.expect_pressure_level must be normal, elevated, or high")

    return _new_read_cpu_and_memory_load_spec(win_ms, max_cpu, max_mem, min_ram, exp_pl)


def _default_native_cpu_and_memory_load(sample_window_ms: int) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_cpu_and_memory_load

        return read_win32_cpu_and_memory_load(sample_window_ms=sample_window_ms)
    except Exception:
        return None


async def execute_read_cpu_and_memory_load(
    spec: ReadCpuAndMemoryLoadSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_cpu_mem_fn: Callable[[int], dict[str, Any] | None] | None = None,
) -> ReadCpuAndMemoryLoadOutcome:
    """Executes `kind: 'read_cpu_and_memory_load'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_cpu_and_memory_load",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadCpuAndMemoryLoadOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_cpu_and_memory_load blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_cpu_mem_fn if native_cpu_mem_fn is not None else _default_native_cpu_and_memory_load
    raw = await asyncio.to_thread(reader, spec.sample_window_ms)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="unavailable",
            error_code="cpu_memory_load_unavailable",
            reason=f"read_cpu_and_memory_load: Win32 CPU/memory API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    cpu_pct = round(max(0.0, min(100.0, float(raw.get("cpu_usage_percent") or 0.0))), 1)
    mem_load = max(0, min(100, int(raw.get("memory_load_percent") or 0)))
    tot_gib = round(max(0.0, float(raw.get("total_ram_gib") or 0.0)), 2)
    avail_gib = round(max(0.0, float(raw.get("available_ram_gib") or 0.0)), 2)
    used_gib = round(max(0.0, float(raw.get("used_ram_gib") or max(0.0, tot_gib - avail_gib))), 2)
    com_u = round(max(0.0, float(raw.get("commit_used_gib") or 0.0)), 2)
    com_l = round(max(0.0, float(raw.get("commit_limit_gib") or 0.0)), 2)
    com_p = round(max(0.0, min(100.0, float(raw.get("commit_load_percent") or 0.0))), 1)
    kp_mb = round(max(0.0, float(raw.get("kernel_paged_mb") or 0.0)), 1)
    knp_mb = round(max(0.0, float(raw.get("kernel_nonpaged_mb") or 0.0)), 1)
    handles = max(0, int(raw.get("system_handle_count") or 0))
    procs = max(0, int(raw.get("system_process_count") or 0))
    threads = max(0, int(raw.get("system_thread_count") or 0))
    pressure = str(raw.get("pressure_level") or "normal").lower()
    elapsed = _ms()

    common: dict[str, Any] = {
        "cpu_usage_percent": cpu_pct,
        "memory_load_percent": mem_load,
        "total_ram_gib": tot_gib,
        "available_ram_gib": avail_gib,
        "used_ram_gib": used_gib,
        "commit_used_gib": com_u,
        "commit_limit_gib": com_l,
        "commit_load_percent": com_p,
        "kernel_paged_mb": kp_mb,
        "kernel_nonpaged_mb": knp_mb,
        "system_handle_count": handles,
        "system_process_count": procs,
        "system_thread_count": threads,
        "pressure_level": pressure,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_max_cpu_percent is not None and cpu_pct > spec.expect_max_cpu_percent:
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cpu_usage_above_max",
            reason=(
                f"read_cpu_and_memory_load expected cpu_usage_percent <= {spec.expect_max_cpu_percent}%, "
                f"got {cpu_pct}% ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_max_memory_load_percent is not None and mem_load > spec.expect_max_memory_load_percent:
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="assertion_failed",
            error_code="memory_load_above_max",
            reason=(
                f"read_cpu_and_memory_load expected memory_load_percent <= {spec.expect_max_memory_load_percent}%, "
                f"got {mem_load}% ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_min_available_ram_gib is not None and avail_gib < spec.expect_min_available_ram_gib:
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="assertion_failed",
            error_code="available_ram_below_min",
            reason=(
                f"read_cpu_and_memory_load expected available_ram_gib >= {spec.expect_min_available_ram_gib}, "
                f"got {avail_gib} GiB ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_pressure_level and pressure != spec.expect_pressure_level:
        return ReadCpuAndMemoryLoadOutcome(
            ok=False,
            status="assertion_failed",
            error_code="pressure_level_mismatch",
            reason=(
                f"read_cpu_and_memory_load expected pressure_level={spec.expect_pressure_level!r}, "
                f"got {pressure!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadCpuAndMemoryLoadOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_cpu_and_memory_load: cpu={cpu_pct}%, mem={mem_load}% ({avail_gib}/{tot_gib} GiB free), "
            f"commit={com_p}%, procs={procs}, pressure={pressure} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 76th Zero-Coordinate Primitive: read_startup_and_boot_performance
# ---------------------------------------------------------------------------

_READ_STARTUP_BOOT_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "expect_boot_mode",
        "expect_firmware_type",
        "expect_fast_startup_enabled",
        "expect_hibernation_enabled",
        "expect_min_uptime_seconds",
        "expect_ready_for_normal_automation",
    )
)
_VALID_BOOT_MODES: frozenset[str] = frozenset(("", "normal", "safe_mode", "safe_mode_with_network"))
_VALID_FIRMWARE_TYPES: frozenset[str] = frozenset(("", "uefi", "bios"))


@dataclass(frozen=True, slots=True)
class ReadStartupAndBootPerformanceSpec:
    expect_boot_mode: str = ""
    expect_firmware_type: str = ""
    expect_fast_startup_enabled: bool | None = None
    expect_hibernation_enabled: bool | None = None
    expect_min_uptime_seconds: int | None = None
    expect_ready_for_normal_automation: bool | None = None


_RSBP_S0 = ReadStartupAndBootPerformanceSpec.expect_boot_mode.__set__
_RSBP_S1 = ReadStartupAndBootPerformanceSpec.expect_firmware_type.__set__
_RSBP_S2 = ReadStartupAndBootPerformanceSpec.expect_fast_startup_enabled.__set__
_RSBP_S3 = ReadStartupAndBootPerformanceSpec.expect_hibernation_enabled.__set__
_RSBP_S4 = ReadStartupAndBootPerformanceSpec.expect_min_uptime_seconds.__set__
_RSBP_S5 = ReadStartupAndBootPerformanceSpec.expect_ready_for_normal_automation.__set__


def _new_read_startup_and_boot_performance_spec(
    expect_boot_mode: str = "",
    expect_firmware_type: str = "",
    expect_fast_startup_enabled: bool | None = None,
    expect_hibernation_enabled: bool | None = None,
    expect_min_uptime_seconds: int | None = None,
    expect_ready_for_normal_automation: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadStartupAndBootPerformanceSpec,
    _s0: Any = _RSBP_S0,
    _s1: Any = _RSBP_S1,
    _s2: Any = _RSBP_S2,
    _s3: Any = _RSBP_S3,
    _s4: Any = _RSBP_S4,
    _s5: Any = _RSBP_S5,
) -> ReadStartupAndBootPerformanceSpec:
    obj = _new(_cls)
    _s0(obj, expect_boot_mode)
    _s1(obj, expect_firmware_type)
    _s2(obj, expect_fast_startup_enabled)
    _s3(obj, expect_hibernation_enabled)
    _s4(obj, expect_min_uptime_seconds)
    _s5(obj, expect_ready_for_normal_automation)
    return obj


@dataclass(slots=True)
class ReadStartupAndBootPerformanceOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    boot_mode: str = "unknown"
    is_normal_boot: bool = False
    firmware_type: str = "unknown"
    secure_boot_enabled: bool | None = None
    uptime_seconds: int = 0
    uptime_hours: float = 0.0
    unbiased_active_seconds: int = 0
    total_sleep_seconds: int = 0
    last_boot_utc_iso: str = ""
    has_slept_since_boot: bool = False
    seconds_since_last_wake: int | None = None
    fast_startup_supported: bool = False
    fast_startup_enabled: bool | None = None
    hibernation_enabled: bool = False
    modern_standby_supported: bool = False
    sleep_states_supported: list[str] = field(default_factory=list)
    ready_for_normal_automation: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "boot_mode": self.boot_mode,
            "is_normal_boot": self.is_normal_boot,
            "firmware_type": self.firmware_type,
            "secure_boot_enabled": self.secure_boot_enabled,
            "uptime_seconds": self.uptime_seconds,
            "uptime_hours": self.uptime_hours,
            "unbiased_active_seconds": self.unbiased_active_seconds,
            "total_sleep_seconds": self.total_sleep_seconds,
            "last_boot_utc_iso": self.last_boot_utc_iso,
            "has_slept_since_boot": self.has_slept_since_boot,
            "seconds_since_last_wake": self.seconds_since_last_wake,
            "fast_startup_supported": self.fast_startup_supported,
            "fast_startup_enabled": self.fast_startup_enabled,
            "hibernation_enabled": self.hibernation_enabled,
            "modern_standby_supported": self.modern_standby_supported,
            "sleep_states_supported": list(self.sleep_states_supported),
            "ready_for_normal_automation": self.ready_for_normal_automation,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_startup_and_boot_performance_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadStartupAndBootPerformanceSpec:
    """Validates a `kind: 'read_startup_and_boot_performance'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_startup_and_boot_performance action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_startup_and_boot_performance"
        and kind_v.strip().lower() != "read_startup_and_boot_performance"
    ):
        raise ValueError("action kind must be 'read_startup_and_boot_performance'")
    if len(raw) == 1:
        return _new_read_startup_and_boot_performance_spec()
    if not (raw.keys() <= _READ_STARTUP_BOOT_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_STARTUP_BOOT_ALLOWED_FIELDS)
        raise ValueError(f"read_startup_and_boot_performance has unsupported fields: {', '.join(unknown)}")

    exp_bm = ""
    if "expect_boot_mode" in raw:
        v = raw["expect_boot_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_startup_and_boot_performance.expect_boot_mode must be a string")
            exp_bm = v if v in _VALID_BOOT_MODES else v.strip().lower()
            if exp_bm not in _VALID_BOOT_MODES:
                raise ValueError(
                    "read_startup_and_boot_performance.expect_boot_mode must be normal, safe_mode, or safe_mode_with_network"
                )

    exp_fw = ""
    if "expect_firmware_type" in raw:
        v = raw["expect_firmware_type"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_startup_and_boot_performance.expect_firmware_type must be a string")
            exp_fw = v if v in _VALID_FIRMWARE_TYPES else v.strip().lower()
            if exp_fw not in _VALID_FIRMWARE_TYPES:
                raise ValueError("read_startup_and_boot_performance.expect_firmware_type must be uefi or bios")

    exp_fs: bool | None = None
    if "expect_fast_startup_enabled" in raw:
        exp_fs = raw["expect_fast_startup_enabled"]
        if exp_fs is not None and type(exp_fs) is not bool:
            raise ValueError("read_startup_and_boot_performance.expect_fast_startup_enabled must be a boolean")

    exp_hb: bool | None = None
    if "expect_hibernation_enabled" in raw:
        exp_hb = raw["expect_hibernation_enabled"]
        if exp_hb is not None and type(exp_hb) is not bool:
            raise ValueError("read_startup_and_boot_performance.expect_hibernation_enabled must be a boolean")

    min_up: int | None = None
    if "expect_min_uptime_seconds" in raw:
        v = raw["expect_min_uptime_seconds"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 315_360_000:
                raise ValueError(
                    "read_startup_and_boot_performance.expect_min_uptime_seconds must be an integer in [0, 315360000]"
                )
            min_up = v if type(v) is int else int(v)

    exp_rdy: bool | None = None
    if "expect_ready_for_normal_automation" in raw:
        exp_rdy = raw["expect_ready_for_normal_automation"]
        if exp_rdy is not None and type(exp_rdy) is not bool:
            raise ValueError("read_startup_and_boot_performance.expect_ready_for_normal_automation must be a boolean")

    return _new_read_startup_and_boot_performance_spec(exp_bm, exp_fw, exp_fs, exp_hb, min_up, exp_rdy)


def _default_native_startup_and_boot_performance() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_startup_and_boot_performance

        return read_win32_startup_and_boot_performance()
    except Exception:
        return None


async def execute_read_startup_and_boot_performance(
    spec: ReadStartupAndBootPerformanceSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_boot_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadStartupAndBootPerformanceOutcome:
    """Executes `kind: 'read_startup_and_boot_performance'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_startup_and_boot_performance",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadStartupAndBootPerformanceOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_startup_and_boot_performance blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_boot_fn if native_boot_fn is not None else _default_native_startup_and_boot_performance
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="unavailable",
            error_code="startup_boot_unavailable",
            reason=f"read_startup_and_boot_performance: Win32 boot/power API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    bm = str(raw.get("boot_mode") or "unknown").lower()
    is_norm = bool(raw.get("is_normal_boot", bm == "normal"))
    fw = str(raw.get("firmware_type") or "unknown").lower()
    sb_raw = raw.get("secure_boot_enabled")
    sb = bool(sb_raw) if isinstance(sb_raw, bool) else None
    up_s = max(0, int(raw.get("uptime_seconds") or 0))
    up_h = round(max(0.0, float(raw.get("uptime_hours") or (up_s / 3600.0))), 2)
    act_s = max(0, int(raw.get("unbiased_active_seconds") or up_s))
    slp_s = max(0, int(raw.get("total_sleep_seconds") or max(0, up_s - act_s)))
    boot_iso = str(raw.get("last_boot_utc_iso") or "")[:32]
    slept = bool(raw.get("has_slept_since_boot", False))
    wake_raw = raw.get("seconds_since_last_wake")
    since_wake = max(0, int(wake_raw)) if (isinstance(wake_raw, int) and not isinstance(wake_raw, bool)) else None
    fs_sup = bool(raw.get("fast_startup_supported", False))
    fs_en_raw = raw.get("fast_startup_enabled")
    fs_en = bool(fs_en_raw) if isinstance(fs_en_raw, bool) else None
    hib_en = bool(raw.get("hibernation_enabled", False))
    ms_sup = bool(raw.get("modern_standby_supported", False))
    states = [str(x)[:8] for x in (raw.get("sleep_states_supported") or [])][:10]
    rdy = bool(raw.get("ready_for_normal_automation", is_norm and up_s >= 15))
    elapsed = _ms()

    common: dict[str, Any] = {
        "boot_mode": bm,
        "is_normal_boot": is_norm,
        "firmware_type": fw,
        "secure_boot_enabled": sb,
        "uptime_seconds": up_s,
        "uptime_hours": up_h,
        "unbiased_active_seconds": act_s,
        "total_sleep_seconds": slp_s,
        "last_boot_utc_iso": boot_iso,
        "has_slept_since_boot": slept,
        "seconds_since_last_wake": since_wake,
        "fast_startup_supported": fs_sup,
        "fast_startup_enabled": fs_en,
        "hibernation_enabled": hib_en,
        "modern_standby_supported": ms_sup,
        "sleep_states_supported": states,
        "ready_for_normal_automation": rdy,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_boot_mode and bm != spec.expect_boot_mode:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="boot_mode_mismatch",
            reason=f"read_startup_and_boot_performance expected boot_mode={spec.expect_boot_mode!r}, got {bm!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_firmware_type and fw != spec.expect_firmware_type:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="firmware_type_mismatch",
            reason=f"read_startup_and_boot_performance expected firmware_type={spec.expect_firmware_type!r}, got {fw!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_fast_startup_enabled is not None and fs_en != spec.expect_fast_startup_enabled:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="fast_startup_mismatch",
            reason=f"read_startup_and_boot_performance expected fast_startup_enabled={spec.expect_fast_startup_enabled}, got {fs_en} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_hibernation_enabled is not None and hib_en != spec.expect_hibernation_enabled:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="hibernation_mismatch",
            reason=f"read_startup_and_boot_performance expected hibernation_enabled={spec.expect_hibernation_enabled}, got {hib_en} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_min_uptime_seconds is not None and up_s < spec.expect_min_uptime_seconds:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="uptime_below_min",
            reason=f"read_startup_and_boot_performance expected uptime_seconds >= {spec.expect_min_uptime_seconds}, got {up_s} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_ready_for_normal_automation is not None and rdy != spec.expect_ready_for_normal_automation:
        return ReadStartupAndBootPerformanceOutcome(
            ok=False,
            status="assertion_failed",
            error_code="boot_readiness_mismatch",
            reason=f"read_startup_and_boot_performance expected ready_for_normal_automation={spec.expect_ready_for_normal_automation}, got {rdy} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadStartupAndBootPerformanceOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_startup_and_boot_performance: boot={bm}, fw={fw}, uptime={up_h}h ({up_s}s), "
            f"fast_startup={fs_en}, hiber={hib_en}, slept={slept} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 77th Zero-Coordinate Primitive: read_usb_and_storage_topology
# ---------------------------------------------------------------------------

_READ_STORAGE_TOPO_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "drive",
        "include_network",
        "expect_system_drive_ssd",
        "expect_has_removable_usb",
        "expect_filesystem",
        "expect_bus_type",
        "expect_min_fixed_drives",
    )
)
_VALID_STORAGE_FS: frozenset[str] = frozenset(("", "ntfs", "fat32", "exfat", "refs"))
_VALID_STORAGE_BUS: frozenset[str] = frozenset(
    ("", "nvme", "sata", "usb", "scsi", "ata", "virtual", "file_backed_virtual", "raid", "sd", "mmc", "spaces", "sas")
)


@dataclass(frozen=True, slots=True)
class ReadUsbAndStorageTopologySpec:
    drive: str = ""
    include_network: bool = False
    expect_system_drive_ssd: bool | None = None
    expect_has_removable_usb: bool | None = None
    expect_filesystem: str = ""
    expect_bus_type: str = ""
    expect_min_fixed_drives: int | None = None


_RUST_S0 = ReadUsbAndStorageTopologySpec.drive.__set__
_RUST_S1 = ReadUsbAndStorageTopologySpec.include_network.__set__
_RUST_S2 = ReadUsbAndStorageTopologySpec.expect_system_drive_ssd.__set__
_RUST_S3 = ReadUsbAndStorageTopologySpec.expect_has_removable_usb.__set__
_RUST_S4 = ReadUsbAndStorageTopologySpec.expect_filesystem.__set__
_RUST_S5 = ReadUsbAndStorageTopologySpec.expect_bus_type.__set__
_RUST_S6 = ReadUsbAndStorageTopologySpec.expect_min_fixed_drives.__set__


def _new_read_usb_and_storage_topology_spec(
    drive: str = "",
    include_network: bool = False,
    expect_system_drive_ssd: bool | None = None,
    expect_has_removable_usb: bool | None = None,
    expect_filesystem: str = "",
    expect_bus_type: str = "",
    expect_min_fixed_drives: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadUsbAndStorageTopologySpec,
    _s0: Any = _RUST_S0,
    _s1: Any = _RUST_S1,
    _s2: Any = _RUST_S2,
    _s3: Any = _RUST_S3,
    _s4: Any = _RUST_S4,
    _s5: Any = _RUST_S5,
    _s6: Any = _RUST_S6,
) -> ReadUsbAndStorageTopologySpec:
    obj = _new(_cls)
    _s0(obj, drive)
    _s1(obj, include_network)
    _s2(obj, expect_system_drive_ssd)
    _s3(obj, expect_has_removable_usb)
    _s4(obj, expect_filesystem)
    _s5(obj, expect_bus_type)
    _s6(obj, expect_min_fixed_drives)
    return obj


@dataclass(slots=True)
class ReadUsbAndStorageTopologyOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    volume_count: int = 0
    fixed_count: int = 0
    removable_count: int = 0
    network_count: int = 0
    ssd_count: int = 0
    hdd_count: int = 0
    nvme_count: int = 0
    usb_storage_count: int = 0
    system_drive: str = ""
    system_drive_media: str = "unknown"
    system_drive_bus: str = "unknown"
    system_drive_filesystem: str = ""
    has_removable_usb_drive: bool = False
    volumes: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "volume_count": self.volume_count,
            "fixed_count": self.fixed_count,
            "removable_count": self.removable_count,
            "network_count": self.network_count,
            "ssd_count": self.ssd_count,
            "hdd_count": self.hdd_count,
            "nvme_count": self.nvme_count,
            "usb_storage_count": self.usb_storage_count,
            "system_drive": self.system_drive,
            "system_drive_media": self.system_drive_media,
            "system_drive_bus": self.system_drive_bus,
            "system_drive_filesystem": self.system_drive_filesystem,
            "has_removable_usb_drive": self.has_removable_usb_drive,
            "volumes": list(self.volumes),
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_usb_and_storage_topology_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadUsbAndStorageTopologySpec:
    """Validates a `kind: 'read_usb_and_storage_topology'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_usb_and_storage_topology action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_usb_and_storage_topology"
        and kind_v.strip().lower() != "read_usb_and_storage_topology"
    ):
        raise ValueError("action kind must be 'read_usb_and_storage_topology'")
    if len(raw) == 1:
        return _new_read_usb_and_storage_topology_spec()
    if not (raw.keys() <= _READ_STORAGE_TOPO_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_STORAGE_TOPO_ALLOWED_FIELDS)
        raise ValueError(f"read_usb_and_storage_topology has unsupported fields: {', '.join(unknown)}")

    drv_norm = ""
    if "drive" in raw:
        v = raw["drive"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_usb_and_storage_topology.drive must be a string")
            if len(v) == 1 and "A" <= v <= "Z":
                drv_norm = f"{v}:"
            elif len(v) == 2 and v[1] == ":" and "A" <= v[0] <= "Z":
                drv_norm = v
            else:
                c = v.strip().upper().rstrip("\\/:")
                if c:
                    if len(c) != 1 or not ("A" <= c <= "Z"):
                        raise ValueError("read_usb_and_storage_topology.drive must be a single drive letter (e.g. 'C:')")
                    drv_norm = f"{c}:"

    inc_net = False
    if "include_network" in raw:
        inc_net = raw["include_network"]
        if type(inc_net) is not bool:
            raise ValueError("read_usb_and_storage_topology.include_network must be a boolean")

    exp_ssd: bool | None = None
    if "expect_system_drive_ssd" in raw:
        exp_ssd = raw["expect_system_drive_ssd"]
        if exp_ssd is not None and type(exp_ssd) is not bool:
            raise ValueError("read_usb_and_storage_topology.expect_system_drive_ssd must be a boolean")

    exp_usb: bool | None = None
    if "expect_has_removable_usb" in raw:
        exp_usb = raw["expect_has_removable_usb"]
        if exp_usb is not None and type(exp_usb) is not bool:
            raise ValueError("read_usb_and_storage_topology.expect_has_removable_usb must be a boolean")

    exp_fs = ""
    if "expect_filesystem" in raw:
        v = raw["expect_filesystem"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_usb_and_storage_topology.expect_filesystem must be a string")
            exp_fs = v if v in _VALID_STORAGE_FS else v.strip().lower()
            if exp_fs not in _VALID_STORAGE_FS:
                raise ValueError("read_usb_and_storage_topology.expect_filesystem must be ntfs, fat32, exfat, or refs")

    exp_bus = ""
    if "expect_bus_type" in raw:
        v = raw["expect_bus_type"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_usb_and_storage_topology.expect_bus_type must be a string")
            exp_bus = v if v in _VALID_STORAGE_BUS else v.strip().lower()
            if exp_bus not in _VALID_STORAGE_BUS:
                raise ValueError(
                    f"read_usb_and_storage_topology.expect_bus_type must be one of {sorted(x for x in _VALID_STORAGE_BUS if x)}"
                )

    min_fix: int | None = None
    if "expect_min_fixed_drives" in raw:
        v = raw["expect_min_fixed_drives"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 26:
                raise ValueError("read_usb_and_storage_topology.expect_min_fixed_drives must be an integer in [0, 26]")
            min_fix = v if type(v) is int else int(v)

    return _new_read_usb_and_storage_topology_spec(drv_norm, inc_net, exp_ssd, exp_usb, exp_fs, exp_bus, min_fix)


def _default_native_usb_and_storage_topology(drive: str, include_network: bool) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_usb_and_storage_topology

        return read_win32_usb_and_storage_topology(drive=drive, include_network=include_network)
    except Exception:
        return None


async def execute_read_usb_and_storage_topology(
    spec: ReadUsbAndStorageTopologySpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_storage_fn: Callable[[str, bool], dict[str, Any] | None] | None = None,
) -> ReadUsbAndStorageTopologyOutcome:
    """Executes `kind: 'read_usb_and_storage_topology'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadUsbAndStorageTopologyOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_usb_and_storage_topology",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadUsbAndStorageTopologyOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_usb_and_storage_topology blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_storage_fn if native_storage_fn is not None else _default_native_usb_and_storage_topology
    raw = await asyncio.to_thread(reader, spec.drive, spec.include_network)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadUsbAndStorageTopologyOutcome(
            ok=False,
            status="unavailable",
            error_code="storage_topology_unavailable",
            reason=f"read_usb_and_storage_topology: Win32 storage topology API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    vols = [v for v in (raw.get("volumes") or []) if isinstance(v, dict)][:26]
    v_cnt = max(0, int(raw.get("volume_count") or len(vols)))
    fix_cnt = max(0, int(raw.get("fixed_count") or 0))
    rem_cnt = max(0, int(raw.get("removable_count") or 0))
    net_cnt = max(0, int(raw.get("network_count") or 0))
    ssd_cnt = max(0, int(raw.get("ssd_count") or 0))
    hdd_cnt = max(0, int(raw.get("hdd_count") or 0))
    nvme_cnt = max(0, int(raw.get("nvme_count") or 0))
    usb_cnt = max(0, int(raw.get("usb_storage_count") or 0))
    sys_drv = str(raw.get("system_drive") or "")[:4]
    sys_med = str(raw.get("system_drive_media") or "unknown").lower()
    sys_bus = str(raw.get("system_drive_bus") or "unknown").lower()
    sys_fs = str(raw.get("system_drive_filesystem") or "")[:24]
    has_usb = bool(raw.get("has_removable_usb_drive", usb_cnt > 0))
    elapsed = _ms()

    common: dict[str, Any] = {
        "volume_count": v_cnt,
        "fixed_count": fix_cnt,
        "removable_count": rem_cnt,
        "network_count": net_cnt,
        "ssd_count": ssd_cnt,
        "hdd_count": hdd_cnt,
        "nvme_count": nvme_cnt,
        "usb_storage_count": usb_cnt,
        "system_drive": sys_drv,
        "system_drive_media": sys_med,
        "system_drive_bus": sys_bus,
        "system_drive_filesystem": sys_fs,
        "has_removable_usb_drive": has_usb,
        "volumes": vols,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_system_drive_ssd is not None and (sys_med == "ssd") != spec.expect_system_drive_ssd:
        return ReadUsbAndStorageTopologyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="system_drive_media_mismatch",
            reason=f"read_usb_and_storage_topology expected system_drive_ssd={spec.expect_system_drive_ssd}, got media={sys_med!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_has_removable_usb is not None and has_usb != spec.expect_has_removable_usb:
        return ReadUsbAndStorageTopologyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="removable_usb_mismatch",
            reason=f"read_usb_and_storage_topology expected has_removable_usb_drive={spec.expect_has_removable_usb}, got {has_usb} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_filesystem:
        if not any(str(v.get("filesystem") or "").lower() == spec.expect_filesystem for v in vols):
            return ReadUsbAndStorageTopologyOutcome(
                ok=False,
                status="assertion_failed",
                error_code="storage_filesystem_mismatch",
                reason=f"read_usb_and_storage_topology expected volume with filesystem={spec.expect_filesystem!r} ({elapsed:.2f} ms)",
                **common,
            )
    if spec.expect_bus_type:
        if not any(str(v.get("bus_type") or "").lower() == spec.expect_bus_type for v in vols):
            return ReadUsbAndStorageTopologyOutcome(
                ok=False,
                status="assertion_failed",
                error_code="storage_bus_type_mismatch",
                reason=f"read_usb_and_storage_topology expected volume with bus_type={spec.expect_bus_type!r} ({elapsed:.2f} ms)",
                **common,
            )
    if spec.expect_min_fixed_drives is not None and fix_cnt < spec.expect_min_fixed_drives:
        return ReadUsbAndStorageTopologyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="fixed_drives_below_min",
            reason=f"read_usb_and_storage_topology expected fixed_count >= {spec.expect_min_fixed_drives}, got {fix_cnt} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadUsbAndStorageTopologyOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_usb_and_storage_topology: {v_cnt} volume(s) (fixed={fix_cnt}, ssd={ssd_cnt}, hdd={hdd_cnt}, "
            f"nvme={nvme_cnt}, usb={usb_cnt}), sys={sys_drv}({sys_med}/{sys_bus}/{sys_fs}) in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 78th Zero-Coordinate Primitive: read_display_dpi_and_scaling_profile
# ---------------------------------------------------------------------------

_READ_DPI_SCALING_ALLOWED_FIELDS: frozenset[str] = frozenset(
    (
        "kind",
        "expect_per_monitor_v2",
        "expect_primary_scale_percent",
        "expect_max_scale_percent",
        "expect_mixed_dpi_active",
        "expect_fractional_scaling",
        "expect_coordinate_mapping_safe",
    )
)


@dataclass(frozen=True, slots=True)
class ReadDisplayDpiAndScalingProfileSpec:
    expect_per_monitor_v2: bool | None = None
    expect_primary_scale_percent: int | None = None
    expect_max_scale_percent: int | None = None
    expect_mixed_dpi_active: bool | None = None
    expect_fractional_scaling: bool | None = None
    expect_coordinate_mapping_safe: bool | None = None


_RDDS_S0 = ReadDisplayDpiAndScalingProfileSpec.expect_per_monitor_v2.__set__
_RDDS_S1 = ReadDisplayDpiAndScalingProfileSpec.expect_primary_scale_percent.__set__
_RDDS_S2 = ReadDisplayDpiAndScalingProfileSpec.expect_max_scale_percent.__set__
_RDDS_S3 = ReadDisplayDpiAndScalingProfileSpec.expect_mixed_dpi_active.__set__
_RDDS_S4 = ReadDisplayDpiAndScalingProfileSpec.expect_fractional_scaling.__set__
_RDDS_S5 = ReadDisplayDpiAndScalingProfileSpec.expect_coordinate_mapping_safe.__set__


def _new_read_display_dpi_and_scaling_profile_spec(
    expect_per_monitor_v2: bool | None = None,
    expect_primary_scale_percent: int | None = None,
    expect_max_scale_percent: int | None = None,
    expect_mixed_dpi_active: bool | None = None,
    expect_fractional_scaling: bool | None = None,
    expect_coordinate_mapping_safe: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDisplayDpiAndScalingProfileSpec,
    _s0: Any = _RDDS_S0,
    _s1: Any = _RDDS_S1,
    _s2: Any = _RDDS_S2,
    _s3: Any = _RDDS_S3,
    _s4: Any = _RDDS_S4,
    _s5: Any = _RDDS_S5,
) -> ReadDisplayDpiAndScalingProfileSpec:
    obj = _new(_cls)
    _s0(obj, expect_per_monitor_v2)
    _s1(obj, expect_primary_scale_percent)
    _s2(obj, expect_max_scale_percent)
    _s3(obj, expect_mixed_dpi_active)
    _s4(obj, expect_fractional_scaling)
    _s5(obj, expect_coordinate_mapping_safe)
    return obj


@dataclass(slots=True)
class ReadDisplayDpiAndScalingProfileOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    process_dpi_awareness: str = "unknown"
    is_per_monitor_v2: bool = False
    system_dpi: int = 96
    system_scale_percent: int = 100
    monitor_count: int = 0
    primary_effective_dpi: int = 96
    primary_scale_percent: int = 100
    primary_raw_dpi: int = 96
    min_scale_percent: int = 100
    max_scale_percent: int = 100
    any_fractional_scaling: bool = False
    mixed_dpi_active: bool = False
    virtual_desktop_rect_px: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    coordinate_mapping_safe: bool = False
    monitors: list[dict[str, Any]] = field(default_factory=list)
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    blocked_by_emergency_stop: bool = False
    elapsed_ms: float = 0.0
    last_uia: UiaSnapshotMessage | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "process_dpi_awareness": self.process_dpi_awareness,
            "is_per_monitor_v2": self.is_per_monitor_v2,
            "system_dpi": self.system_dpi,
            "system_scale_percent": self.system_scale_percent,
            "monitor_count": self.monitor_count,
            "primary_effective_dpi": self.primary_effective_dpi,
            "primary_scale_percent": self.primary_scale_percent,
            "primary_raw_dpi": self.primary_raw_dpi,
            "min_scale_percent": self.min_scale_percent,
            "max_scale_percent": self.max_scale_percent,
            "any_fractional_scaling": self.any_fractional_scaling,
            "mixed_dpi_active": self.mixed_dpi_active,
            "virtual_desktop_rect_px": list(self.virtual_desktop_rect_px),
            "coordinate_mapping_safe": self.coordinate_mapping_safe,
            "monitors": list(self.monitors),
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_display_dpi_and_scaling_profile_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadDisplayDpiAndScalingProfileSpec:
    """Validates a `kind: 'read_display_dpi_and_scaling_profile'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_display_dpi_and_scaling_profile action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_display_dpi_and_scaling_profile"
        and kind_v.strip().lower() != "read_display_dpi_and_scaling_profile"
    ):
        raise ValueError("action kind must be 'read_display_dpi_and_scaling_profile'")
    if len(raw) == 1:
        return _new_read_display_dpi_and_scaling_profile_spec()
    if not (raw.keys() <= _READ_DPI_SCALING_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_DPI_SCALING_ALLOWED_FIELDS)
        raise ValueError(f"read_display_dpi_and_scaling_profile has unsupported fields: {', '.join(unknown)}")

    exp_pmv2: bool | None = None
    if "expect_per_monitor_v2" in raw:
        exp_pmv2 = raw["expect_per_monitor_v2"]
        if exp_pmv2 is not None and type(exp_pmv2) is not bool:
            raise ValueError("read_display_dpi_and_scaling_profile.expect_per_monitor_v2 must be a boolean")

    exp_pri_s: int | None = None
    if "expect_primary_scale_percent" in raw:
        v = raw["expect_primary_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 500:
                raise ValueError(
                    "read_display_dpi_and_scaling_profile.expect_primary_scale_percent must be an integer in [50, 500]"
                )
            exp_pri_s = v if type(v) is int else int(v)

    exp_max_s: int | None = None
    if "expect_max_scale_percent" in raw:
        v = raw["expect_max_scale_percent"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 500:
                raise ValueError(
                    "read_display_dpi_and_scaling_profile.expect_max_scale_percent must be an integer in [50, 500]"
                )
            exp_max_s = v if type(v) is int else int(v)

    exp_mix: bool | None = None
    if "expect_mixed_dpi_active" in raw:
        exp_mix = raw["expect_mixed_dpi_active"]
        if exp_mix is not None and type(exp_mix) is not bool:
            raise ValueError("read_display_dpi_and_scaling_profile.expect_mixed_dpi_active must be a boolean")

    exp_frac: bool | None = None
    if "expect_fractional_scaling" in raw:
        exp_frac = raw["expect_fractional_scaling"]
        if exp_frac is not None and type(exp_frac) is not bool:
            raise ValueError("read_display_dpi_and_scaling_profile.expect_fractional_scaling must be a boolean")

    exp_safe: bool | None = None
    if "expect_coordinate_mapping_safe" in raw:
        exp_safe = raw["expect_coordinate_mapping_safe"]
        if exp_safe is not None and type(exp_safe) is not bool:
            raise ValueError("read_display_dpi_and_scaling_profile.expect_coordinate_mapping_safe must be a boolean")

    return _new_read_display_dpi_and_scaling_profile_spec(exp_pmv2, exp_pri_s, exp_max_s, exp_mix, exp_frac, exp_safe)


def _default_native_display_dpi_and_scaling_profile() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_display_dpi_and_scaling_profile

        return read_win32_display_dpi_and_scaling_profile()
    except Exception:
        return None


async def execute_read_display_dpi_and_scaling_profile(
    spec: ReadDisplayDpiAndScalingProfileSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_dpi_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadDisplayDpiAndScalingProfileOutcome:
    """Executes `kind: 'read_display_dpi_and_scaling_profile'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_display_dpi_and_scaling_profile",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDisplayDpiAndScalingProfileOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_display_dpi_and_scaling_profile blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = native_dpi_fn if native_dpi_fn is not None else _default_native_display_dpi_and_scaling_profile
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="unavailable",
            error_code="dpi_scaling_unavailable",
            reason=f"read_display_dpi_and_scaling_profile: Win32 DPI API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    mons = [m for m in (raw.get("monitors") or []) if isinstance(m, dict)][:32]
    aware_s = str(raw.get("process_dpi_awareness") or "unknown").lower()
    pmv2 = bool(raw.get("is_per_monitor_v2", aware_s == "per_monitor_v2"))
    sys_dpi = max(48, int(raw.get("system_dpi") or 96))
    sys_sc = max(50, int(raw.get("system_scale_percent") or round(sys_dpi * 100.0 / 96.0)))
    m_cnt = max(0, int(raw.get("monitor_count") or len(mons)))
    pri_dpi = max(48, int(raw.get("primary_effective_dpi") or sys_dpi))
    pri_sc = max(50, int(raw.get("primary_scale_percent") or sys_sc))
    pri_raw = max(48, int(raw.get("primary_raw_dpi") or pri_dpi))
    min_sc = max(50, int(raw.get("min_scale_percent") or pri_sc))
    max_sc = max(50, int(raw.get("max_scale_percent") or pri_sc))
    any_frac = bool(raw.get("any_fractional_scaling", (pri_sc % 100) != 0))
    mixed = bool(raw.get("mixed_dpi_active", min_sc != max_sc))
    vrect_raw = raw.get("virtual_desktop_rect_px")
    vrect = [int(x) for x in vrect_raw[:4]] if isinstance(vrect_raw, (list, tuple)) and len(vrect_raw) >= 4 else [0, 0, 0, 0]
    safe = bool(raw.get("coordinate_mapping_safe", pmv2 or (not mixed and max_sc == 100)))
    elapsed = _ms()

    common: dict[str, Any] = {
        "process_dpi_awareness": aware_s,
        "is_per_monitor_v2": pmv2,
        "system_dpi": sys_dpi,
        "system_scale_percent": sys_sc,
        "monitor_count": m_cnt,
        "primary_effective_dpi": pri_dpi,
        "primary_scale_percent": pri_sc,
        "primary_raw_dpi": pri_raw,
        "min_scale_percent": min_sc,
        "max_scale_percent": max_sc,
        "any_fractional_scaling": any_frac,
        "mixed_dpi_active": mixed,
        "virtual_desktop_rect_px": vrect,
        "coordinate_mapping_safe": safe,
        "monitors": mons,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_per_monitor_v2 is not None and pmv2 != spec.expect_per_monitor_v2:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dpi_awareness_mismatch",
            reason=f"read_display_dpi_and_scaling_profile expected is_per_monitor_v2={spec.expect_per_monitor_v2}, got {pmv2} ({aware_s}) ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_primary_scale_percent is not None and pri_sc != spec.expect_primary_scale_percent:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="primary_scale_mismatch",
            reason=f"read_display_dpi_and_scaling_profile expected primary_scale_percent={spec.expect_primary_scale_percent}%, got {pri_sc}% ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_max_scale_percent is not None and max_sc > spec.expect_max_scale_percent:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="max_scale_exceeded",
            reason=f"read_display_dpi_and_scaling_profile expected max_scale_percent <= {spec.expect_max_scale_percent}%, got {max_sc}% ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_mixed_dpi_active is not None and mixed != spec.expect_mixed_dpi_active:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="mixed_dpi_mismatch",
            reason=f"read_display_dpi_and_scaling_profile expected mixed_dpi_active={spec.expect_mixed_dpi_active}, got {mixed} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_fractional_scaling is not None and any_frac != spec.expect_fractional_scaling:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="fractional_scaling_mismatch",
            reason=f"read_display_dpi_and_scaling_profile expected any_fractional_scaling={spec.expect_fractional_scaling}, got {any_frac} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_coordinate_mapping_safe is not None and safe != spec.expect_coordinate_mapping_safe:
        return ReadDisplayDpiAndScalingProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="coordinate_mapping_safety_mismatch",
            reason=f"read_display_dpi_and_scaling_profile expected coordinate_mapping_safe={spec.expect_coordinate_mapping_safe}, got {safe} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadDisplayDpiAndScalingProfileOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_display_dpi_and_scaling_profile: awareness={aware_s}, monitors={m_cnt}, "
            f"primary={pri_dpi}dpi ({pri_sc}%, raw={pri_raw}dpi), mixed_dpi={mixed}, safe={safe} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 79th Zero-Coordinate Semantic Primitive: `read_scheduled_maintenance_and_update_state`
# ---------------------------------------------------------------------------

_READ_MAINT_UPDATE_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_reboot_pending",
        "expect_in_active_hours",
        "expect_updates_paused",
        "expect_safe_from_imminent_update_reboot",
        "expect_auto_reboot_blocked",
    )
)


@dataclass(frozen=True, slots=True)
class ReadScheduledMaintenanceAndUpdateStateSpec:
    expect_reboot_pending: bool | None = None
    expect_in_active_hours: bool | None = None
    expect_updates_paused: bool | None = None
    expect_safe_from_imminent_update_reboot: bool | None = None
    expect_auto_reboot_blocked: bool | None = None


_RSMU_NEW = object.__new__
_RSMU_S0 = ReadScheduledMaintenanceAndUpdateStateSpec.expect_reboot_pending.__set__
_RSMU_S1 = ReadScheduledMaintenanceAndUpdateStateSpec.expect_in_active_hours.__set__
_RSMU_S2 = ReadScheduledMaintenanceAndUpdateStateSpec.expect_updates_paused.__set__
_RSMU_S3 = ReadScheduledMaintenanceAndUpdateStateSpec.expect_safe_from_imminent_update_reboot.__set__
_RSMU_S4 = ReadScheduledMaintenanceAndUpdateStateSpec.expect_auto_reboot_blocked.__set__


def _new_read_scheduled_maintenance_and_update_state_spec(
    expect_reboot_pending: bool | None,
    expect_in_active_hours: bool | None,
    expect_updates_paused: bool | None,
    expect_safe_from_imminent_update_reboot: bool | None,
    expect_auto_reboot_blocked: bool | None,
    _new: Any = _RSMU_NEW,
    _cls: Any = ReadScheduledMaintenanceAndUpdateStateSpec,
    _s0: Any = _RSMU_S0,
    _s1: Any = _RSMU_S1,
    _s2: Any = _RSMU_S2,
    _s3: Any = _RSMU_S3,
    _s4: Any = _RSMU_S4,
) -> ReadScheduledMaintenanceAndUpdateStateSpec:
    obj = _new(_cls)
    _s0(obj, expect_reboot_pending)
    _s1(obj, expect_in_active_hours)
    _s2(obj, expect_updates_paused)
    _s3(obj, expect_safe_from_imminent_update_reboot)
    _s4(obj, expect_auto_reboot_blocked)
    return obj


@dataclass(slots=True)
class ReadScheduledMaintenanceAndUpdateStateOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    active_hours_start_hour: int = 8
    active_hours_end_hour: int = 17
    smart_active_hours_enabled: bool = False
    current_local_hour: int = 0
    in_active_hours: bool = False
    hours_until_active_hours_end: int = 0
    updates_paused: bool = False
    reboot_pending: bool = False
    windows_update_reboot_required: bool = False
    cbs_reboot_pending: bool = False
    cbs_reboot_in_progress: bool = False
    cbs_packages_pending: bool = False
    pending_file_rename_ops_present: bool = False
    auto_reboot_blocked_when_logged_on: bool = False
    au_policy_mode: str = "default"
    safe_from_imminent_update_reboot: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "active_hours_start_hour": self.active_hours_start_hour,
            "active_hours_end_hour": self.active_hours_end_hour,
            "smart_active_hours_enabled": self.smart_active_hours_enabled,
            "current_local_hour": self.current_local_hour,
            "in_active_hours": self.in_active_hours,
            "hours_until_active_hours_end": self.hours_until_active_hours_end,
            "updates_paused": self.updates_paused,
            "reboot_pending": self.reboot_pending,
            "windows_update_reboot_required": self.windows_update_reboot_required,
            "cbs_reboot_pending": self.cbs_reboot_pending,
            "cbs_reboot_in_progress": self.cbs_reboot_in_progress,
            "cbs_packages_pending": self.cbs_packages_pending,
            "pending_file_rename_ops_present": self.pending_file_rename_ops_present,
            "auto_reboot_blocked_when_logged_on": self.auto_reboot_blocked_when_logged_on,
            "au_policy_mode": self.au_policy_mode,
            "safe_from_imminent_update_reboot": self.safe_from_imminent_update_reboot,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_scheduled_maintenance_and_update_state_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadScheduledMaintenanceAndUpdateStateSpec:
    """Validates a `kind: 'read_scheduled_maintenance_and_update_state'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_scheduled_maintenance_and_update_state action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_scheduled_maintenance_and_update_state"
        and kind_v.strip().lower() != "read_scheduled_maintenance_and_update_state"
    ):
        raise ValueError("action kind must be 'read_scheduled_maintenance_and_update_state'")
    if not (raw.keys() <= _READ_MAINT_UPDATE_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_MAINT_UPDATE_ALLOWED_FIELDS)
        raise ValueError(
            f"read_scheduled_maintenance_and_update_state has unsupported fields: {', '.join(unknown)}"
        )

    if len(raw) == 1:
        return _new_read_scheduled_maintenance_and_update_state_spec(None, None, None, None, None)

    exp_reb: bool | None = None
    if "expect_reboot_pending" in raw:
        exp_reb = raw["expect_reboot_pending"]
        if exp_reb is not None and type(exp_reb) is not bool:
            raise ValueError("read_scheduled_maintenance_and_update_state.expect_reboot_pending must be a boolean")

    exp_ah: bool | None = None
    if "expect_in_active_hours" in raw:
        exp_ah = raw["expect_in_active_hours"]
        if exp_ah is not None and type(exp_ah) is not bool:
            raise ValueError("read_scheduled_maintenance_and_update_state.expect_in_active_hours must be a boolean")

    exp_pau: bool | None = None
    if "expect_updates_paused" in raw:
        exp_pau = raw["expect_updates_paused"]
        if exp_pau is not None and type(exp_pau) is not bool:
            raise ValueError("read_scheduled_maintenance_and_update_state.expect_updates_paused must be a boolean")

    exp_safe: bool | None = None
    if "expect_safe_from_imminent_update_reboot" in raw:
        exp_safe = raw["expect_safe_from_imminent_update_reboot"]
        if exp_safe is not None and type(exp_safe) is not bool:
            raise ValueError(
                "read_scheduled_maintenance_and_update_state.expect_safe_from_imminent_update_reboot must be a boolean"
            )

    exp_blk: bool | None = None
    if "expect_auto_reboot_blocked" in raw:
        exp_blk = raw["expect_auto_reboot_blocked"]
        if exp_blk is not None and type(exp_blk) is not bool:
            raise ValueError(
                "read_scheduled_maintenance_and_update_state.expect_auto_reboot_blocked must be a boolean"
            )

    return _new_read_scheduled_maintenance_and_update_state_spec(exp_reb, exp_ah, exp_pau, exp_safe, exp_blk)


def _default_native_scheduled_maintenance_and_update_state() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_scheduled_maintenance_and_update_state

        return read_win32_scheduled_maintenance_and_update_state()
    except Exception:
        return None


async def execute_read_scheduled_maintenance_and_update_state(
    spec: ReadScheduledMaintenanceAndUpdateStateSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_maint_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadScheduledMaintenanceAndUpdateStateOutcome:
    """Executes `kind: 'read_scheduled_maintenance_and_update_state'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_scheduled_maintenance_and_update_state",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadScheduledMaintenanceAndUpdateStateOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_scheduled_maintenance_and_update_state blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_maint_fn
        if native_maint_fn is not None
        else _default_native_scheduled_maintenance_and_update_state
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="unavailable",
            error_code="maintenance_update_unavailable",
            reason=f"read_scheduled_maintenance_and_update_state: Win32 Windows Update state unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    ah_start = max(0, min(23, int(raw.get("active_hours_start_hour", 8))))
    ah_end = max(0, min(23, int(raw.get("active_hours_end_hour", 17))))
    smart_ah = bool(raw.get("smart_active_hours_enabled", False))
    cur_hr = max(0, min(23, int(raw.get("current_local_hour", 0))))
    in_ah = bool(raw.get("in_active_hours", False))
    hrs_left = max(0, min(24, int(raw.get("hours_until_active_hours_end", 0))))
    paused = bool(raw.get("updates_paused", False))
    wu_reb = bool(raw.get("windows_update_reboot_required", False))
    cbs_reb = bool(raw.get("cbs_reboot_pending", False))
    cbs_ip = bool(raw.get("cbs_reboot_in_progress", False))
    cbs_pk = bool(raw.get("cbs_packages_pending", False))
    pfro = bool(raw.get("pending_file_rename_ops_present", False))
    reb_pend = bool(raw.get("reboot_pending", wu_reb or cbs_reb or cbs_ip))
    blk_logon = bool(raw.get("auto_reboot_blocked_when_logged_on", False))
    au_mode = str(raw.get("au_policy_mode") or "default").lower()[:48]
    safe_reb = bool(raw.get("safe_from_imminent_update_reboot", (not reb_pend) or in_ah or blk_logon or paused))
    elapsed = _ms()

    common: dict[str, Any] = {
        "active_hours_start_hour": ah_start,
        "active_hours_end_hour": ah_end,
        "smart_active_hours_enabled": smart_ah,
        "current_local_hour": cur_hr,
        "in_active_hours": in_ah,
        "hours_until_active_hours_end": hrs_left,
        "updates_paused": paused,
        "reboot_pending": reb_pend,
        "windows_update_reboot_required": wu_reb,
        "cbs_reboot_pending": cbs_reb,
        "cbs_reboot_in_progress": cbs_ip,
        "cbs_packages_pending": cbs_pk,
        "pending_file_rename_ops_present": pfro,
        "auto_reboot_blocked_when_logged_on": blk_logon,
        "au_policy_mode": au_mode,
        "safe_from_imminent_update_reboot": safe_reb,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_reboot_pending is not None and reb_pend != spec.expect_reboot_pending:
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="reboot_pending_mismatch",
            reason=f"read_scheduled_maintenance_and_update_state expected reboot_pending={spec.expect_reboot_pending}, got {reb_pend} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_in_active_hours is not None and in_ah != spec.expect_in_active_hours:
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="active_hours_mismatch",
            reason=f"read_scheduled_maintenance_and_update_state expected in_active_hours={spec.expect_in_active_hours}, got {in_ah} ({ah_start:02d}:00-{ah_end:02d}:00, now={cur_hr:02d}h) ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_updates_paused is not None and paused != spec.expect_updates_paused:
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="updates_paused_mismatch",
            reason=f"read_scheduled_maintenance_and_update_state expected updates_paused={spec.expect_updates_paused}, got {paused} ({elapsed:.2f} ms)",
            **common,
        )
    if (
        spec.expect_safe_from_imminent_update_reboot is not None
        and safe_reb != spec.expect_safe_from_imminent_update_reboot
    ):
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="imminent_update_reboot_safety_mismatch",
            reason=f"read_scheduled_maintenance_and_update_state expected safe_from_imminent_update_reboot={spec.expect_safe_from_imminent_update_reboot}, got {safe_reb} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_auto_reboot_blocked is not None and blk_logon != spec.expect_auto_reboot_blocked:
        return ReadScheduledMaintenanceAndUpdateStateOutcome(
            ok=False,
            status="assertion_failed",
            error_code="auto_reboot_blocked_mismatch",
            reason=f"read_scheduled_maintenance_and_update_state expected auto_reboot_blocked_when_logged_on={spec.expect_auto_reboot_blocked}, got {blk_logon} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadScheduledMaintenanceAndUpdateStateOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_scheduled_maintenance_and_update_state: active_hours={ah_start:02d}:00-{ah_end:02d}:00 "
            f"(in_active={in_ah}, hrs_left={hrs_left}), reboot_pending={reb_pend}, paused={paused}, "
            f"safe_from_reboot={safe_reb} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 80th Zero-Coordinate Semantic Primitive Milestone: `read_virtualization_and_sandbox_posture`
# ---------------------------------------------------------------------------

_VALID_HOST_ENV_CATEGORIES = frozenset(
    ("physical_hardware", "hyper_v", "vmware", "virtualbox", "kvm_qemu", "xen", "parallels", "unknown")
)

_READ_VIRT_POSTURE_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_is_virtual_machine",
        "expect_vbs_enabled",
        "expect_hvci_enabled",
        "expect_hypervisor_active",
        "expect_sandbox_capable",
        "expect_wsl_installed",
        "expect_environment_category",
    )
)


@dataclass(frozen=True, slots=True)
class ReadVirtualizationAndSandboxPostureSpec:
    expect_is_virtual_machine: bool | None = None
    expect_vbs_enabled: bool | None = None
    expect_hvci_enabled: bool | None = None
    expect_hypervisor_active: bool | None = None
    expect_sandbox_capable: bool | None = None
    expect_wsl_installed: bool | None = None
    expect_environment_category: str = ""


_RVSP_S0 = ReadVirtualizationAndSandboxPostureSpec.expect_is_virtual_machine.__set__
_RVSP_S1 = ReadVirtualizationAndSandboxPostureSpec.expect_vbs_enabled.__set__
_RVSP_S2 = ReadVirtualizationAndSandboxPostureSpec.expect_hvci_enabled.__set__
_RVSP_S3 = ReadVirtualizationAndSandboxPostureSpec.expect_hypervisor_active.__set__
_RVSP_S4 = ReadVirtualizationAndSandboxPostureSpec.expect_sandbox_capable.__set__
_RVSP_S5 = ReadVirtualizationAndSandboxPostureSpec.expect_wsl_installed.__set__
_RVSP_S6 = ReadVirtualizationAndSandboxPostureSpec.expect_environment_category.__set__


def _new_read_virtualization_and_sandbox_posture_spec(
    expect_is_virtual_machine: bool | None,
    expect_vbs_enabled: bool | None,
    expect_hvci_enabled: bool | None,
    expect_hypervisor_active: bool | None,
    expect_sandbox_capable: bool | None,
    expect_wsl_installed: bool | None,
    expect_environment_category: str,
    _new: Any = _RSMU_NEW,
    _cls: Any = ReadVirtualizationAndSandboxPostureSpec,
    _s0: Any = _RVSP_S0,
    _s1: Any = _RVSP_S1,
    _s2: Any = _RVSP_S2,
    _s3: Any = _RVSP_S3,
    _s4: Any = _RVSP_S4,
    _s5: Any = _RVSP_S5,
    _s6: Any = _RVSP_S6,
) -> ReadVirtualizationAndSandboxPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_is_virtual_machine)
    _s1(obj, expect_vbs_enabled)
    _s2(obj, expect_hvci_enabled)
    _s3(obj, expect_hypervisor_active)
    _s4(obj, expect_sandbox_capable)
    _s5(obj, expect_wsl_installed)
    _s6(obj, expect_environment_category)
    return obj


@dataclass(slots=True)
class ReadVirtualizationAndSandboxPostureOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    host_environment_category: str = "unknown"
    is_virtual_machine: bool = False
    virt_firmware_exposed_to_os: bool = False
    slat_supported: bool = False
    nx_dep_enabled: bool = False
    hypervisor_active: bool = False
    vbs_enabled: bool = False
    hvci_memory_integrity_enabled: bool = False
    credential_guard_configured: bool = False
    hyper_v_role_installed: bool = False
    host_compute_service_installed: bool = False
    wsl_installed: bool = False
    sandbox_capable: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "host_environment_category": self.host_environment_category,
            "is_virtual_machine": self.is_virtual_machine,
            "virt_firmware_exposed_to_os": self.virt_firmware_exposed_to_os,
            "slat_supported": self.slat_supported,
            "nx_dep_enabled": self.nx_dep_enabled,
            "hypervisor_active": self.hypervisor_active,
            "vbs_enabled": self.vbs_enabled,
            "hvci_memory_integrity_enabled": self.hvci_memory_integrity_enabled,
            "credential_guard_configured": self.credential_guard_configured,
            "hyper_v_role_installed": self.hyper_v_role_installed,
            "host_compute_service_installed": self.host_compute_service_installed,
            "wsl_installed": self.wsl_installed,
            "sandbox_capable": self.sandbox_capable,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_virtualization_and_sandbox_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadVirtualizationAndSandboxPostureSpec:
    """Validates a `kind: 'read_virtualization_and_sandbox_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_virtualization_and_sandbox_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_virtualization_and_sandbox_posture"
        and kind_v.strip().lower() != "read_virtualization_and_sandbox_posture"
    ):
        raise ValueError("action kind must be 'read_virtualization_and_sandbox_posture'")
    if not (raw.keys() <= _READ_VIRT_POSTURE_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_VIRT_POSTURE_ALLOWED_FIELDS)
        raise ValueError(
            f"read_virtualization_and_sandbox_posture has unsupported fields: {', '.join(unknown)}"
        )

    if len(raw) == 1:
        return _new_read_virtualization_and_sandbox_posture_spec(None, None, None, None, None, None, "")

    exp_vm: bool | None = None
    if "expect_is_virtual_machine" in raw:
        exp_vm = raw["expect_is_virtual_machine"]
        if exp_vm is not None and type(exp_vm) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_is_virtual_machine must be a boolean")

    exp_vbs: bool | None = None
    if "expect_vbs_enabled" in raw:
        exp_vbs = raw["expect_vbs_enabled"]
        if exp_vbs is not None and type(exp_vbs) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_vbs_enabled must be a boolean")

    exp_hvci: bool | None = None
    if "expect_hvci_enabled" in raw:
        exp_hvci = raw["expect_hvci_enabled"]
        if exp_hvci is not None and type(exp_hvci) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_hvci_enabled must be a boolean")

    exp_hyp: bool | None = None
    if "expect_hypervisor_active" in raw:
        exp_hyp = raw["expect_hypervisor_active"]
        if exp_hyp is not None and type(exp_hyp) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_hypervisor_active must be a boolean")

    exp_sbx: bool | None = None
    if "expect_sandbox_capable" in raw:
        exp_sbx = raw["expect_sandbox_capable"]
        if exp_sbx is not None and type(exp_sbx) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_sandbox_capable must be a boolean")

    exp_wsl: bool | None = None
    if "expect_wsl_installed" in raw:
        exp_wsl = raw["expect_wsl_installed"]
        if exp_wsl is not None and type(exp_wsl) is not bool:
            raise ValueError("read_virtualization_and_sandbox_posture.expect_wsl_installed must be a boolean")

    exp_cat = ""
    if "expect_environment_category" in raw:
        v = raw["expect_environment_category"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_virtualization_and_sandbox_posture.expect_environment_category must be a string")
            exp_cat = v if v in _VALID_HOST_ENV_CATEGORIES else v.strip().lower()
            if exp_cat and exp_cat not in _VALID_HOST_ENV_CATEGORIES:
                raise ValueError(
                    f"read_virtualization_and_sandbox_posture.expect_environment_category must be one of {sorted(_VALID_HOST_ENV_CATEGORIES)}"
                )

    return _new_read_virtualization_and_sandbox_posture_spec(
        exp_vm, exp_vbs, exp_hvci, exp_hyp, exp_sbx, exp_wsl, exp_cat
    )


def _default_native_virtualization_and_sandbox_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_virtualization_and_sandbox_posture

        return read_win32_virtualization_and_sandbox_posture()
    except Exception:
        return None


async def execute_read_virtualization_and_sandbox_posture(
    spec: ReadVirtualizationAndSandboxPostureSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_virt_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadVirtualizationAndSandboxPostureOutcome:
    """Executes `kind: 'read_virtualization_and_sandbox_posture'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_virtualization_and_sandbox_posture",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadVirtualizationAndSandboxPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_virtualization_and_sandbox_posture blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_virt_fn
        if native_virt_fn is not None
        else _default_native_virtualization_and_sandbox_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="virtualization_posture_unavailable",
            reason=f"read_virtualization_and_sandbox_posture: Win32 virtualization telemetry unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    env_cat = str(raw.get("host_environment_category") or "unknown").strip().lower()
    if env_cat not in _VALID_HOST_ENV_CATEGORIES:
        env_cat = "unknown"
    is_vm = bool(raw.get("is_virtual_machine", env_cat not in ("physical_hardware", "unknown")))
    virt_fw = bool(raw.get("virt_firmware_exposed_to_os", False))
    slat = bool(raw.get("slat_supported", False))
    nx_dep = bool(raw.get("nx_dep_enabled", False))
    hyp_act = bool(raw.get("hypervisor_active", False))
    vbs = bool(raw.get("vbs_enabled", False))
    hvci = bool(raw.get("hvci_memory_integrity_enabled", False))
    cred_g = bool(raw.get("credential_guard_configured", False))
    hv_role = bool(raw.get("hyper_v_role_installed", False))
    hcs = bool(raw.get("host_compute_service_installed", False))
    wsl = bool(raw.get("wsl_installed", False))
    sbx = bool(raw.get("sandbox_capable", False))
    elapsed = _ms()

    common: dict[str, Any] = {
        "host_environment_category": env_cat,
        "is_virtual_machine": is_vm,
        "virt_firmware_exposed_to_os": virt_fw,
        "slat_supported": slat,
        "nx_dep_enabled": nx_dep,
        "hypervisor_active": hyp_act,
        "vbs_enabled": vbs,
        "hvci_memory_integrity_enabled": hvci,
        "credential_guard_configured": cred_g,
        "hyper_v_role_installed": hv_role,
        "host_compute_service_installed": hcs,
        "wsl_installed": wsl,
        "sandbox_capable": sbx,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_is_virtual_machine is not None and is_vm != spec.expect_is_virtual_machine:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="virtual_machine_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected is_virtual_machine={spec.expect_is_virtual_machine}, got {is_vm} ({env_cat}) ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_vbs_enabled is not None and vbs != spec.expect_vbs_enabled:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="vbs_enabled_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected vbs_enabled={spec.expect_vbs_enabled}, got {vbs} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_hvci_enabled is not None and hvci != spec.expect_hvci_enabled:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="hvci_enabled_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected hvci_memory_integrity_enabled={spec.expect_hvci_enabled}, got {hvci} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_hypervisor_active is not None and hyp_act != spec.expect_hypervisor_active:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="hypervisor_active_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected hypervisor_active={spec.expect_hypervisor_active}, got {hyp_act} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_sandbox_capable is not None and sbx != spec.expect_sandbox_capable:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="sandbox_capable_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected sandbox_capable={spec.expect_sandbox_capable}, got {sbx} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_wsl_installed is not None and wsl != spec.expect_wsl_installed:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="wsl_installed_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected wsl_installed={spec.expect_wsl_installed}, got {wsl} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_environment_category and env_cat != spec.expect_environment_category:
        return ReadVirtualizationAndSandboxPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="environment_category_mismatch",
            reason=f"read_virtualization_and_sandbox_posture expected host_environment_category={spec.expect_environment_category!r}, got {env_cat!r} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadVirtualizationAndSandboxPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_virtualization_and_sandbox_posture: env={env_cat}, vm={is_vm}, hypervisor={hyp_act}, "
            f"vbs={vbs}, hvci={hvci}, hyper_v={hv_role}, wsl={wsl}, sandbox_capable={sbx} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 81st Zero-Coordinate Semantic Primitive: `read_display_color_and_icm_profile`
# ---------------------------------------------------------------------------

_VALID_COLOR_FILTER_MODES = frozenset(
    ("none", "grayscale", "inverted", "grayscale_inverted", "deuteranopia", "protanopia", "tritanopia", "other")
)

_READ_COLOR_ICM_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_true_color",
        "expect_color_filter_active",
        "expect_color_filter_mode",
        "expect_magnifier_inversion",
        "expect_has_icm_profile",
        "expect_pixel_colors_untransformed",
    )
)


@dataclass(frozen=True, slots=True)
class ReadDisplayColorAndIcmProfileSpec:
    expect_true_color: bool | None = None
    expect_color_filter_active: bool | None = None
    expect_color_filter_mode: str = ""
    expect_magnifier_inversion: bool | None = None
    expect_has_icm_profile: bool | None = None
    expect_pixel_colors_untransformed: bool | None = None


_RDCIP_S0 = ReadDisplayColorAndIcmProfileSpec.expect_true_color.__set__
_RDCIP_S1 = ReadDisplayColorAndIcmProfileSpec.expect_color_filter_active.__set__
_RDCIP_S2 = ReadDisplayColorAndIcmProfileSpec.expect_color_filter_mode.__set__
_RDCIP_S3 = ReadDisplayColorAndIcmProfileSpec.expect_magnifier_inversion.__set__
_RDCIP_S4 = ReadDisplayColorAndIcmProfileSpec.expect_has_icm_profile.__set__
_RDCIP_S5 = ReadDisplayColorAndIcmProfileSpec.expect_pixel_colors_untransformed.__set__


def _new_read_display_color_and_icm_profile_spec(
    expect_true_color: bool | None,
    expect_color_filter_active: bool | None,
    expect_color_filter_mode: str,
    expect_magnifier_inversion: bool | None,
    expect_has_icm_profile: bool | None,
    expect_pixel_colors_untransformed: bool | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadDisplayColorAndIcmProfileSpec,
    _s0: Any = _RDCIP_S0,
    _s1: Any = _RDCIP_S1,
    _s2: Any = _RDCIP_S2,
    _s3: Any = _RDCIP_S3,
    _s4: Any = _RDCIP_S4,
    _s5: Any = _RDCIP_S5,
) -> ReadDisplayColorAndIcmProfileSpec:
    obj = _new(_cls)
    _s0(obj, expect_true_color)
    _s1(obj, expect_color_filter_active)
    _s2(obj, expect_color_filter_mode)
    _s3(obj, expect_magnifier_inversion)
    _s4(obj, expect_has_icm_profile)
    _s5(obj, expect_pixel_colors_untransformed)
    return obj


@dataclass(slots=True)
class ReadDisplayColorAndIcmProfileOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    bits_per_pixel: int = 32
    color_planes: int = 1
    color_resolution_bits: int = 24
    is_true_color: bool = True
    has_icm_profile: bool = False
    is_custom_non_srgb_icm: bool = False
    color_filter_active: bool = False
    color_filter_mode: str = "none"
    magnifier_color_inversion_active: bool = False
    system_window_contrast_ratio: float = 21.0
    pixel_colors_untransformed: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "bits_per_pixel": self.bits_per_pixel,
            "color_planes": self.color_planes,
            "color_resolution_bits": self.color_resolution_bits,
            "is_true_color": self.is_true_color,
            "has_icm_profile": self.has_icm_profile,
            "is_custom_non_srgb_icm": self.is_custom_non_srgb_icm,
            "color_filter_active": self.color_filter_active,
            "color_filter_mode": self.color_filter_mode,
            "magnifier_color_inversion_active": self.magnifier_color_inversion_active,
            "system_window_contrast_ratio": self.system_window_contrast_ratio,
            "pixel_colors_untransformed": self.pixel_colors_untransformed,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_display_color_and_icm_profile_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadDisplayColorAndIcmProfileSpec:
    """Validates a `kind: 'read_display_color_and_icm_profile'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_display_color_and_icm_profile action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_display_color_and_icm_profile"
        and kind_v.strip().lower() != "read_display_color_and_icm_profile"
    ):
        raise ValueError("action kind must be 'read_display_color_and_icm_profile'")
    if not (raw.keys() <= _READ_COLOR_ICM_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_COLOR_ICM_ALLOWED_FIELDS)
        raise ValueError(
            f"read_display_color_and_icm_profile has unsupported fields: {', '.join(unknown)}"
        )

    if len(raw) == 1:
        return _new_read_display_color_and_icm_profile_spec(None, None, "", None, None, None)

    exp_tc: bool | None = None
    if "expect_true_color" in raw:
        exp_tc = raw["expect_true_color"]
        if exp_tc is not None and type(exp_tc) is not bool:
            raise ValueError("read_display_color_and_icm_profile.expect_true_color must be a boolean")

    exp_cfa: bool | None = None
    if "expect_color_filter_active" in raw:
        exp_cfa = raw["expect_color_filter_active"]
        if exp_cfa is not None and type(exp_cfa) is not bool:
            raise ValueError("read_display_color_and_icm_profile.expect_color_filter_active must be a boolean")

    exp_cfm = ""
    if "expect_color_filter_mode" in raw:
        v = raw["expect_color_filter_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_display_color_and_icm_profile.expect_color_filter_mode must be a string")
            exp_cfm = v if v in _VALID_COLOR_FILTER_MODES else v.strip().lower()
            if exp_cfm and exp_cfm not in _VALID_COLOR_FILTER_MODES:
                raise ValueError(
                    f"read_display_color_and_icm_profile.expect_color_filter_mode must be one of {sorted(_VALID_COLOR_FILTER_MODES)}"
                )

    exp_mag: bool | None = None
    if "expect_magnifier_inversion" in raw:
        exp_mag = raw["expect_magnifier_inversion"]
        if exp_mag is not None and type(exp_mag) is not bool:
            raise ValueError("read_display_color_and_icm_profile.expect_magnifier_inversion must be a boolean")

    exp_icm: bool | None = None
    if "expect_has_icm_profile" in raw:
        exp_icm = raw["expect_has_icm_profile"]
        if exp_icm is not None and type(exp_icm) is not bool:
            raise ValueError("read_display_color_and_icm_profile.expect_has_icm_profile must be a boolean")

    exp_untr: bool | None = None
    if "expect_pixel_colors_untransformed" in raw:
        exp_untr = raw["expect_pixel_colors_untransformed"]
        if exp_untr is not None and type(exp_untr) is not bool:
            raise ValueError("read_display_color_and_icm_profile.expect_pixel_colors_untransformed must be a boolean")

    return _new_read_display_color_and_icm_profile_spec(exp_tc, exp_cfa, exp_cfm, exp_mag, exp_icm, exp_untr)


def _default_native_display_color_and_icm_profile() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_display_color_and_icm_profile

        return read_win32_display_color_and_icm_profile()
    except Exception:
        return None


async def execute_read_display_color_and_icm_profile(
    spec: ReadDisplayColorAndIcmProfileSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_color_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadDisplayColorAndIcmProfileOutcome:
    """Executes `kind: 'read_display_color_and_icm_profile'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_display_color_and_icm_profile",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadDisplayColorAndIcmProfileOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_display_color_and_icm_profile blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_color_fn
        if native_color_fn is not None
        else _default_native_display_color_and_icm_profile
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="unavailable",
            error_code="display_color_icm_unavailable",
            reason=f"read_display_color_and_icm_profile: Win32 display color/ICM API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    bpp = max(1, int(raw.get("bits_per_pixel") or 32))
    planes = max(1, int(raw.get("color_planes") or 1))
    col_res = max(1, int(raw.get("color_resolution_bits") or 24))
    is_tc = bool(raw.get("is_true_color", bpp >= 24 and col_res >= 24))
    has_icm = bool(raw.get("has_icm_profile", False))
    cust_icm = bool(raw.get("is_custom_non_srgb_icm", False))
    cf_act = bool(raw.get("color_filter_active", False))
    cf_mode = str(raw.get("color_filter_mode") or "none").strip().lower()
    if cf_mode not in _VALID_COLOR_FILTER_MODES:
        cf_mode = "other" if cf_act else "none"
    mag_inv = bool(raw.get("magnifier_color_inversion_active", False))
    contrast = round(float(raw.get("system_window_contrast_ratio", 21.0)), 2)
    untr = bool(raw.get("pixel_colors_untransformed", is_tc and (not cf_act) and (not mag_inv)))
    elapsed = _ms()

    common: dict[str, Any] = {
        "bits_per_pixel": bpp,
        "color_planes": planes,
        "color_resolution_bits": col_res,
        "is_true_color": is_tc,
        "has_icm_profile": has_icm,
        "is_custom_non_srgb_icm": cust_icm,
        "color_filter_active": cf_act,
        "color_filter_mode": cf_mode,
        "magnifier_color_inversion_active": mag_inv,
        "system_window_contrast_ratio": contrast,
        "pixel_colors_untransformed": untr,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_true_color is not None and is_tc != spec.expect_true_color:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="true_color_mismatch",
            reason=f"read_display_color_and_icm_profile expected is_true_color={spec.expect_true_color}, got {is_tc} ({bpp}bpp/{col_res}-bit) ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_color_filter_active is not None and cf_act != spec.expect_color_filter_active:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="color_filter_active_mismatch",
            reason=f"read_display_color_and_icm_profile expected color_filter_active={spec.expect_color_filter_active}, got {cf_act} ({cf_mode}) ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_color_filter_mode and cf_mode != spec.expect_color_filter_mode:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="color_filter_mode_mismatch",
            reason=f"read_display_color_and_icm_profile expected color_filter_mode={spec.expect_color_filter_mode!r}, got {cf_mode!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_magnifier_inversion is not None and mag_inv != spec.expect_magnifier_inversion:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="magnifier_inversion_mismatch",
            reason=f"read_display_color_and_icm_profile expected magnifier_color_inversion_active={spec.expect_magnifier_inversion}, got {mag_inv} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_has_icm_profile is not None and has_icm != spec.expect_has_icm_profile:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="icm_profile_mismatch",
            reason=f"read_display_color_and_icm_profile expected has_icm_profile={spec.expect_has_icm_profile}, got {has_icm} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_pixel_colors_untransformed is not None and untr != spec.expect_pixel_colors_untransformed:
        return ReadDisplayColorAndIcmProfileOutcome(
            ok=False,
            status="assertion_failed",
            error_code="pixel_colors_transformed_mismatch",
            reason=f"read_display_color_and_icm_profile expected pixel_colors_untransformed={spec.expect_pixel_colors_untransformed}, got {untr} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadDisplayColorAndIcmProfileOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_display_color_and_icm_profile: {bpp}bpp/{col_res}-bit, icm={has_icm} (custom={cust_icm}), "
            f"color_filter={cf_mode}, mag_invert={mag_inv}, contrast={contrast}:1, untransformed={untr} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 82nd Zero-Coordinate Semantic Primitive: `read_windows_time_sync_and_clock_health`
# ---------------------------------------------------------------------------

_VALID_TIME_SYNC_TYPES = frozenset(("ntp", "nt5ds", "allsync", "nosync", "unknown"))

_READ_TIME_SYNC_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_time_sync_configured",
        "expect_time_sync_type",
        "expect_w32time_running",
        "expect_auto_dst_enabled",
        "expect_rtc_is_utc",
        "expect_clock_healthy",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWindowsTimeSyncAndClockHealthSpec:
    expect_time_sync_configured: bool | None = None
    expect_time_sync_type: str = ""
    expect_w32time_running: bool | None = None
    expect_auto_dst_enabled: bool | None = None
    expect_rtc_is_utc: bool | None = None
    expect_clock_healthy: bool | None = None


_RWTS_S0 = ReadWindowsTimeSyncAndClockHealthSpec.expect_time_sync_configured.__set__
_RWTS_S1 = ReadWindowsTimeSyncAndClockHealthSpec.expect_time_sync_type.__set__
_RWTS_S2 = ReadWindowsTimeSyncAndClockHealthSpec.expect_w32time_running.__set__
_RWTS_S3 = ReadWindowsTimeSyncAndClockHealthSpec.expect_auto_dst_enabled.__set__
_RWTS_S4 = ReadWindowsTimeSyncAndClockHealthSpec.expect_rtc_is_utc.__set__
_RWTS_S5 = ReadWindowsTimeSyncAndClockHealthSpec.expect_clock_healthy.__set__


def _new_read_windows_time_sync_and_clock_health_spec(
    expect_time_sync_configured: bool | None,
    expect_time_sync_type: str,
    expect_w32time_running: bool | None,
    expect_auto_dst_enabled: bool | None,
    expect_rtc_is_utc: bool | None,
    expect_clock_healthy: bool | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsTimeSyncAndClockHealthSpec,
    _s0: Any = _RWTS_S0,
    _s1: Any = _RWTS_S1,
    _s2: Any = _RWTS_S2,
    _s3: Any = _RWTS_S3,
    _s4: Any = _RWTS_S4,
    _s5: Any = _RWTS_S5,
) -> ReadWindowsTimeSyncAndClockHealthSpec:
    obj = _new(_cls)
    _s0(obj, expect_time_sync_configured)
    _s1(obj, expect_time_sync_type)
    _s2(obj, expect_w32time_running)
    _s3(obj, expect_auto_dst_enabled)
    _s4(obj, expect_rtc_is_utc)
    _s5(obj, expect_clock_healthy)
    return obj


@dataclass(slots=True)
class ReadWindowsTimeSyncAndClockHealthOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    w32time_service_state: str = "unknown"
    w32time_start_type: str = "unknown"
    time_sync_type: str = "unknown"
    ntp_client_enabled: bool = False
    special_poll_interval_seconds: int = 0
    time_adjustment_100ns: int = 156250
    time_increment_100ns: int = 156250
    time_increment_ms: float = 15.625
    time_adjustment_disabled: bool = True
    clock_drift_ppm: float = 0.0
    auto_dst_enabled: bool = True
    rtc_is_utc: bool = False
    utc_offset_minutes: int = 0
    time_sync_configured: bool = False
    clock_healthy: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "w32time_service_state": self.w32time_service_state,
            "w32time_start_type": self.w32time_start_type,
            "time_sync_type": self.time_sync_type,
            "ntp_client_enabled": self.ntp_client_enabled,
            "special_poll_interval_seconds": self.special_poll_interval_seconds,
            "time_adjustment_100ns": self.time_adjustment_100ns,
            "time_increment_100ns": self.time_increment_100ns,
            "time_increment_ms": self.time_increment_ms,
            "time_adjustment_disabled": self.time_adjustment_disabled,
            "clock_drift_ppm": self.clock_drift_ppm,
            "auto_dst_enabled": self.auto_dst_enabled,
            "rtc_is_utc": self.rtc_is_utc,
            "utc_offset_minutes": self.utc_offset_minutes,
            "time_sync_configured": self.time_sync_configured,
            "clock_healthy": self.clock_healthy,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_time_sync_and_clock_health_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsTimeSyncAndClockHealthSpec:
    """Validates a `kind: 'read_windows_time_sync_and_clock_health'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_time_sync_and_clock_health action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_time_sync_and_clock_health"
        and kind_v.strip().lower() != "read_windows_time_sync_and_clock_health"
    ):
        raise ValueError("action kind must be 'read_windows_time_sync_and_clock_health'")
    if len(raw) == 1:
        return _new_read_windows_time_sync_and_clock_health_spec(None, "", None, None, None, None)
    if not (raw.keys() <= _READ_TIME_SYNC_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_TIME_SYNC_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_time_sync_and_clock_health has unsupported fields: {', '.join(unknown)}"
        )

    exp_cfg: bool | None = None
    if "expect_time_sync_configured" in raw:
        exp_cfg = raw["expect_time_sync_configured"]
        if exp_cfg is not None and type(exp_cfg) is not bool:
            raise ValueError("read_windows_time_sync_and_clock_health.expect_time_sync_configured must be a boolean")

    exp_t = ""
    if "expect_time_sync_type" in raw:
        v = raw["expect_time_sync_type"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_windows_time_sync_and_clock_health.expect_time_sync_type must be a string")
            exp_t = v if v in _VALID_TIME_SYNC_TYPES else v.strip().lower()
            if exp_t and exp_t not in _VALID_TIME_SYNC_TYPES:
                raise ValueError(
                    f"read_windows_time_sync_and_clock_health.expect_time_sync_type must be one of {sorted(_VALID_TIME_SYNC_TYPES)}"
                )

    exp_run: bool | None = None
    if "expect_w32time_running" in raw:
        exp_run = raw["expect_w32time_running"]
        if exp_run is not None and type(exp_run) is not bool:
            raise ValueError("read_windows_time_sync_and_clock_health.expect_w32time_running must be a boolean")

    exp_dst: bool | None = None
    if "expect_auto_dst_enabled" in raw:
        exp_dst = raw["expect_auto_dst_enabled"]
        if exp_dst is not None and type(exp_dst) is not bool:
            raise ValueError("read_windows_time_sync_and_clock_health.expect_auto_dst_enabled must be a boolean")

    exp_rtc: bool | None = None
    if "expect_rtc_is_utc" in raw:
        exp_rtc = raw["expect_rtc_is_utc"]
        if exp_rtc is not None and type(exp_rtc) is not bool:
            raise ValueError("read_windows_time_sync_and_clock_health.expect_rtc_is_utc must be a boolean")

    exp_hlth: bool | None = None
    if "expect_clock_healthy" in raw:
        exp_hlth = raw["expect_clock_healthy"]
        if exp_hlth is not None and type(exp_hlth) is not bool:
            raise ValueError("read_windows_time_sync_and_clock_health.expect_clock_healthy must be a boolean")

    return _new_read_windows_time_sync_and_clock_health_spec(exp_cfg, exp_t, exp_run, exp_dst, exp_rtc, exp_hlth)


def _default_native_windows_time_sync_and_clock_health() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_time_sync_and_clock_health

        return read_win32_windows_time_sync_and_clock_health()
    except Exception:
        return None


async def execute_read_windows_time_sync_and_clock_health(
    spec: ReadWindowsTimeSyncAndClockHealthSpec,
    *,
    ipc: Any | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    is_emergency_stopped: Callable[[], bool] | None = None,
    native_time_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsTimeSyncAndClockHealthOutcome:
    """Executes `kind: 'read_windows_time_sync_and_clock_health'` (zero screenshots, zero cursor movement, zero PII)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return (time.perf_counter() - t0) * 1000.0

    if is_emergency_stopped and is_emergency_stopped():
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop",
            reason="EMERGENCY_STOP active — refusing read_windows_time_sync_and_clock_health",
            blocked_by_emergency_stop=True,
            elapsed_ms=_ms(),
        )

    uia0 = None
    if ipc is not None:
        if hasattr(ipc, "request_uia"):
            uia0 = await ipc.request_uia(max_elements=0)
        else:
            uia0 = getattr(ipc, "latest_uia", None)
    fg0 = uia0.foreground if uia0 is not None else None
    if gatekeeper is not None and fg0 is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg0,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsTimeSyncAndClockHealthOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=f"read_windows_time_sync_and_clock_health blocked by Tier-3 privacy policy: {never_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_time_fn
        if native_time_fn is not None
        else _default_native_windows_time_sync_and_clock_health
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="unavailable",
            error_code="time_sync_clock_unavailable",
            reason=f"read_windows_time_sync_and_clock_health: Win32 time/clock API unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    svc_st = str(raw.get("w32time_service_state") or "unknown").strip().lower()
    st_type = str(raw.get("w32time_start_type") or "unknown").strip().lower()
    sync_t = str(raw.get("time_sync_type") or "unknown").strip().lower()
    if sync_t not in _VALID_TIME_SYNC_TYPES:
        sync_t = "unknown"
    ntp_en = bool(raw.get("ntp_client_enabled", False))
    poll_s = max(0, int(raw.get("special_poll_interval_seconds") or 0))
    adj_100 = max(0, int(raw.get("time_adjustment_100ns") or 156250))
    inc_100 = max(1, int(raw.get("time_increment_100ns") or 156250))
    inc_ms = round(float(raw.get("time_increment_ms", inc_100 / 10000.0)), 3)
    adj_dis = bool(raw.get("time_adjustment_disabled", True))
    drift = round(float(raw.get("clock_drift_ppm", 0.0)), 2)
    auto_dst = bool(raw.get("auto_dst_enabled", True))
    rtc_utc = bool(raw.get("rtc_is_utc", False))
    utc_off = int(raw.get("utc_offset_minutes", 0))
    sync_cfg = bool(raw.get("time_sync_configured", (sync_t != "nosync") and ntp_en and (st_type != "disabled")))
    healthy = bool(raw.get("clock_healthy", sync_cfg and abs(drift) <= 500.0))
    elapsed = _ms()

    common: dict[str, Any] = {
        "w32time_service_state": svc_st,
        "w32time_start_type": st_type,
        "time_sync_type": sync_t,
        "ntp_client_enabled": ntp_en,
        "special_poll_interval_seconds": poll_s,
        "time_adjustment_100ns": adj_100,
        "time_increment_100ns": inc_100,
        "time_increment_ms": inc_ms,
        "time_adjustment_disabled": adj_dis,
        "clock_drift_ppm": drift,
        "auto_dst_enabled": auto_dst,
        "rtc_is_utc": rtc_utc,
        "utc_offset_minutes": utc_off,
        "time_sync_configured": sync_cfg,
        "clock_healthy": healthy,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_time_sync_configured is not None and sync_cfg != spec.expect_time_sync_configured:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="time_sync_configured_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected time_sync_configured={spec.expect_time_sync_configured}, got {sync_cfg} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_time_sync_type and sync_t != spec.expect_time_sync_type:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="time_sync_type_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected time_sync_type={spec.expect_time_sync_type!r}, got {sync_t!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_w32time_running is not None and (svc_st == "running") != spec.expect_w32time_running:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="w32time_running_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected w32time_running={spec.expect_w32time_running}, got state={svc_st!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_auto_dst_enabled is not None and auto_dst != spec.expect_auto_dst_enabled:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="auto_dst_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected auto_dst_enabled={spec.expect_auto_dst_enabled}, got {auto_dst} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_rtc_is_utc is not None and rtc_utc != spec.expect_rtc_is_utc:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="rtc_utc_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected rtc_is_utc={spec.expect_rtc_is_utc}, got {rtc_utc} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_clock_healthy is not None and healthy != spec.expect_clock_healthy:
        return ReadWindowsTimeSyncAndClockHealthOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clock_healthy_mismatch",
            reason=f"read_windows_time_sync_and_clock_health expected clock_healthy={spec.expect_clock_healthy}, got {healthy} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowsTimeSyncAndClockHealthOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_time_sync_and_clock_health: sync={sync_t} (configured={sync_cfg}), "
            f"w32time={svc_st}/{st_type}, tick={inc_ms}ms, drift={drift}ppm, utc={utc_off:+d}m, "
            f"healthy={healthy} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 83rd Zero-Coordinate Semantic Primitive:
# `kind: "read_windows_clipboard_and_shell_history_policy"` (v0.88.0)
# ---------------------------------------------------------------------------

_READ_CLIP_SHELL_POLICY_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_clipboard_history_enabled",
        "expect_cloud_clipboard_enabled",
        "expect_clipboard_cloud_isolated",
        "expect_clipboard_local_ephemeral",
        "expect_recall_ai_analysis_disabled",
        "expect_recent_docs_tracking_enabled",
        "expect_activity_upload_policy_enabled",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWindowsClipboardAndShellHistoryPolicySpec:
    expect_clipboard_history_enabled: bool | None = None
    expect_cloud_clipboard_enabled: bool | None = None
    expect_clipboard_cloud_isolated: bool | None = None
    expect_clipboard_local_ephemeral: bool | None = None
    expect_recall_ai_analysis_disabled: bool | None = None
    expect_recent_docs_tracking_enabled: bool | None = None
    expect_activity_upload_policy_enabled: bool | None = None


_RWCS_S0 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_clipboard_history_enabled.__set__
_RWCS_S1 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_cloud_clipboard_enabled.__set__
_RWCS_S2 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_clipboard_cloud_isolated.__set__
_RWCS_S3 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_clipboard_local_ephemeral.__set__
_RWCS_S4 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_recall_ai_analysis_disabled.__set__
_RWCS_S5 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_recent_docs_tracking_enabled.__set__
_RWCS_S6 = ReadWindowsClipboardAndShellHistoryPolicySpec.expect_activity_upload_policy_enabled.__set__


def _new_read_windows_clipboard_and_shell_history_policy_spec(
    expect_clipboard_history_enabled: bool | None = None,
    expect_cloud_clipboard_enabled: bool | None = None,
    expect_clipboard_cloud_isolated: bool | None = None,
    expect_clipboard_local_ephemeral: bool | None = None,
    expect_recall_ai_analysis_disabled: bool | None = None,
    expect_recent_docs_tracking_enabled: bool | None = None,
    expect_activity_upload_policy_enabled: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsClipboardAndShellHistoryPolicySpec,
    _s0: Any = _RWCS_S0,
    _s1: Any = _RWCS_S1,
    _s2: Any = _RWCS_S2,
    _s3: Any = _RWCS_S3,
    _s4: Any = _RWCS_S4,
    _s5: Any = _RWCS_S5,
    _s6: Any = _RWCS_S6,
) -> ReadWindowsClipboardAndShellHistoryPolicySpec:
    obj = _new(_cls)
    _s0(obj, expect_clipboard_history_enabled)
    _s1(obj, expect_cloud_clipboard_enabled)
    _s2(obj, expect_clipboard_cloud_isolated)
    _s3(obj, expect_clipboard_local_ephemeral)
    _s4(obj, expect_recall_ai_analysis_disabled)
    _s5(obj, expect_recent_docs_tracking_enabled)
    _s6(obj, expect_activity_upload_policy_enabled)
    return obj


@dataclass(slots=True)
class ReadWindowsClipboardAndShellHistoryPolicyOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    clipboard_history_enabled: bool = False
    cloud_clipboard_enabled: bool = False
    cloud_clipboard_auto_upload: bool = False
    clipboard_history_policy_allowed: bool = True
    cross_device_clipboard_policy_allowed: bool = True
    clipboard_service_start_type: str = "unknown"
    activity_feed_policy_enabled: bool = True
    activity_publish_policy_enabled: bool = True
    activity_upload_policy_enabled: bool = True
    recall_ai_analysis_disabled_by_policy: bool = False
    recent_docs_tracking_enabled: bool = True
    recent_apps_tracking_enabled: bool = True
    snipping_tool_disabled_by_policy: bool = False
    tailored_experiences_enabled: bool = False
    clipboard_cloud_isolated: bool = True
    clipboard_local_ephemeral: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "clipboard_history_enabled": self.clipboard_history_enabled,
            "cloud_clipboard_enabled": self.cloud_clipboard_enabled,
            "cloud_clipboard_auto_upload": self.cloud_clipboard_auto_upload,
            "clipboard_history_policy_allowed": self.clipboard_history_policy_allowed,
            "cross_device_clipboard_policy_allowed": self.cross_device_clipboard_policy_allowed,
            "clipboard_service_start_type": self.clipboard_service_start_type,
            "activity_feed_policy_enabled": self.activity_feed_policy_enabled,
            "activity_publish_policy_enabled": self.activity_publish_policy_enabled,
            "activity_upload_policy_enabled": self.activity_upload_policy_enabled,
            "recall_ai_analysis_disabled_by_policy": self.recall_ai_analysis_disabled_by_policy,
            "recent_docs_tracking_enabled": self.recent_docs_tracking_enabled,
            "recent_apps_tracking_enabled": self.recent_apps_tracking_enabled,
            "snipping_tool_disabled_by_policy": self.snipping_tool_disabled_by_policy,
            "tailored_experiences_enabled": self.tailored_experiences_enabled,
            "clipboard_cloud_isolated": self.clipboard_cloud_isolated,
            "clipboard_local_ephemeral": self.clipboard_local_ephemeral,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_clipboard_and_shell_history_policy_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsClipboardAndShellHistoryPolicySpec:
    """Validates a `kind: 'read_windows_clipboard_and_shell_history_policy'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_clipboard_and_shell_history_policy action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_clipboard_and_shell_history_policy"
        and kind_v.strip().lower() != "read_windows_clipboard_and_shell_history_policy"
    ):
        raise ValueError("action kind must be 'read_windows_clipboard_and_shell_history_policy'")
    if len(raw) == 1:
        return _new_read_windows_clipboard_and_shell_history_policy_spec()
    if not (raw.keys() <= _READ_CLIP_SHELL_POLICY_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_CLIP_SHELL_POLICY_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_clipboard_and_shell_history_policy has unsupported fields: {', '.join(unknown)}"
        )

    exp_hist: bool | None = None
    if "expect_clipboard_history_enabled" in raw:
        exp_hist = raw["expect_clipboard_history_enabled"]
        if exp_hist is not None and type(exp_hist) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_clipboard_history_enabled must be a boolean"
            )

    exp_cloud: bool | None = None
    if "expect_cloud_clipboard_enabled" in raw:
        exp_cloud = raw["expect_cloud_clipboard_enabled"]
        if exp_cloud is not None and type(exp_cloud) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_cloud_clipboard_enabled must be a boolean"
            )

    exp_iso: bool | None = None
    if "expect_clipboard_cloud_isolated" in raw:
        exp_iso = raw["expect_clipboard_cloud_isolated"]
        if exp_iso is not None and type(exp_iso) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_clipboard_cloud_isolated must be a boolean"
            )

    exp_eph: bool | None = None
    if "expect_clipboard_local_ephemeral" in raw:
        exp_eph = raw["expect_clipboard_local_ephemeral"]
        if exp_eph is not None and type(exp_eph) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_clipboard_local_ephemeral must be a boolean"
            )

    exp_rec: bool | None = None
    if "expect_recall_ai_analysis_disabled" in raw:
        exp_rec = raw["expect_recall_ai_analysis_disabled"]
        if exp_rec is not None and type(exp_rec) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_recall_ai_analysis_disabled must be a boolean"
            )

    exp_docs: bool | None = None
    if "expect_recent_docs_tracking_enabled" in raw:
        exp_docs = raw["expect_recent_docs_tracking_enabled"]
        if exp_docs is not None and type(exp_docs) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_recent_docs_tracking_enabled must be a boolean"
            )

    exp_up: bool | None = None
    if "expect_activity_upload_policy_enabled" in raw:
        exp_up = raw["expect_activity_upload_policy_enabled"]
        if exp_up is not None and type(exp_up) is not bool:
            raise ValueError(
                "read_windows_clipboard_and_shell_history_policy.expect_activity_upload_policy_enabled must be a boolean"
            )

    return _new_read_windows_clipboard_and_shell_history_policy_spec(
        exp_hist, exp_cloud, exp_iso, exp_eph, exp_rec, exp_docs, exp_up
    )


def _default_native_windows_clipboard_and_shell_history_policy() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_clipboard_and_shell_history_policy

        return read_win32_windows_clipboard_and_shell_history_policy()
    except Exception:
        return None


async def execute_read_windows_clipboard_and_shell_history_policy(
    spec: ReadWindowsClipboardAndShellHistoryPolicySpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_clipboard_shell_policy_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsClipboardAndShellHistoryPolicyOutcome:
    """Zero-screenshot, zero-PII Windows Clipboard History, Cloud Sync, Activity Feed & Recall DLP policy sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_clipboard_and_shell_history_policy: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_clipboard_and_shell_history_policy blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_clipboard_shell_policy_fn
        if native_clipboard_shell_policy_fn is not None
        else _default_native_windows_clipboard_and_shell_history_policy
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="unavailable",
            error_code="clipboard_shell_policy_unavailable",
            reason=f"read_windows_clipboard_and_shell_history_policy: Windows policy info unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    clip_hist = bool(raw.get("clipboard_history_enabled", False))
    cloud_clip = bool(raw.get("cloud_clipboard_enabled", False))
    cloud_auto = bool(raw.get("cloud_clipboard_auto_upload", False))
    hist_pol = bool(raw.get("clipboard_history_policy_allowed", True))
    xdev_pol = bool(raw.get("cross_device_clipboard_policy_allowed", True))
    cb_start = str(raw.get("clipboard_service_start_type") or "unknown").strip().lower()
    if cb_start not in ("boot", "system", "automatic", "manual", "disabled", "unknown"):
        cb_start = "unknown"
    act_feed = bool(raw.get("activity_feed_policy_enabled", True))
    act_pub = bool(raw.get("activity_publish_policy_enabled", True))
    act_up = bool(raw.get("activity_upload_policy_enabled", True))
    rec_dis = bool(raw.get("recall_ai_analysis_disabled_by_policy", False))
    rec_docs = bool(raw.get("recent_docs_tracking_enabled", True))
    rec_apps = bool(raw.get("recent_apps_tracking_enabled", True))
    snip_dis = bool(raw.get("snipping_tool_disabled_by_policy", False))
    tailored = bool(raw.get("tailored_experiences_enabled", False))
    cloud_iso = bool(raw.get("clipboard_cloud_isolated", (not cloud_clip) and (not cloud_auto)))
    local_eph = bool(raw.get("clipboard_local_ephemeral", (not clip_hist) and cloud_iso))
    elapsed = _ms()

    common: dict[str, Any] = {
        "clipboard_history_enabled": clip_hist,
        "cloud_clipboard_enabled": cloud_clip,
        "cloud_clipboard_auto_upload": cloud_auto,
        "clipboard_history_policy_allowed": hist_pol,
        "cross_device_clipboard_policy_allowed": xdev_pol,
        "clipboard_service_start_type": cb_start,
        "activity_feed_policy_enabled": act_feed,
        "activity_publish_policy_enabled": act_pub,
        "activity_upload_policy_enabled": act_up,
        "recall_ai_analysis_disabled_by_policy": rec_dis,
        "recent_docs_tracking_enabled": rec_docs,
        "recent_apps_tracking_enabled": rec_apps,
        "snipping_tool_disabled_by_policy": snip_dis,
        "tailored_experiences_enabled": tailored,
        "clipboard_cloud_isolated": cloud_iso,
        "clipboard_local_ephemeral": local_eph,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_clipboard_history_enabled is not None and clip_hist != spec.expect_clipboard_history_enabled:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_history_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected clipboard_history_enabled={spec.expect_clipboard_history_enabled}, got {clip_hist} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_cloud_clipboard_enabled is not None and cloud_clip != spec.expect_cloud_clipboard_enabled:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="cloud_clipboard_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected cloud_clipboard_enabled={spec.expect_cloud_clipboard_enabled}, got {cloud_clip} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_clipboard_cloud_isolated is not None and cloud_iso != spec.expect_clipboard_cloud_isolated:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_cloud_isolated_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected clipboard_cloud_isolated={spec.expect_clipboard_cloud_isolated}, got {cloud_iso} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_clipboard_local_ephemeral is not None and local_eph != spec.expect_clipboard_local_ephemeral:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="clipboard_local_ephemeral_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected clipboard_local_ephemeral={spec.expect_clipboard_local_ephemeral}, got {local_eph} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_recall_ai_analysis_disabled is not None and rec_dis != spec.expect_recall_ai_analysis_disabled:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="recall_ai_policy_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected recall_ai_analysis_disabled_by_policy={spec.expect_recall_ai_analysis_disabled}, got {rec_dis} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_recent_docs_tracking_enabled is not None and rec_docs != spec.expect_recent_docs_tracking_enabled:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="recent_docs_tracking_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected recent_docs_tracking_enabled={spec.expect_recent_docs_tracking_enabled}, got {rec_docs} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_activity_upload_policy_enabled is not None and act_up != spec.expect_activity_upload_policy_enabled:
        return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
            ok=False,
            status="assertion_failed",
            error_code="activity_upload_policy_mismatch",
            reason=f"read_windows_clipboard_and_shell_history_policy expected activity_upload_policy_enabled={spec.expect_activity_upload_policy_enabled}, got {act_up} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowsClipboardAndShellHistoryPolicyOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_clipboard_and_shell_history_policy: history={clip_hist}, cloud={cloud_clip}, "
            f"cloud_isolated={cloud_iso}, local_ephemeral={local_eph}, recall_disabled={rec_dis}, "
            f"recent_docs={rec_docs}, cbdhsvc={cb_start} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 84th Zero-Coordinate Semantic Primitive:
# `kind: "read_windows_filesystem_and_codepage_posture"` (v0.89.0)
# ---------------------------------------------------------------------------

_READ_FS_CODEPAGE_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_utf8_system_beta",
        "expect_ansi_codepage",
        "expect_long_paths_enabled",
        "expect_developer_mode_enabled",
        "expect_powershell_effective_policy",
        "expect_default_terminal_mode",
        "expect_dev_symlink_ready",
    )
)
_VALID_PS_EXEC_POLICIES = frozenset(
    ("restricted", "allsigned", "remotesigned", "unrestricted", "bypass", "undefined")
)
_VALID_TERMINAL_MODES = frozenset(("windows_terminal", "conhost", "system_default", "custom"))


@dataclass(frozen=True, slots=True)
class ReadWindowsFilesystemAndCodepagePostureSpec:
    expect_utf8_system_beta: bool | None = None
    expect_ansi_codepage: int | None = None
    expect_long_paths_enabled: bool | None = None
    expect_developer_mode_enabled: bool | None = None
    expect_powershell_effective_policy: str = ""
    expect_default_terminal_mode: str = ""
    expect_dev_symlink_ready: bool | None = None


_RWFC_S0 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_utf8_system_beta.__set__
_RWFC_S1 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_ansi_codepage.__set__
_RWFC_S2 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_long_paths_enabled.__set__
_RWFC_S3 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_developer_mode_enabled.__set__
_RWFC_S4 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_powershell_effective_policy.__set__
_RWFC_S5 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_default_terminal_mode.__set__
_RWFC_S6 = ReadWindowsFilesystemAndCodepagePostureSpec.expect_dev_symlink_ready.__set__


def _new_read_windows_filesystem_and_codepage_posture_spec(
    expect_utf8_system_beta: bool | None = None,
    expect_ansi_codepage: int | None = None,
    expect_long_paths_enabled: bool | None = None,
    expect_developer_mode_enabled: bool | None = None,
    expect_powershell_effective_policy: str = "",
    expect_default_terminal_mode: str = "",
    expect_dev_symlink_ready: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsFilesystemAndCodepagePostureSpec,
    _s0: Any = _RWFC_S0,
    _s1: Any = _RWFC_S1,
    _s2: Any = _RWFC_S2,
    _s3: Any = _RWFC_S3,
    _s4: Any = _RWFC_S4,
    _s5: Any = _RWFC_S5,
    _s6: Any = _RWFC_S6,
) -> ReadWindowsFilesystemAndCodepagePostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_utf8_system_beta)
    _s1(obj, expect_ansi_codepage)
    _s2(obj, expect_long_paths_enabled)
    _s3(obj, expect_developer_mode_enabled)
    _s4(obj, expect_powershell_effective_policy)
    _s5(obj, expect_default_terminal_mode)
    _s6(obj, expect_dev_symlink_ready)
    return obj


@dataclass(slots=True)
class ReadWindowsFilesystemAndCodepagePostureOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    ansi_codepage: int = 0
    oem_codepage: int = 0
    utf8_system_beta_enabled: bool = False
    long_paths_enabled: bool = False
    ntfs_8dot3_mode: str = "unknown"
    ntfs_last_access_disabled: bool = False
    symlink_local_to_local: bool = True
    symlink_local_to_remote: bool = True
    symlink_remote_to_local: bool = False
    symlink_remote_to_remote: bool = False
    developer_mode_enabled: bool = False
    powershell_group_policy: str = "undefined"
    powershell_machine_policy: str = "undefined"
    powershell_user_policy: str = "undefined"
    powershell_effective_policy: str = "restricted"
    default_terminal_mode: str = "system_default"
    dev_symlink_ready: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "ansi_codepage": self.ansi_codepage,
            "oem_codepage": self.oem_codepage,
            "utf8_system_beta_enabled": self.utf8_system_beta_enabled,
            "long_paths_enabled": self.long_paths_enabled,
            "ntfs_8dot3_mode": self.ntfs_8dot3_mode,
            "ntfs_last_access_disabled": self.ntfs_last_access_disabled,
            "symlink_local_to_local": self.symlink_local_to_local,
            "symlink_local_to_remote": self.symlink_local_to_remote,
            "symlink_remote_to_local": self.symlink_remote_to_local,
            "symlink_remote_to_remote": self.symlink_remote_to_remote,
            "developer_mode_enabled": self.developer_mode_enabled,
            "powershell_group_policy": self.powershell_group_policy,
            "powershell_machine_policy": self.powershell_machine_policy,
            "powershell_user_policy": self.powershell_user_policy,
            "powershell_effective_policy": self.powershell_effective_policy,
            "default_terminal_mode": self.default_terminal_mode,
            "dev_symlink_ready": self.dev_symlink_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_filesystem_and_codepage_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsFilesystemAndCodepagePostureSpec:
    """Validates a `kind: 'read_windows_filesystem_and_codepage_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_filesystem_and_codepage_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_filesystem_and_codepage_posture"
        and kind_v.strip().lower() != "read_windows_filesystem_and_codepage_posture"
    ):
        raise ValueError("action kind must be 'read_windows_filesystem_and_codepage_posture'")
    if len(raw) == 1:
        return _new_read_windows_filesystem_and_codepage_posture_spec()
    if not (raw.keys() <= _READ_FS_CODEPAGE_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_FS_CODEPAGE_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_filesystem_and_codepage_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_u8: bool | None = None
    if "expect_utf8_system_beta" in raw:
        exp_u8 = raw["expect_utf8_system_beta"]
        if exp_u8 is not None and type(exp_u8) is not bool:
            raise ValueError("read_windows_filesystem_and_codepage_posture.expect_utf8_system_beta must be a boolean")

    exp_acp: int | None = None
    if "expect_ansi_codepage" in raw:
        v = raw["expect_ansi_codepage"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 1 or v > 65535:
                raise ValueError(
                    "read_windows_filesystem_and_codepage_posture.expect_ansi_codepage must be integer in [1, 65535]"
                )
            exp_acp = v if type(v) is int else int(v)

    exp_lp: bool | None = None
    if "expect_long_paths_enabled" in raw:
        exp_lp = raw["expect_long_paths_enabled"]
        if exp_lp is not None and type(exp_lp) is not bool:
            raise ValueError(
                "read_windows_filesystem_and_codepage_posture.expect_long_paths_enabled must be a boolean"
            )

    exp_dev: bool | None = None
    if "expect_developer_mode_enabled" in raw:
        exp_dev = raw["expect_developer_mode_enabled"]
        if exp_dev is not None and type(exp_dev) is not bool:
            raise ValueError(
                "read_windows_filesystem_and_codepage_posture.expect_developer_mode_enabled must be a boolean"
            )

    exp_ps = ""
    if "expect_powershell_effective_policy" in raw:
        v = raw["expect_powershell_effective_policy"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    "read_windows_filesystem_and_codepage_posture.expect_powershell_effective_policy must be a string"
                )
            exp_ps = v if v in _VALID_PS_EXEC_POLICIES else v.strip().lower()
            if exp_ps and exp_ps not in _VALID_PS_EXEC_POLICIES:
                raise ValueError(
                    f"read_windows_filesystem_and_codepage_posture.expect_powershell_effective_policy must be one of {sorted(_VALID_PS_EXEC_POLICIES)}"
                )

    exp_tm = ""
    if "expect_default_terminal_mode" in raw:
        v = raw["expect_default_terminal_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    "read_windows_filesystem_and_codepage_posture.expect_default_terminal_mode must be a string"
                )
            exp_tm = v if v in _VALID_TERMINAL_MODES else v.strip().lower()
            if exp_tm and exp_tm not in _VALID_TERMINAL_MODES:
                raise ValueError(
                    f"read_windows_filesystem_and_codepage_posture.expect_default_terminal_mode must be one of {sorted(_VALID_TERMINAL_MODES)}"
                )

    exp_sym: bool | None = None
    if "expect_dev_symlink_ready" in raw:
        exp_sym = raw["expect_dev_symlink_ready"]
        if exp_sym is not None and type(exp_sym) is not bool:
            raise ValueError(
                "read_windows_filesystem_and_codepage_posture.expect_dev_symlink_ready must be a boolean"
            )

    return _new_read_windows_filesystem_and_codepage_posture_spec(
        exp_u8, exp_acp, exp_lp, exp_dev, exp_ps, exp_tm, exp_sym
    )


def _default_native_windows_filesystem_and_codepage_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_filesystem_and_codepage_posture

        return read_win32_windows_filesystem_and_codepage_posture()
    except Exception:
        return None


async def execute_read_windows_filesystem_and_codepage_posture(
    spec: ReadWindowsFilesystemAndCodepagePostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_fs_codepage_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsFilesystemAndCodepagePostureOutcome:
    """Zero-screenshot, zero-PII Windows ANSI/OEM codepage, LongPaths, NTFS symlink & PowerShell posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_filesystem_and_codepage_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsFilesystemAndCodepagePostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_filesystem_and_codepage_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_fs_codepage_fn
        if native_fs_codepage_fn is not None
        else _default_native_windows_filesystem_and_codepage_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="unavailable",
            error_code="filesystem_codepage_unavailable",
            reason=f"read_windows_filesystem_and_codepage_posture: Windows filesystem/codepage info unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    acp = max(0, int(raw.get("ansi_codepage") or 0))
    oemcp = max(0, int(raw.get("oem_codepage") or 0))
    utf8_b = bool(raw.get("utf8_system_beta_enabled", acp == 65001))
    long_p = bool(raw.get("long_paths_enabled", False))
    n83 = str(raw.get("ntfs_8dot3_mode") or "unknown").strip().lower()
    if n83 not in ("enabled_all", "disabled_all", "per_volume", "disabled_non_system", "unknown"):
        n83 = "unknown"
    nla = bool(raw.get("ntfs_last_access_disabled", False))
    s_l2l = bool(raw.get("symlink_local_to_local", True))
    s_l2r = bool(raw.get("symlink_local_to_remote", True))
    s_r2l = bool(raw.get("symlink_remote_to_local", False))
    s_r2r = bool(raw.get("symlink_remote_to_remote", False))
    dev_m = bool(raw.get("developer_mode_enabled", False))
    ps_gp = str(raw.get("powershell_group_policy") or "undefined").strip().lower()
    if ps_gp not in _VALID_PS_EXEC_POLICIES:
        ps_gp = "undefined"
    ps_mach = str(raw.get("powershell_machine_policy") or "undefined").strip().lower()
    if ps_mach not in _VALID_PS_EXEC_POLICIES:
        ps_mach = "undefined"
    ps_user = str(raw.get("powershell_user_policy") or "undefined").strip().lower()
    if ps_user not in _VALID_PS_EXEC_POLICIES:
        ps_user = "undefined"
    ps_eff = str(raw.get("powershell_effective_policy") or "restricted").strip().lower()
    if ps_eff not in _VALID_PS_EXEC_POLICIES:
        ps_eff = "restricted"
    t_mode = str(raw.get("default_terminal_mode") or "system_default").strip().lower()
    if t_mode not in _VALID_TERMINAL_MODES:
        t_mode = "system_default"
    dev_sym = bool(raw.get("dev_symlink_ready", dev_m and s_l2l))
    elapsed = _ms()

    common: dict[str, Any] = {
        "ansi_codepage": acp,
        "oem_codepage": oemcp,
        "utf8_system_beta_enabled": utf8_b,
        "long_paths_enabled": long_p,
        "ntfs_8dot3_mode": n83,
        "ntfs_last_access_disabled": nla,
        "symlink_local_to_local": s_l2l,
        "symlink_local_to_remote": s_l2r,
        "symlink_remote_to_local": s_r2l,
        "symlink_remote_to_remote": s_r2r,
        "developer_mode_enabled": dev_m,
        "powershell_group_policy": ps_gp,
        "powershell_machine_policy": ps_mach,
        "powershell_user_policy": ps_user,
        "powershell_effective_policy": ps_eff,
        "default_terminal_mode": t_mode,
        "dev_symlink_ready": dev_sym,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_utf8_system_beta is not None and utf8_b != spec.expect_utf8_system_beta:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="utf8_system_beta_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected utf8_system_beta_enabled={spec.expect_utf8_system_beta}, got {utf8_b} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_ansi_codepage is not None and acp != spec.expect_ansi_codepage:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="ansi_codepage_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected ansi_codepage={spec.expect_ansi_codepage}, got {acp} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_long_paths_enabled is not None and long_p != spec.expect_long_paths_enabled:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="long_paths_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected long_paths_enabled={spec.expect_long_paths_enabled}, got {long_p} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_developer_mode_enabled is not None and dev_m != spec.expect_developer_mode_enabled:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="developer_mode_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected developer_mode_enabled={spec.expect_developer_mode_enabled}, got {dev_m} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_powershell_effective_policy and ps_eff != spec.expect_powershell_effective_policy:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="powershell_policy_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected powershell_effective_policy={spec.expect_powershell_effective_policy!r}, got {ps_eff!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_default_terminal_mode and t_mode != spec.expect_default_terminal_mode:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="default_terminal_mode_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected default_terminal_mode={spec.expect_default_terminal_mode!r}, got {t_mode!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_dev_symlink_ready is not None and dev_sym != spec.expect_dev_symlink_ready:
        return ReadWindowsFilesystemAndCodepagePostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dev_symlink_ready_mismatch",
            reason=f"read_windows_filesystem_and_codepage_posture expected dev_symlink_ready={spec.expect_dev_symlink_ready}, got {dev_sym} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowsFilesystemAndCodepagePostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_filesystem_and_codepage_posture: acp={acp}/oem={oemcp} (utf8={utf8_b}), "
            f"long_paths={long_p}, ntfs_8dot3={n83}, ps={ps_eff}, term={t_mode}, dev_symlink={dev_sym} "
            f"in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 85th Zero-Coordinate Semantic Primitive Milestone:
# `kind: "read_windows_graphics_capture_and_dwm_composition"` (v0.90.0)
# ---------------------------------------------------------------------------

_READ_DWM_COMP_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_dwm_composition_enabled",
        "expect_min_refresh_hz",
        "expect_hardware_gpu_scheduling",
        "expect_not_remote_session",
        "expect_game_dvr_enabled",
        "expect_compositor_healthy",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWindowsGraphicsCaptureAndDwmCompositionSpec:
    expect_dwm_composition_enabled: bool | None = None
    expect_min_refresh_hz: float | None = None
    expect_hardware_gpu_scheduling: bool | None = None
    expect_not_remote_session: bool | None = None
    expect_game_dvr_enabled: bool | None = None
    expect_compositor_healthy: bool | None = None


_RWGC_S0 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_dwm_composition_enabled.__set__
_RWGC_S1 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_min_refresh_hz.__set__
_RWGC_S2 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_hardware_gpu_scheduling.__set__
_RWGC_S3 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_not_remote_session.__set__
_RWGC_S4 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_game_dvr_enabled.__set__
_RWGC_S5 = ReadWindowsGraphicsCaptureAndDwmCompositionSpec.expect_compositor_healthy.__set__


def _new_read_windows_graphics_capture_and_dwm_composition_spec(
    expect_dwm_composition_enabled: bool | None = None,
    expect_min_refresh_hz: float | None = None,
    expect_hardware_gpu_scheduling: bool | None = None,
    expect_not_remote_session: bool | None = None,
    expect_game_dvr_enabled: bool | None = None,
    expect_compositor_healthy: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsGraphicsCaptureAndDwmCompositionSpec,
    _s0: Any = _RWGC_S0,
    _s1: Any = _RWGC_S1,
    _s2: Any = _RWGC_S2,
    _s3: Any = _RWGC_S3,
    _s4: Any = _RWGC_S4,
    _s5: Any = _RWGC_S5,
) -> ReadWindowsGraphicsCaptureAndDwmCompositionSpec:
    obj = _new(_cls)
    _s0(obj, expect_dwm_composition_enabled)
    _s1(obj, expect_min_refresh_hz)
    _s2(obj, expect_hardware_gpu_scheduling)
    _s3(obj, expect_not_remote_session)
    _s4(obj, expect_game_dvr_enabled)
    _s5(obj, expect_compositor_healthy)
    return obj


@dataclass(slots=True)
class ReadWindowsGraphicsCaptureAndDwmCompositionOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    dwm_composition_enabled: bool = False
    dwm_timing_available: bool = False
    dwm_refresh_rate_hz: float = 0.0
    dwm_compose_rate_hz: float = 0.0
    dwm_frame_period_ms: float = 0.0
    dwm_frames_dropped: int = 0
    dwm_frames_missed: int = 0
    dwm_frames_late: int = 0
    remote_session: bool = False
    hardware_gpu_scheduling_enabled: bool = False
    mpo_disabled_by_policy: bool = False
    transparency_enabled: bool = True
    game_dvr_enabled: bool = False
    game_mode_enabled: bool = True
    wgc_and_dxgi_compositor_healthy: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "dwm_composition_enabled": self.dwm_composition_enabled,
            "dwm_timing_available": self.dwm_timing_available,
            "dwm_refresh_rate_hz": self.dwm_refresh_rate_hz,
            "dwm_compose_rate_hz": self.dwm_compose_rate_hz,
            "dwm_frame_period_ms": self.dwm_frame_period_ms,
            "dwm_frames_dropped": self.dwm_frames_dropped,
            "dwm_frames_missed": self.dwm_frames_missed,
            "dwm_frames_late": self.dwm_frames_late,
            "remote_session": self.remote_session,
            "hardware_gpu_scheduling_enabled": self.hardware_gpu_scheduling_enabled,
            "mpo_disabled_by_policy": self.mpo_disabled_by_policy,
            "transparency_enabled": self.transparency_enabled,
            "game_dvr_enabled": self.game_dvr_enabled,
            "game_mode_enabled": self.game_mode_enabled,
            "wgc_and_dxgi_compositor_healthy": self.wgc_and_dxgi_compositor_healthy,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_graphics_capture_and_dwm_composition_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsGraphicsCaptureAndDwmCompositionSpec:
    """Validates a `kind: 'read_windows_graphics_capture_and_dwm_composition'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_graphics_capture_and_dwm_composition action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_graphics_capture_and_dwm_composition"
        and kind_v.strip().lower() != "read_windows_graphics_capture_and_dwm_composition"
    ):
        raise ValueError("action kind must be 'read_windows_graphics_capture_and_dwm_composition'")
    if len(raw) == 1:
        return _new_read_windows_graphics_capture_and_dwm_composition_spec()
    if not (raw.keys() <= _READ_DWM_COMP_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_DWM_COMP_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_graphics_capture_and_dwm_composition has unsupported fields: {', '.join(unknown)}"
        )

    exp_dwm: bool | None = None
    if "expect_dwm_composition_enabled" in raw:
        exp_dwm = raw["expect_dwm_composition_enabled"]
        if exp_dwm is not None and type(exp_dwm) is not bool:
            raise ValueError(
                "read_windows_graphics_capture_and_dwm_composition.expect_dwm_composition_enabled must be a boolean"
            )

    min_hz: float | None = None
    if "expect_min_refresh_hz" in raw:
        v = raw["expect_min_refresh_hz"]
        if v is not None:
            tv = type(v)
            if tv is int or tv is float:
                fv = float(v)
            elif isinstance(v, bool) or not isinstance(v, (int, float)):
                raise ValueError(
                    "read_windows_graphics_capture_and_dwm_composition.expect_min_refresh_hz must be a number in [1, 1000]"
                )
            else:
                fv = float(v)
            if fv < 1.0 or fv > 1000.0:
                raise ValueError(
                    "read_windows_graphics_capture_and_dwm_composition.expect_min_refresh_hz must be a number in [1, 1000]"
                )
            min_hz = fv

    exp_hags: bool | None = None
    if "expect_hardware_gpu_scheduling" in raw:
        exp_hags = raw["expect_hardware_gpu_scheduling"]
        if exp_hags is not None and type(exp_hags) is not bool:
            raise ValueError(
                "read_windows_graphics_capture_and_dwm_composition.expect_hardware_gpu_scheduling must be a boolean"
            )

    exp_nrem: bool | None = None
    if "expect_not_remote_session" in raw:
        exp_nrem = raw["expect_not_remote_session"]
        if exp_nrem is not None and type(exp_nrem) is not bool:
            raise ValueError(
                "read_windows_graphics_capture_and_dwm_composition.expect_not_remote_session must be a boolean"
            )

    exp_dvr: bool | None = None
    if "expect_game_dvr_enabled" in raw:
        exp_dvr = raw["expect_game_dvr_enabled"]
        if exp_dvr is not None and type(exp_dvr) is not bool:
            raise ValueError(
                "read_windows_graphics_capture_and_dwm_composition.expect_game_dvr_enabled must be a boolean"
            )

    exp_hlth: bool | None = None
    if "expect_compositor_healthy" in raw:
        exp_hlth = raw["expect_compositor_healthy"]
        if exp_hlth is not None and type(exp_hlth) is not bool:
            raise ValueError(
                "read_windows_graphics_capture_and_dwm_composition.expect_compositor_healthy must be a boolean"
            )

    return _new_read_windows_graphics_capture_and_dwm_composition_spec(
        exp_dwm, min_hz, exp_hags, exp_nrem, exp_dvr, exp_hlth
    )


def _default_native_windows_graphics_capture_and_dwm_composition() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_graphics_capture_and_dwm_composition

        return read_win32_windows_graphics_capture_and_dwm_composition()
    except Exception:
        return None


async def execute_read_windows_graphics_capture_and_dwm_composition(
    spec: ReadWindowsGraphicsCaptureAndDwmCompositionSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_dwm_comp_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsGraphicsCaptureAndDwmCompositionOutcome:
    """Zero-screenshot, zero-PII Windows DWM composition timing, HAGS GPU scheduling & capture health sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_graphics_capture_and_dwm_composition: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_graphics_capture_and_dwm_composition blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_dwm_comp_fn
        if native_dwm_comp_fn is not None
        else _default_native_windows_graphics_capture_and_dwm_composition
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="unavailable",
            error_code="dwm_composition_unavailable",
            reason=f"read_windows_graphics_capture_and_dwm_composition: Windows DWM timing unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    dwm_en = bool(raw.get("dwm_composition_enabled", False))
    timing_ok = bool(raw.get("dwm_timing_available", False))
    ref_hz = round(max(0.0, float(raw.get("dwm_refresh_rate_hz") or 0.0)), 3)
    cmp_hz = round(max(0.0, float(raw.get("dwm_compose_rate_hz") or 0.0)), 3)
    period_ms = round(max(0.0, float(raw.get("dwm_frame_period_ms") or 0.0)), 3)
    dropped = max(0, int(raw.get("dwm_frames_dropped") or 0))
    missed = max(0, int(raw.get("dwm_frames_missed") or 0))
    late = max(0, int(raw.get("dwm_frames_late") or 0))
    rem = bool(raw.get("remote_session", False))
    hags = bool(raw.get("hardware_gpu_scheduling_enabled", False))
    mpo_dis = bool(raw.get("mpo_disabled_by_policy", False))
    trans = bool(raw.get("transparency_enabled", True))
    dvr = bool(raw.get("game_dvr_enabled", False))
    gm = bool(raw.get("game_mode_enabled", True))
    healthy = bool(raw.get("wgc_and_dxgi_compositor_healthy", dwm_en and (not rem)))
    elapsed = _ms()

    common: dict[str, Any] = {
        "dwm_composition_enabled": dwm_en,
        "dwm_timing_available": timing_ok,
        "dwm_refresh_rate_hz": ref_hz,
        "dwm_compose_rate_hz": cmp_hz,
        "dwm_frame_period_ms": period_ms,
        "dwm_frames_dropped": dropped,
        "dwm_frames_missed": missed,
        "dwm_frames_late": late,
        "remote_session": rem,
        "hardware_gpu_scheduling_enabled": hags,
        "mpo_disabled_by_policy": mpo_dis,
        "transparency_enabled": trans,
        "game_dvr_enabled": dvr,
        "game_mode_enabled": gm,
        "wgc_and_dxgi_compositor_healthy": healthy,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_dwm_composition_enabled is not None and dwm_en != spec.expect_dwm_composition_enabled:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dwm_composition_mismatch",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected dwm_composition_enabled={spec.expect_dwm_composition_enabled}, got {dwm_en} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_min_refresh_hz is not None and ref_hz < spec.expect_min_refresh_hz:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="dwm_refresh_hz_below_min",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected dwm_refresh_rate_hz >= {spec.expect_min_refresh_hz}, got {ref_hz} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_hardware_gpu_scheduling is not None and hags != spec.expect_hardware_gpu_scheduling:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="hags_scheduling_mismatch",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected hardware_gpu_scheduling_enabled={spec.expect_hardware_gpu_scheduling}, got {hags} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_not_remote_session is not None and (not rem) != spec.expect_not_remote_session:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="remote_session_mismatch",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected not_remote_session={spec.expect_not_remote_session}, got remote={rem} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_game_dvr_enabled is not None and dvr != spec.expect_game_dvr_enabled:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="game_dvr_mismatch",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected game_dvr_enabled={spec.expect_game_dvr_enabled}, got {dvr} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_compositor_healthy is not None and healthy != spec.expect_compositor_healthy:
        return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
            ok=False,
            status="assertion_failed",
            error_code="compositor_healthy_mismatch",
            reason=f"read_windows_graphics_capture_and_dwm_composition expected wgc_and_dxgi_compositor_healthy={spec.expect_compositor_healthy}, got {healthy} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowsGraphicsCaptureAndDwmCompositionOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_graphics_capture_and_dwm_composition: dwm={dwm_en}, "
            f"refresh={ref_hz}Hz ({period_ms}ms), dropped={dropped}/missed={missed}, "
            f"hags={hags}, dvr={dvr}, healthy={healthy} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 86th Zero-Coordinate Semantic Primitive:
# `kind: "read_windows_tls_and_proxy_posture"` (v0.91.0)
# ---------------------------------------------------------------------------

_READ_TLS_PROXY_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_wininet_proxy_enabled",
        "expect_wininet_pac_configured",
        "expect_winhttp_proxy_mode",
        "expect_direct_internet_no_proxy",
        "expect_fips_enabled",
        "expect_modern_tls_ready",
    )
)
_VALID_WINHTTP_PROXY_MODES = frozenset(("direct", "named_proxy", "automatic", "unknown"))


@dataclass(frozen=True, slots=True)
class ReadWindowsTlsAndProxyPostureSpec:
    expect_wininet_proxy_enabled: bool | None = None
    expect_wininet_pac_configured: bool | None = None
    expect_winhttp_proxy_mode: str = ""
    expect_direct_internet_no_proxy: bool | None = None
    expect_fips_enabled: bool | None = None
    expect_modern_tls_ready: bool | None = None


_RWTP_S0 = ReadWindowsTlsAndProxyPostureSpec.expect_wininet_proxy_enabled.__set__
_RWTP_S1 = ReadWindowsTlsAndProxyPostureSpec.expect_wininet_pac_configured.__set__
_RWTP_S2 = ReadWindowsTlsAndProxyPostureSpec.expect_winhttp_proxy_mode.__set__
_RWTP_S3 = ReadWindowsTlsAndProxyPostureSpec.expect_direct_internet_no_proxy.__set__
_RWTP_S4 = ReadWindowsTlsAndProxyPostureSpec.expect_fips_enabled.__set__
_RWTP_S5 = ReadWindowsTlsAndProxyPostureSpec.expect_modern_tls_ready.__set__


def _new_read_windows_tls_and_proxy_posture_spec(
    expect_wininet_proxy_enabled: bool | None = None,
    expect_wininet_pac_configured: bool | None = None,
    expect_winhttp_proxy_mode: str = "",
    expect_direct_internet_no_proxy: bool | None = None,
    expect_fips_enabled: bool | None = None,
    expect_modern_tls_ready: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsTlsAndProxyPostureSpec,
    _s0: Any = _RWTP_S0,
    _s1: Any = _RWTP_S1,
    _s2: Any = _RWTP_S2,
    _s3: Any = _RWTP_S3,
    _s4: Any = _RWTP_S4,
    _s5: Any = _RWTP_S5,
) -> ReadWindowsTlsAndProxyPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_wininet_proxy_enabled)
    _s1(obj, expect_wininet_pac_configured)
    _s2(obj, expect_winhttp_proxy_mode)
    _s3(obj, expect_direct_internet_no_proxy)
    _s4(obj, expect_fips_enabled)
    _s5(obj, expect_modern_tls_ready)
    return obj


@dataclass(slots=True)
class ReadWindowsTlsAndProxyPostureOutcome:
    ok: bool
    status: str  # "ok" | "assertion_failed" | "unavailable" | "denied" | "blocked_by_emergency_stop"
    wininet_proxy_enabled: bool = False
    wininet_auto_detect_enabled: bool = False
    wininet_pac_configured: bool = False
    wininet_manual_proxy_configured: bool = False
    wininet_bypass_list_present: bool = False
    winhttp_proxy_mode: str = "unknown"
    winhttp_manual_proxy_configured: bool = False
    tls_1_2_client_enabled: bool = True
    tls_1_3_client_enabled: bool = True
    legacy_tls_1_0_explicitly_disabled: bool = False
    fips_algorithm_policy_enabled: bool = False
    http2_tls_enabled: bool = True
    direct_internet_no_proxy: bool = True
    modern_tls_ready: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "wininet_proxy_enabled": self.wininet_proxy_enabled,
            "wininet_auto_detect_enabled": self.wininet_auto_detect_enabled,
            "wininet_pac_configured": self.wininet_pac_configured,
            "wininet_manual_proxy_configured": self.wininet_manual_proxy_configured,
            "wininet_bypass_list_present": self.wininet_bypass_list_present,
            "winhttp_proxy_mode": self.winhttp_proxy_mode,
            "winhttp_manual_proxy_configured": self.winhttp_manual_proxy_configured,
            "tls_1_2_client_enabled": self.tls_1_2_client_enabled,
            "tls_1_3_client_enabled": self.tls_1_3_client_enabled,
            "legacy_tls_1_0_explicitly_disabled": self.legacy_tls_1_0_explicitly_disabled,
            "fips_algorithm_policy_enabled": self.fips_algorithm_policy_enabled,
            "http2_tls_enabled": self.http2_tls_enabled,
            "direct_internet_no_proxy": self.direct_internet_no_proxy,
            "modern_tls_ready": self.modern_tls_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_tls_and_proxy_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsTlsAndProxyPostureSpec:
    """Validates a `kind: 'read_windows_tls_and_proxy_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_tls_and_proxy_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_tls_and_proxy_posture"
        and kind_v.strip().lower() != "read_windows_tls_and_proxy_posture"
    ):
        raise ValueError("action kind must be 'read_windows_tls_and_proxy_posture'")
    if len(raw) == 1:
        return _new_read_windows_tls_and_proxy_posture_spec()
    if not (raw.keys() <= _READ_TLS_PROXY_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_TLS_PROXY_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_tls_and_proxy_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_pe: bool | None = None
    if "expect_wininet_proxy_enabled" in raw:
        exp_pe = raw["expect_wininet_proxy_enabled"]
        if exp_pe is not None and type(exp_pe) is not bool:
            raise ValueError("read_windows_tls_and_proxy_posture.expect_wininet_proxy_enabled must be a boolean")

    exp_pac: bool | None = None
    if "expect_wininet_pac_configured" in raw:
        exp_pac = raw["expect_wininet_pac_configured"]
        if exp_pac is not None and type(exp_pac) is not bool:
            raise ValueError("read_windows_tls_and_proxy_posture.expect_wininet_pac_configured must be a boolean")

    exp_whm = ""
    if "expect_winhttp_proxy_mode" in raw:
        v = raw["expect_winhttp_proxy_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_windows_tls_and_proxy_posture.expect_winhttp_proxy_mode must be a string")
            exp_whm = v if v in _VALID_WINHTTP_PROXY_MODES else v.strip().lower()
            if exp_whm and exp_whm not in _VALID_WINHTTP_PROXY_MODES:
                raise ValueError(
                    f"read_windows_tls_and_proxy_posture.expect_winhttp_proxy_mode must be one of {sorted(_VALID_WINHTTP_PROXY_MODES)}"
                )

    exp_dir: bool | None = None
    if "expect_direct_internet_no_proxy" in raw:
        exp_dir = raw["expect_direct_internet_no_proxy"]
        if exp_dir is not None and type(exp_dir) is not bool:
            raise ValueError(
                "read_windows_tls_and_proxy_posture.expect_direct_internet_no_proxy must be a boolean"
            )

    exp_fips: bool | None = None
    if "expect_fips_enabled" in raw:
        exp_fips = raw["expect_fips_enabled"]
        if exp_fips is not None and type(exp_fips) is not bool:
            raise ValueError("read_windows_tls_and_proxy_posture.expect_fips_enabled must be a boolean")

    exp_tls: bool | None = None
    if "expect_modern_tls_ready" in raw:
        exp_tls = raw["expect_modern_tls_ready"]
        if exp_tls is not None and type(exp_tls) is not bool:
            raise ValueError("read_windows_tls_and_proxy_posture.expect_modern_tls_ready must be a boolean")

    return _new_read_windows_tls_and_proxy_posture_spec(
        exp_pe, exp_pac, exp_whm, exp_dir, exp_fips, exp_tls
    )


def _default_native_windows_tls_and_proxy_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_tls_and_proxy_posture

        return read_win32_windows_tls_and_proxy_posture()
    except Exception:
        return None


async def execute_read_windows_tls_and_proxy_posture(
    spec: ReadWindowsTlsAndProxyPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_tls_proxy_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsTlsAndProxyPostureOutcome:
    """Zero-screenshot, zero-PII Windows WinINet/WinHTTP proxy mode, Schannel TLS 1.2/1.3 & FIPS posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_tls_and_proxy_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsTlsAndProxyPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_tls_and_proxy_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_tls_proxy_fn
        if native_tls_proxy_fn is not None
        else _default_native_windows_tls_and_proxy_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="tls_proxy_posture_unavailable",
            reason=f"read_windows_tls_and_proxy_posture: Windows WinHTTP/TLS posture unavailable ({elapsed:.2f} ms)",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    pe = bool(raw.get("wininet_proxy_enabled", False))
    ad = bool(raw.get("wininet_auto_detect_enabled", False))
    pac = bool(raw.get("wininet_pac_configured", False))
    mp = bool(raw.get("wininet_manual_proxy_configured", False))
    byp = bool(raw.get("wininet_bypass_list_present", False))
    whm = str(raw.get("winhttp_proxy_mode") or "unknown").strip().lower()
    if whm not in _VALID_WINHTTP_PROXY_MODES:
        whm = "unknown"
    whp = bool(raw.get("winhttp_manual_proxy_configured", False))
    t12 = bool(raw.get("tls_1_2_client_enabled", True))
    t13 = bool(raw.get("tls_1_3_client_enabled", True))
    t10_dis = bool(raw.get("legacy_tls_1_0_explicitly_disabled", False))
    fips = bool(raw.get("fips_algorithm_policy_enabled", False))
    h2 = bool(raw.get("http2_tls_enabled", True))
    direct = bool(raw.get("direct_internet_no_proxy", (not pe) and (not pac) and (not whp) and whm == "direct"))
    mtls = bool(raw.get("modern_tls_ready", t12))
    elapsed = _ms()

    common: dict[str, Any] = {
        "wininet_proxy_enabled": pe,
        "wininet_auto_detect_enabled": ad,
        "wininet_pac_configured": pac,
        "wininet_manual_proxy_configured": mp,
        "wininet_bypass_list_present": byp,
        "winhttp_proxy_mode": whm,
        "winhttp_manual_proxy_configured": whp,
        "tls_1_2_client_enabled": t12,
        "tls_1_3_client_enabled": t13,
        "legacy_tls_1_0_explicitly_disabled": t10_dis,
        "fips_algorithm_policy_enabled": fips,
        "http2_tls_enabled": h2,
        "direct_internet_no_proxy": direct,
        "modern_tls_ready": mtls,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_wininet_proxy_enabled is not None and pe != spec.expect_wininet_proxy_enabled:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="wininet_proxy_enabled_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected wininet_proxy_enabled={spec.expect_wininet_proxy_enabled}, got {pe} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_wininet_pac_configured is not None and pac != spec.expect_wininet_pac_configured:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="wininet_pac_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected wininet_pac_configured={spec.expect_wininet_pac_configured}, got {pac} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_winhttp_proxy_mode and whm != spec.expect_winhttp_proxy_mode:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="winhttp_proxy_mode_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected winhttp_proxy_mode={spec.expect_winhttp_proxy_mode!r}, got {whm!r} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_direct_internet_no_proxy is not None and direct != spec.expect_direct_internet_no_proxy:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="direct_internet_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected direct_internet_no_proxy={spec.expect_direct_internet_no_proxy}, got {direct} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_fips_enabled is not None and fips != spec.expect_fips_enabled:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="fips_policy_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected fips_algorithm_policy_enabled={spec.expect_fips_enabled}, got {fips} ({elapsed:.2f} ms)",
            **common,
        )
    if spec.expect_modern_tls_ready is not None and mtls != spec.expect_modern_tls_ready:
        return ReadWindowsTlsAndProxyPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="modern_tls_mismatch",
            reason=f"read_windows_tls_and_proxy_posture expected modern_tls_ready={spec.expect_modern_tls_ready}, got {mtls} ({elapsed:.2f} ms)",
            **common,
        )

    return ReadWindowsTlsAndProxyPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_tls_and_proxy_posture: wininet_proxy={pe} (pac={pac}), "
            f"winhttp={whm}, direct={direct}, tls1.2={t12}/tls1.3={t13}, fips={fips} "
            f"in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 87th Zero-Coordinate Primitive: `read_windows_device_encryption_and_tpm_posture`
# ---------------------------------------------------------------------------

_READ_TPM_ENCRYPTION_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_tpm_present",
        "expect_tpm_version",
        "expect_secure_boot_enabled",
        "expect_vbs_enabled",
        "expect_auto_device_encryption_prevented",
        "expect_hardware_root_of_trust_ready",
    }
)

_VALID_TPM_VERSIONS = frozenset({"2.0", "1.2", "none", "unknown"})


@dataclass(frozen=True, slots=True)
class ReadWindowsDeviceEncryptionAndTpmPostureSpec:
    """Zero-screenshot, zero-elevation, zero-PII Windows TPM 2.0, Secure Boot, VBS/HVCI & BitLocker/FVE posture sentinel."""

    expect_tpm_present: bool | None = None
    expect_tpm_version: str = ""
    expect_secure_boot_enabled: bool | None = None
    expect_vbs_enabled: bool | None = None
    expect_auto_device_encryption_prevented: bool | None = None
    expect_hardware_root_of_trust_ready: bool | None = None


_RWDETP_S0 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_tpm_present.__set__
_RWDETP_S1 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_tpm_version.__set__
_RWDETP_S2 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_secure_boot_enabled.__set__
_RWDETP_S3 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_vbs_enabled.__set__
_RWDETP_S4 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_auto_device_encryption_prevented.__set__
_RWDETP_S5 = ReadWindowsDeviceEncryptionAndTpmPostureSpec.expect_hardware_root_of_trust_ready.__set__


def _new_read_windows_device_encryption_and_tpm_posture_spec(
    expect_tpm_present: bool | None = None,
    expect_tpm_version: str = "",
    expect_secure_boot_enabled: bool | None = None,
    expect_vbs_enabled: bool | None = None,
    expect_auto_device_encryption_prevented: bool | None = None,
    expect_hardware_root_of_trust_ready: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsDeviceEncryptionAndTpmPostureSpec,
    _s0: Any = _RWDETP_S0,
    _s1: Any = _RWDETP_S1,
    _s2: Any = _RWDETP_S2,
    _s3: Any = _RWDETP_S3,
    _s4: Any = _RWDETP_S4,
    _s5: Any = _RWDETP_S5,
) -> ReadWindowsDeviceEncryptionAndTpmPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_tpm_present)
    _s1(obj, expect_tpm_version)
    _s2(obj, expect_secure_boot_enabled)
    _s3(obj, expect_vbs_enabled)
    _s4(obj, expect_auto_device_encryption_prevented)
    _s5(obj, expect_hardware_root_of_trust_ready)
    return obj


@dataclass(slots=True)
class ReadWindowsDeviceEncryptionAndTpmPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    tpm_present: bool = False
    tpm_version: str = "none"
    tpm_interface_type: str = "none"
    tpm_service_start_type: str = "unknown"
    bdesvc_start_type: str = "unknown"
    secure_boot_enabled: bool | None = None
    vbs_enabled: bool = False
    hvci_enabled: bool = False
    credential_guard_mode: str = "default"
    kernel_dma_protection_policy: str = "default"
    auto_device_encryption_prevented: bool = False
    bitlocker_fve_policy_configured: bool = False
    biometrics_policy_allowed: bool = True
    windows_hello_for_business_policy_configured: bool = False
    hardware_root_of_trust_ready: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "tpm_present": self.tpm_present,
            "tpm_version": self.tpm_version,
            "tpm_interface_type": self.tpm_interface_type,
            "tpm_service_start_type": self.tpm_service_start_type,
            "bdesvc_start_type": self.bdesvc_start_type,
            "secure_boot_enabled": self.secure_boot_enabled,
            "vbs_enabled": self.vbs_enabled,
            "hvci_enabled": self.hvci_enabled,
            "credential_guard_mode": self.credential_guard_mode,
            "kernel_dma_protection_policy": self.kernel_dma_protection_policy,
            "auto_device_encryption_prevented": self.auto_device_encryption_prevented,
            "bitlocker_fve_policy_configured": self.bitlocker_fve_policy_configured,
            "biometrics_policy_allowed": self.biometrics_policy_allowed,
            "windows_hello_for_business_policy_configured": self.windows_hello_for_business_policy_configured,
            "hardware_root_of_trust_ready": self.hardware_root_of_trust_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_device_encryption_and_tpm_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsDeviceEncryptionAndTpmPostureSpec:
    """Validates a `kind: 'read_windows_device_encryption_and_tpm_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_device_encryption_and_tpm_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_device_encryption_and_tpm_posture"
        and kind_v.strip().lower() != "read_windows_device_encryption_and_tpm_posture"
    ):
        raise ValueError("action kind must be 'read_windows_device_encryption_and_tpm_posture'")
    if len(raw) == 1:
        return _new_read_windows_device_encryption_and_tpm_posture_spec()
    if not (raw.keys() <= _READ_TPM_ENCRYPTION_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_TPM_ENCRYPTION_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_device_encryption_and_tpm_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_tp: bool | None = None
    if "expect_tpm_present" in raw:
        exp_tp = raw["expect_tpm_present"]
        if exp_tp is not None and type(exp_tp) is not bool:
            raise ValueError("read_windows_device_encryption_and_tpm_posture.expect_tpm_present must be a boolean")

    exp_tv = ""
    if "expect_tpm_version" in raw:
        v = raw["expect_tpm_version"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError("read_windows_device_encryption_and_tpm_posture.expect_tpm_version must be a string")
            exp_tv = v if v in _VALID_TPM_VERSIONS else v.strip().lower()
            if exp_tv and exp_tv not in _VALID_TPM_VERSIONS:
                raise ValueError(
                    f"read_windows_device_encryption_and_tpm_posture.expect_tpm_version must be one of {sorted(_VALID_TPM_VERSIONS)}"
                )

    exp_sb: bool | None = None
    if "expect_secure_boot_enabled" in raw:
        exp_sb = raw["expect_secure_boot_enabled"]
        if exp_sb is not None and type(exp_sb) is not bool:
            raise ValueError(
                "read_windows_device_encryption_and_tpm_posture.expect_secure_boot_enabled must be a boolean"
            )

    exp_vbs: bool | None = None
    if "expect_vbs_enabled" in raw:
        exp_vbs = raw["expect_vbs_enabled"]
        if exp_vbs is not None and type(exp_vbs) is not bool:
            raise ValueError("read_windows_device_encryption_and_tpm_posture.expect_vbs_enabled must be a boolean")

    exp_pde: bool | None = None
    if "expect_auto_device_encryption_prevented" in raw:
        exp_pde = raw["expect_auto_device_encryption_prevented"]
        if exp_pde is not None and type(exp_pde) is not bool:
            raise ValueError(
                "read_windows_device_encryption_and_tpm_posture.expect_auto_device_encryption_prevented must be a boolean"
            )

    exp_rot: bool | None = None
    if "expect_hardware_root_of_trust_ready" in raw:
        exp_rot = raw["expect_hardware_root_of_trust_ready"]
        if exp_rot is not None and type(exp_rot) is not bool:
            raise ValueError(
                "read_windows_device_encryption_and_tpm_posture.expect_hardware_root_of_trust_ready must be a boolean"
            )

    return _new_read_windows_device_encryption_and_tpm_posture_spec(
        exp_tp, exp_tv, exp_sb, exp_vbs, exp_pde, exp_rot
    )


def _default_native_windows_device_encryption_and_tpm_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_device_encryption_and_tpm_posture

        return read_win32_windows_device_encryption_and_tpm_posture()
    except Exception:
        return None


async def execute_read_windows_device_encryption_and_tpm_posture(
    spec: ReadWindowsDeviceEncryptionAndTpmPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_tpm_encryption_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsDeviceEncryptionAndTpmPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-PII Windows TPM 2.0, Secure Boot, VBS/HVCI & BitLocker/FVE posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_device_encryption_and_tpm_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_device_encryption_and_tpm_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_tpm_encryption_fn
        if native_tpm_encryption_fn is not None
        else _default_native_windows_device_encryption_and_tpm_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="tpm_encryption_posture_unavailable",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture: Windows TBS/TPM encryption posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    tp = bool(raw.get("tpm_present", False))
    tv = str(raw.get("tpm_version") or "none").strip().lower()
    if tv not in _VALID_TPM_VERSIONS:
        tv = "unknown"
    tif = str(raw.get("tpm_interface_type") or ("none" if not tp else "unknown")).strip().lower()
    tsvc = str(raw.get("tpm_service_start_type") or "unknown").strip().lower()
    bdesvc = str(raw.get("bdesvc_start_type") or "unknown").strip().lower()
    sb_raw = raw.get("secure_boot_enabled")
    sb: bool | None = (bool(sb_raw) if sb_raw is not None else None)
    vbs = bool(raw.get("vbs_enabled", False))
    hvci = bool(raw.get("hvci_enabled", False))
    cg = str(raw.get("credential_guard_mode") or "default").strip().lower()
    dma = str(raw.get("kernel_dma_protection_policy") or "default").strip().lower()
    pde = bool(raw.get("auto_device_encryption_prevented", False))
    fve = bool(raw.get("bitlocker_fve_policy_configured", False))
    bio = bool(raw.get("biometrics_policy_allowed", True))
    whfb = bool(raw.get("windows_hello_for_business_policy_configured", False))
    rot = bool(raw.get("hardware_root_of_trust_ready", tp and tv == "2.0"))
    elapsed = _ms()

    common: dict[str, Any] = {
        "tpm_present": tp,
        "tpm_version": tv,
        "tpm_interface_type": tif,
        "tpm_service_start_type": tsvc,
        "bdesvc_start_type": bdesvc,
        "secure_boot_enabled": sb,
        "vbs_enabled": vbs,
        "hvci_enabled": hvci,
        "credential_guard_mode": cg,
        "kernel_dma_protection_policy": dma,
        "auto_device_encryption_prevented": pde,
        "bitlocker_fve_policy_configured": fve,
        "biometrics_policy_allowed": bio,
        "windows_hello_for_business_policy_configured": whfb,
        "hardware_root_of_trust_ready": rot,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_tpm_present is not None and tp != spec.expect_tpm_present:
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="tpm_present_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected tpm_present={spec.expect_tpm_present}, "
                f"got {tp} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_tpm_version and tv != spec.expect_tpm_version:
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="tpm_version_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected tpm_version={spec.expect_tpm_version!r}, "
                f"got {tv!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_secure_boot_enabled is not None and sb != spec.expect_secure_boot_enabled:
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="secure_boot_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected secure_boot_enabled={spec.expect_secure_boot_enabled}, "
                f"got {sb} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_vbs_enabled is not None and vbs != spec.expect_vbs_enabled:
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="vbs_enabled_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected vbs_enabled={spec.expect_vbs_enabled}, "
                f"got {vbs} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if (
        spec.expect_auto_device_encryption_prevented is not None
        and pde != spec.expect_auto_device_encryption_prevented
    ):
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="auto_device_encryption_prevented_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected "
                f"auto_device_encryption_prevented={spec.expect_auto_device_encryption_prevented}, "
                f"got {pde} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_hardware_root_of_trust_ready is not None and rot != spec.expect_hardware_root_of_trust_ready:
        return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="hardware_root_of_trust_mismatch",
            reason=(
                f"read_windows_device_encryption_and_tpm_posture expected "
                f"hardware_root_of_trust_ready={spec.expect_hardware_root_of_trust_ready}, "
                f"got {rot} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowsDeviceEncryptionAndTpmPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_device_encryption_and_tpm_posture: tpm={tv}({tif}), "
            f"secure_boot={sb}, vbs={vbs}, hvci={hvci}, fve_policy={fve}, rot_ready={rot} "
            f"in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 88th Zero-Coordinate Primitive: `read_windows_event_log_and_reliability_posture`
# ---------------------------------------------------------------------------

_READ_EVENTLOG_RELIABILITY_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_eventlog_running",
        "expect_wer_dont_show_ui",
        "expect_wer_disabled",
        "expect_crash_dump_mode",
        "expect_crash_auto_reboot",
        "expect_event_logging_healthy",
    }
)

_VALID_CRASH_DUMP_MODES = frozenset({"none", "complete", "kernel", "small_minidump", "automatic", "unknown"})


@dataclass(frozen=True, slots=True)
class ReadWindowsEventLogAndReliabilityPostureSpec:
    """Zero-screenshot, zero-elevation, zero-PII Windows Event Log, WER crash-dialog & CrashControl posture sentinel."""

    expect_eventlog_running: bool | None = None
    expect_wer_dont_show_ui: bool | None = None
    expect_wer_disabled: bool | None = None
    expect_crash_dump_mode: str = ""
    expect_crash_auto_reboot: bool | None = None
    expect_event_logging_healthy: bool | None = None


_RWELRP_S0 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_eventlog_running.__set__
_RWELRP_S1 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_wer_dont_show_ui.__set__
_RWELRP_S2 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_wer_disabled.__set__
_RWELRP_S3 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_crash_dump_mode.__set__
_RWELRP_S4 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_crash_auto_reboot.__set__
_RWELRP_S5 = ReadWindowsEventLogAndReliabilityPostureSpec.expect_event_logging_healthy.__set__


def _new_read_windows_event_log_and_reliability_posture_spec(
    expect_eventlog_running: bool | None = None,
    expect_wer_dont_show_ui: bool | None = None,
    expect_wer_disabled: bool | None = None,
    expect_crash_dump_mode: str = "",
    expect_crash_auto_reboot: bool | None = None,
    expect_event_logging_healthy: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsEventLogAndReliabilityPostureSpec,
    _s0: Any = _RWELRP_S0,
    _s1: Any = _RWELRP_S1,
    _s2: Any = _RWELRP_S2,
    _s3: Any = _RWELRP_S3,
    _s4: Any = _RWELRP_S4,
    _s5: Any = _RWELRP_S5,
) -> ReadWindowsEventLogAndReliabilityPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_eventlog_running)
    _s1(obj, expect_wer_dont_show_ui)
    _s2(obj, expect_wer_disabled)
    _s3(obj, expect_crash_dump_mode)
    _s4(obj, expect_crash_auto_reboot)
    _s5(obj, expect_event_logging_healthy)
    return obj


@dataclass(slots=True)
class ReadWindowsEventLogAndReliabilityPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    eventlog_service_state: str = "unknown"
    eventlog_start_type: str = "unknown"
    wer_service_state: str = "unknown"
    wer_start_type: str = "unknown"
    wer_disabled: bool = False
    wer_dont_show_ui: bool = False
    wer_local_dumps_configured: bool = False
    crash_dump_mode: str = "unknown"
    crash_auto_reboot_enabled: bool = False
    crash_log_event_enabled: bool = False
    application_log_max_mb: float | None = None
    system_log_max_mb: float | None = None
    dirty_shutdown_flag: bool = False
    shutdown_event_tracker_enabled: bool = False
    event_logging_healthy: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "eventlog_service_state": self.eventlog_service_state,
            "eventlog_start_type": self.eventlog_start_type,
            "wer_service_state": self.wer_service_state,
            "wer_start_type": self.wer_start_type,
            "wer_disabled": self.wer_disabled,
            "wer_dont_show_ui": self.wer_dont_show_ui,
            "wer_local_dumps_configured": self.wer_local_dumps_configured,
            "crash_dump_mode": self.crash_dump_mode,
            "crash_auto_reboot_enabled": self.crash_auto_reboot_enabled,
            "crash_log_event_enabled": self.crash_log_event_enabled,
            "application_log_max_mb": self.application_log_max_mb,
            "system_log_max_mb": self.system_log_max_mb,
            "dirty_shutdown_flag": self.dirty_shutdown_flag,
            "shutdown_event_tracker_enabled": self.shutdown_event_tracker_enabled,
            "event_logging_healthy": self.event_logging_healthy,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_event_log_and_reliability_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsEventLogAndReliabilityPostureSpec:
    """Validates a `kind: 'read_windows_event_log_and_reliability_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_event_log_and_reliability_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_event_log_and_reliability_posture"
        and kind_v.strip().lower() != "read_windows_event_log_and_reliability_posture"
    ):
        raise ValueError("action kind must be 'read_windows_event_log_and_reliability_posture'")
    if len(raw) == 1:
        return _new_read_windows_event_log_and_reliability_posture_spec()
    if not (raw.keys() <= _READ_EVENTLOG_RELIABILITY_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_EVENTLOG_RELIABILITY_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_event_log_and_reliability_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_ev: bool | None = None
    if "expect_eventlog_running" in raw:
        exp_ev = raw["expect_eventlog_running"]
        if exp_ev is not None and type(exp_ev) is not bool:
            raise ValueError(
                "read_windows_event_log_and_reliability_posture.expect_eventlog_running must be a boolean"
            )

    exp_ui: bool | None = None
    if "expect_wer_dont_show_ui" in raw:
        exp_ui = raw["expect_wer_dont_show_ui"]
        if exp_ui is not None and type(exp_ui) is not bool:
            raise ValueError(
                "read_windows_event_log_and_reliability_posture.expect_wer_dont_show_ui must be a boolean"
            )

    exp_wdis: bool | None = None
    if "expect_wer_disabled" in raw:
        exp_wdis = raw["expect_wer_disabled"]
        if exp_wdis is not None and type(exp_wdis) is not bool:
            raise ValueError(
                "read_windows_event_log_and_reliability_posture.expect_wer_disabled must be a boolean"
            )

    exp_cdm = ""
    if "expect_crash_dump_mode" in raw:
        v = raw["expect_crash_dump_mode"]
        if v is not None:
            if type(v) is not str and not isinstance(v, str):
                raise ValueError(
                    "read_windows_event_log_and_reliability_posture.expect_crash_dump_mode must be a string"
                )
            exp_cdm = v if v in _VALID_CRASH_DUMP_MODES else v.strip().lower()
            if exp_cdm and exp_cdm not in _VALID_CRASH_DUMP_MODES:
                raise ValueError(
                    f"read_windows_event_log_and_reliability_posture.expect_crash_dump_mode must be one of {sorted(_VALID_CRASH_DUMP_MODES)}"
                )

    exp_ar: bool | None = None
    if "expect_crash_auto_reboot" in raw:
        exp_ar = raw["expect_crash_auto_reboot"]
        if exp_ar is not None and type(exp_ar) is not bool:
            raise ValueError(
                "read_windows_event_log_and_reliability_posture.expect_crash_auto_reboot must be a boolean"
            )

    exp_hlth: bool | None = None
    if "expect_event_logging_healthy" in raw:
        exp_hlth = raw["expect_event_logging_healthy"]
        if exp_hlth is not None and type(exp_hlth) is not bool:
            raise ValueError(
                "read_windows_event_log_and_reliability_posture.expect_event_logging_healthy must be a boolean"
            )

    return _new_read_windows_event_log_and_reliability_posture_spec(
        exp_ev, exp_ui, exp_wdis, exp_cdm, exp_ar, exp_hlth
    )


def _default_native_windows_event_log_and_reliability_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_event_log_and_reliability_posture

        return read_win32_windows_event_log_and_reliability_posture()
    except Exception:
        return None


async def execute_read_windows_event_log_and_reliability_posture(
    spec: ReadWindowsEventLogAndReliabilityPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_event_log_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsEventLogAndReliabilityPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-PII Windows Event Log, WER crash-dialog & CrashControl posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_event_log_and_reliability_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsEventLogAndReliabilityPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_event_log_and_reliability_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_event_log_fn
        if native_event_log_fn is not None
        else _default_native_windows_event_log_and_reliability_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="event_log_reliability_unavailable",
            reason=(
                f"read_windows_event_log_and_reliability_posture: Windows EventLog/WER posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    ev_st = str(raw.get("eventlog_service_state") or "unknown").strip().lower()
    ev_start = str(raw.get("eventlog_start_type") or "unknown").strip().lower()
    wer_st = str(raw.get("wer_service_state") or "unknown").strip().lower()
    wer_start = str(raw.get("wer_start_type") or "unknown").strip().lower()
    wer_dis = bool(raw.get("wer_disabled", False))
    wer_ui = bool(raw.get("wer_dont_show_ui", False))
    wer_ld = bool(raw.get("wer_local_dumps_configured", False))
    cdm = str(raw.get("crash_dump_mode") or "unknown").strip().lower()
    if cdm not in _VALID_CRASH_DUMP_MODES:
        cdm = "unknown"
    ar = bool(raw.get("crash_auto_reboot_enabled", False))
    le = bool(raw.get("crash_log_event_enabled", False))
    app_mb = raw.get("application_log_max_mb")
    app_mb_f: float | None = float(app_mb) if isinstance(app_mb, (int, float)) else None
    sys_mb = raw.get("system_log_max_mb")
    sys_mb_f: float | None = float(sys_mb) if isinstance(sys_mb, (int, float)) else None
    dirty = bool(raw.get("dirty_shutdown_flag", False))
    s_trk = bool(raw.get("shutdown_event_tracker_enabled", False))
    hlth = bool(raw.get("event_logging_healthy", ev_st == "running" and ev_start != "disabled"))
    elapsed = _ms()

    common: dict[str, Any] = {
        "eventlog_service_state": ev_st,
        "eventlog_start_type": ev_start,
        "wer_service_state": wer_st,
        "wer_start_type": wer_start,
        "wer_disabled": wer_dis,
        "wer_dont_show_ui": wer_ui,
        "wer_local_dumps_configured": wer_ld,
        "crash_dump_mode": cdm,
        "crash_auto_reboot_enabled": ar,
        "crash_log_event_enabled": le,
        "application_log_max_mb": app_mb_f,
        "system_log_max_mb": sys_mb_f,
        "dirty_shutdown_flag": dirty,
        "shutdown_event_tracker_enabled": s_trk,
        "event_logging_healthy": hlth,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    ev_running = ev_st == "running"
    if spec.expect_eventlog_running is not None and ev_running != spec.expect_eventlog_running:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="eventlog_running_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected eventlog_running={spec.expect_eventlog_running}, "
                f"got {ev_running} (state={ev_st!r}) ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_wer_dont_show_ui is not None and wer_ui != spec.expect_wer_dont_show_ui:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="wer_dont_show_ui_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected wer_dont_show_ui={spec.expect_wer_dont_show_ui}, "
                f"got {wer_ui} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_wer_disabled is not None and wer_dis != spec.expect_wer_disabled:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="wer_disabled_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected wer_disabled={spec.expect_wer_disabled}, "
                f"got {wer_dis} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_crash_dump_mode and cdm != spec.expect_crash_dump_mode:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="crash_dump_mode_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected crash_dump_mode={spec.expect_crash_dump_mode!r}, "
                f"got {cdm!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_crash_auto_reboot is not None and ar != spec.expect_crash_auto_reboot:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="crash_auto_reboot_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected crash_auto_reboot_enabled={spec.expect_crash_auto_reboot}, "
                f"got {ar} ({elapsed:.2f} ms)"
            ),
            **common,
        )
    if spec.expect_event_logging_healthy is not None and hlth != spec.expect_event_logging_healthy:
        return ReadWindowsEventLogAndReliabilityPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="event_logging_healthy_mismatch",
            reason=(
                f"read_windows_event_log_and_reliability_posture expected event_logging_healthy={spec.expect_event_logging_healthy}, "
                f"got {hlth} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowsEventLogAndReliabilityPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_event_log_and_reliability_posture: eventlog={ev_st}({ev_start}), "
            f"wer={wer_st}(dont_show_ui={wer_ui}, dis={wer_dis}), dump={cdm}(auto_reboot={ar}), "
            f"dirty_shutdown={dirty} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 89th Zero-Coordinate Primitive: `read_windows_speech_and_dictation_posture`
# ---------------------------------------------------------------------------

_READ_SPEECH_DICTATION_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_online_speech_enabled",
        "expect_offline_speech_privacy_isolated",
        "expect_voice_activation_enabled",
        "expect_tts_speech_ready",
        "expect_has_zh_cn_tts",
        "expect_has_en_us_tts",
        "min_tts_voice_count",
    }
)


@dataclass(frozen=True, slots=True)
class ReadWindowsSpeechAndDictationPostureSpec:
    """Zero-screenshot, zero-elevation, zero-mic, zero-PII Windows Speech Privacy, Dictation & TTS posture sentinel."""

    expect_online_speech_enabled: bool | None = None
    expect_offline_speech_privacy_isolated: bool | None = None
    expect_voice_activation_enabled: bool | None = None
    expect_tts_speech_ready: bool | None = None
    expect_has_zh_cn_tts: bool | None = None
    expect_has_en_us_tts: bool | None = None
    min_tts_voice_count: int | None = None


_RWSDP_S0 = ReadWindowsSpeechAndDictationPostureSpec.expect_online_speech_enabled.__set__
_RWSDP_S1 = ReadWindowsSpeechAndDictationPostureSpec.expect_offline_speech_privacy_isolated.__set__
_RWSDP_S2 = ReadWindowsSpeechAndDictationPostureSpec.expect_voice_activation_enabled.__set__
_RWSDP_S3 = ReadWindowsSpeechAndDictationPostureSpec.expect_tts_speech_ready.__set__
_RWSDP_S4 = ReadWindowsSpeechAndDictationPostureSpec.expect_has_zh_cn_tts.__set__
_RWSDP_S5 = ReadWindowsSpeechAndDictationPostureSpec.expect_has_en_us_tts.__set__
_RWSDP_S6 = ReadWindowsSpeechAndDictationPostureSpec.min_tts_voice_count.__set__


def _new_read_windows_speech_and_dictation_posture_spec(
    expect_online_speech_enabled: bool | None = None,
    expect_offline_speech_privacy_isolated: bool | None = None,
    expect_voice_activation_enabled: bool | None = None,
    expect_tts_speech_ready: bool | None = None,
    expect_has_zh_cn_tts: bool | None = None,
    expect_has_en_us_tts: bool | None = None,
    min_tts_voice_count: int | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsSpeechAndDictationPostureSpec,
    _s0: Any = _RWSDP_S0,
    _s1: Any = _RWSDP_S1,
    _s2: Any = _RWSDP_S2,
    _s3: Any = _RWSDP_S3,
    _s4: Any = _RWSDP_S4,
    _s5: Any = _RWSDP_S5,
    _s6: Any = _RWSDP_S6,
) -> ReadWindowsSpeechAndDictationPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_online_speech_enabled)
    _s1(obj, expect_offline_speech_privacy_isolated)
    _s2(obj, expect_voice_activation_enabled)
    _s3(obj, expect_tts_speech_ready)
    _s4(obj, expect_has_zh_cn_tts)
    _s5(obj, expect_has_en_us_tts)
    _s6(obj, min_tts_voice_count)
    return obj


@dataclass(slots=True)
class ReadWindowsSpeechAndDictationPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    online_speech_recognition_enabled: bool = False
    online_speech_policy_allowed: bool = True
    speech_model_update_policy_allowed: bool = True
    voice_activation_enabled: bool = False
    voice_activation_on_lockscreen: bool = False
    voice_typing_auto_punctuation: bool = False
    narrator_running: bool = False
    audio_ducking_mode: str = "default"
    sapi_tts_voice_count: int = 0
    onecore_tts_voice_count: int = 0
    total_tts_voice_count: int = 0
    has_zh_cn_tts_voice: bool = False
    has_en_us_tts_voice: bool = False
    sapi_recognizer_count: int = 0
    onecore_recognizer_count: int = 0
    offline_speech_privacy_isolated: bool = True
    tts_speech_ready: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "online_speech_recognition_enabled": self.online_speech_recognition_enabled,
            "online_speech_policy_allowed": self.online_speech_policy_allowed,
            "speech_model_update_policy_allowed": self.speech_model_update_policy_allowed,
            "voice_activation_enabled": self.voice_activation_enabled,
            "voice_activation_on_lockscreen": self.voice_activation_on_lockscreen,
            "voice_typing_auto_punctuation": self.voice_typing_auto_punctuation,
            "narrator_running": self.narrator_running,
            "audio_ducking_mode": self.audio_ducking_mode,
            "sapi_tts_voice_count": self.sapi_tts_voice_count,
            "onecore_tts_voice_count": self.onecore_tts_voice_count,
            "total_tts_voice_count": self.total_tts_voice_count,
            "has_zh_cn_tts_voice": self.has_zh_cn_tts_voice,
            "has_en_us_tts_voice": self.has_en_us_tts_voice,
            "sapi_recognizer_count": self.sapi_recognizer_count,
            "onecore_recognizer_count": self.onecore_recognizer_count,
            "offline_speech_privacy_isolated": self.offline_speech_privacy_isolated,
            "tts_speech_ready": self.tts_speech_ready,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_speech_and_dictation_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsSpeechAndDictationPostureSpec:
    """Validates a `kind: 'read_windows_speech_and_dictation_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_speech_and_dictation_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_speech_and_dictation_posture"
        and kind_v.strip().lower() != "read_windows_speech_and_dictation_posture"
    ):
        raise ValueError("action kind must be 'read_windows_speech_and_dictation_posture'")
    if len(raw) == 1:
        return _new_read_windows_speech_and_dictation_posture_spec()
    if not (raw.keys() <= _READ_SPEECH_DICTATION_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_SPEECH_DICTATION_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_speech_and_dictation_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_on: bool | None = None
    if "expect_online_speech_enabled" in raw:
        exp_on = raw["expect_online_speech_enabled"]
        if exp_on is not None and type(exp_on) is not bool:
            raise ValueError(
                "read_windows_speech_and_dictation_posture.expect_online_speech_enabled must be a boolean"
            )

    exp_off: bool | None = None
    if "expect_offline_speech_privacy_isolated" in raw:
        exp_off = raw["expect_offline_speech_privacy_isolated"]
        if exp_off is not None and type(exp_off) is not bool:
            raise ValueError(
                "read_windows_speech_and_dictation_posture.expect_offline_speech_privacy_isolated must be a boolean"
            )

    exp_va: bool | None = None
    if "expect_voice_activation_enabled" in raw:
        exp_va = raw["expect_voice_activation_enabled"]
        if exp_va is not None and type(exp_va) is not bool:
            raise ValueError(
                "read_windows_speech_and_dictation_posture.expect_voice_activation_enabled must be a boolean"
            )

    exp_tts: bool | None = None
    if "expect_tts_speech_ready" in raw:
        exp_tts = raw["expect_tts_speech_ready"]
        if exp_tts is not None and type(exp_tts) is not bool:
            raise ValueError(
                "read_windows_speech_and_dictation_posture.expect_tts_speech_ready must be a boolean"
            )

    exp_zh: bool | None = None
    if "expect_has_zh_cn_tts" in raw:
        exp_zh = raw["expect_has_zh_cn_tts"]
        if exp_zh is not None and type(exp_zh) is not bool:
            raise ValueError("read_windows_speech_and_dictation_posture.expect_has_zh_cn_tts must be a boolean")

    exp_en: bool | None = None
    if "expect_has_en_us_tts" in raw:
        exp_en = raw["expect_has_en_us_tts"]
        if exp_en is not None and type(exp_en) is not bool:
            raise ValueError("read_windows_speech_and_dictation_posture.expect_has_en_us_tts must be a boolean")

    min_tts: int | None = None
    if "min_tts_voice_count" in raw:
        v = raw["min_tts_voice_count"]
        if v is not None:
            if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 200:
                raise ValueError(
                    "read_windows_speech_and_dictation_posture.min_tts_voice_count must be an integer in [0, 200]"
                )
            min_tts = v if type(v) is int else int(v)

    return _new_read_windows_speech_and_dictation_posture_spec(
        exp_on, exp_off, exp_va, exp_tts, exp_zh, exp_en, min_tts
    )


def _default_native_windows_speech_and_dictation_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_speech_and_dictation_posture

        return read_win32_windows_speech_and_dictation_posture()
    except Exception:
        return None


async def execute_read_windows_speech_and_dictation_posture(
    spec: ReadWindowsSpeechAndDictationPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_speech_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsSpeechAndDictationPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-mic, zero-PII Windows Speech Privacy, Dictation & TTS posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsSpeechAndDictationPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_speech_and_dictation_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsSpeechAndDictationPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_speech_and_dictation_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_speech_fn
        if native_speech_fn is not None
        else _default_native_windows_speech_and_dictation_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsSpeechAndDictationPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="speech_dictation_posture_unavailable",
            reason=(
                f"read_windows_speech_and_dictation_posture: Windows speech/TTS posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    on_sp = bool(raw.get("online_speech_recognition_enabled", False))
    on_pol = bool(raw.get("online_speech_policy_allowed", True))
    mdl_pol = bool(raw.get("speech_model_update_policy_allowed", True))
    va_en = bool(raw.get("voice_activation_enabled", False))
    va_lk = bool(raw.get("voice_activation_on_lockscreen", False))
    ap_en = bool(raw.get("voice_typing_auto_punctuation", False))
    nar = bool(raw.get("narrator_running", False))
    duck = str(raw.get("audio_ducking_mode") or "default").strip().lower()
    sapi_cnt = max(0, int(raw.get("sapi_tts_voice_count") or 0))
    one_cnt = max(0, int(raw.get("onecore_tts_voice_count") or 0))
    tot_cnt = max(0, int(raw.get("total_tts_voice_count", sapi_cnt + one_cnt)))
    has_zh = bool(raw.get("has_zh_cn_tts_voice", False))
    has_en = bool(raw.get("has_en_us_tts_voice", False))
    sapi_rec = max(0, int(raw.get("sapi_recognizer_count") or 0))
    one_rec = max(0, int(raw.get("onecore_recognizer_count") or 0))
    off_iso = bool(raw.get("offline_speech_privacy_isolated", not on_sp))
    tts_rdy = bool(raw.get("tts_speech_ready", tot_cnt > 0))
    elapsed = _ms()

    common: dict[str, Any] = {
        "online_speech_recognition_enabled": on_sp,
        "online_speech_policy_allowed": on_pol,
        "speech_model_update_policy_allowed": mdl_pol,
        "voice_activation_enabled": va_en,
        "voice_activation_on_lockscreen": va_lk,
        "voice_typing_auto_punctuation": ap_en,
        "narrator_running": nar,
        "audio_ducking_mode": duck,
        "sapi_tts_voice_count": sapi_cnt,
        "onecore_tts_voice_count": one_cnt,
        "total_tts_voice_count": tot_cnt,
        "has_zh_cn_tts_voice": has_zh,
        "has_en_us_tts_voice": has_en,
        "sapi_recognizer_count": sapi_rec,
        "onecore_recognizer_count": one_rec,
        "offline_speech_privacy_isolated": off_iso,
        "tts_speech_ready": tts_rdy,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_online_speech_enabled, on_sp, "online_speech_recognition_enabled", "online_speech_mismatch"),
        (
            spec.expect_offline_speech_privacy_isolated,
            off_iso,
            "offline_speech_privacy_isolated",
            "offline_speech_privacy_mismatch",
        ),
        (spec.expect_voice_activation_enabled, va_en, "voice_activation_enabled", "voice_activation_mismatch"),
        (spec.expect_tts_speech_ready, tts_rdy, "tts_speech_ready", "tts_speech_ready_mismatch"),
        (spec.expect_has_zh_cn_tts, has_zh, "has_zh_cn_tts_voice", "zh_cn_tts_mismatch"),
        (spec.expect_has_en_us_tts, has_en, "has_en_us_tts_voice", "en_us_tts_mismatch"),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsSpeechAndDictationPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_speech_and_dictation_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.min_tts_voice_count is not None and tot_cnt < spec.min_tts_voice_count:
        return ReadWindowsSpeechAndDictationPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="tts_voice_count_below_min",
            reason=(
                f"read_windows_speech_and_dictation_posture expected total_tts_voice_count>={spec.min_tts_voice_count}, "
                f"got {tot_cnt} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowsSpeechAndDictationPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_speech_and_dictation_posture: online_speech={on_sp}, "
            f"offline_isolated={off_iso}, tts_voices={tot_cnt}(sapi={sapi_cnt}, onecore={one_cnt}, zh={has_zh}, en={has_en}), "
            f"recognizers={sapi_rec + one_rec} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 90th Zero-Coordinate Primitive Milestone: `read_windows_network_firewall_and_dns_posture`
# ---------------------------------------------------------------------------

_READ_DNS_FIREWALL_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_dnscache_running",
        "expect_firewall_service_running",
        "expect_all_firewall_profiles_enabled",
        "expect_hosts_file_clean",
        "expect_llmnr_disabled",
        "expect_dns_and_firewall_healthy",
    }
)


@dataclass(frozen=True, slots=True)
class ReadWindowsNetworkFirewallAndDnsPostureSpec:
    """Zero-screenshot, zero-packet, zero-elevation, zero-PII Windows DNS/DoH, Hosts count & Firewall defaults sentinel."""

    expect_dnscache_running: bool | None = None
    expect_firewall_service_running: bool | None = None
    expect_all_firewall_profiles_enabled: bool | None = None
    expect_hosts_file_clean: bool | None = None
    expect_llmnr_disabled: bool | None = None
    expect_dns_and_firewall_healthy: bool | None = None


_RWNFD_S0 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_dnscache_running.__set__
_RWNFD_S1 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_firewall_service_running.__set__
_RWNFD_S2 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_all_firewall_profiles_enabled.__set__
_RWNFD_S3 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_hosts_file_clean.__set__
_RWNFD_S4 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_llmnr_disabled.__set__
_RWNFD_S5 = ReadWindowsNetworkFirewallAndDnsPostureSpec.expect_dns_and_firewall_healthy.__set__


def _new_read_windows_network_firewall_and_dns_posture_spec(
    expect_dnscache_running: bool | None = None,
    expect_firewall_service_running: bool | None = None,
    expect_all_firewall_profiles_enabled: bool | None = None,
    expect_hosts_file_clean: bool | None = None,
    expect_llmnr_disabled: bool | None = None,
    expect_dns_and_firewall_healthy: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsNetworkFirewallAndDnsPostureSpec,
    _s0: Any = _RWNFD_S0,
    _s1: Any = _RWNFD_S1,
    _s2: Any = _RWNFD_S2,
    _s3: Any = _RWNFD_S3,
    _s4: Any = _RWNFD_S4,
    _s5: Any = _RWNFD_S5,
) -> ReadWindowsNetworkFirewallAndDnsPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_dnscache_running)
    _s1(obj, expect_firewall_service_running)
    _s2(obj, expect_all_firewall_profiles_enabled)
    _s3(obj, expect_hosts_file_clean)
    _s4(obj, expect_llmnr_disabled)
    _s5(obj, expect_dns_and_firewall_healthy)
    return obj


@dataclass(slots=True)
class ReadWindowsNetworkFirewallAndDnsPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    dnscache_service_state: str = "unknown"
    dnscache_start_type: str = "unknown"
    firewall_service_state: str = "unknown"
    firewall_start_type: str = "unknown"
    doh_auto_upgrade_mode: str = "default"
    llmnr_disabled_by_policy: bool = False
    mdns_disabled: bool = False
    ipv6_disabled_components_nonzero: bool = False
    hosts_file_readable: bool = False
    hosts_file_custom_entry_count: int = 0
    hosts_file_has_custom_overrides: bool = False
    domain_firewall_enabled: bool = False
    private_firewall_enabled: bool = False
    public_firewall_enabled: bool = False
    domain_default_inbound_block: bool = True
    private_default_inbound_block: bool = True
    public_default_inbound_block: bool = True
    domain_default_outbound_block: bool = False
    private_default_outbound_block: bool = False
    public_default_outbound_block: bool = False
    all_firewall_profiles_enabled: bool = False
    dns_and_firewall_posture_healthy: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "dnscache_service_state": self.dnscache_service_state,
            "dnscache_start_type": self.dnscache_start_type,
            "firewall_service_state": self.firewall_service_state,
            "firewall_start_type": self.firewall_start_type,
            "doh_auto_upgrade_mode": self.doh_auto_upgrade_mode,
            "llmnr_disabled_by_policy": self.llmnr_disabled_by_policy,
            "mdns_disabled": self.mdns_disabled,
            "ipv6_disabled_components_nonzero": self.ipv6_disabled_components_nonzero,
            "hosts_file_readable": self.hosts_file_readable,
            "hosts_file_custom_entry_count": self.hosts_file_custom_entry_count,
            "hosts_file_has_custom_overrides": self.hosts_file_has_custom_overrides,
            "domain_firewall_enabled": self.domain_firewall_enabled,
            "private_firewall_enabled": self.private_firewall_enabled,
            "public_firewall_enabled": self.public_firewall_enabled,
            "domain_default_inbound_block": self.domain_default_inbound_block,
            "private_default_inbound_block": self.private_default_inbound_block,
            "public_default_inbound_block": self.public_default_inbound_block,
            "domain_default_outbound_block": self.domain_default_outbound_block,
            "private_default_outbound_block": self.private_default_outbound_block,
            "public_default_outbound_block": self.public_default_outbound_block,
            "all_firewall_profiles_enabled": self.all_firewall_profiles_enabled,
            "dns_and_firewall_posture_healthy": self.dns_and_firewall_posture_healthy,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_network_firewall_and_dns_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsNetworkFirewallAndDnsPostureSpec:
    """Validates a `kind: 'read_windows_network_firewall_and_dns_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_network_firewall_and_dns_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_network_firewall_and_dns_posture"
        and kind_v.strip().lower() != "read_windows_network_firewall_and_dns_posture"
    ):
        raise ValueError("action kind must be 'read_windows_network_firewall_and_dns_posture'")
    if len(raw) == 1:
        return _new_read_windows_network_firewall_and_dns_posture_spec()
    if not (raw.keys() <= _READ_DNS_FIREWALL_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_DNS_FIREWALL_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_network_firewall_and_dns_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_dns: bool | None = None
    if "expect_dnscache_running" in raw:
        exp_dns = raw["expect_dnscache_running"]
        if exp_dns is not None and type(exp_dns) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_dnscache_running must be a boolean"
            )

    exp_fw: bool | None = None
    if "expect_firewall_service_running" in raw:
        exp_fw = raw["expect_firewall_service_running"]
        if exp_fw is not None and type(exp_fw) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_firewall_service_running must be a boolean"
            )

    exp_all: bool | None = None
    if "expect_all_firewall_profiles_enabled" in raw:
        exp_all = raw["expect_all_firewall_profiles_enabled"]
        if exp_all is not None and type(exp_all) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_all_firewall_profiles_enabled must be a boolean"
            )

    exp_hc: bool | None = None
    if "expect_hosts_file_clean" in raw:
        exp_hc = raw["expect_hosts_file_clean"]
        if exp_hc is not None and type(exp_hc) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_hosts_file_clean must be a boolean"
            )

    exp_llmnr: bool | None = None
    if "expect_llmnr_disabled" in raw:
        exp_llmnr = raw["expect_llmnr_disabled"]
        if exp_llmnr is not None and type(exp_llmnr) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_llmnr_disabled must be a boolean"
            )

    exp_hlth: bool | None = None
    if "expect_dns_and_firewall_healthy" in raw:
        exp_hlth = raw["expect_dns_and_firewall_healthy"]
        if exp_hlth is not None and type(exp_hlth) is not bool:
            raise ValueError(
                "read_windows_network_firewall_and_dns_posture.expect_dns_and_firewall_healthy must be a boolean"
            )

    return _new_read_windows_network_firewall_and_dns_posture_spec(
        exp_dns, exp_fw, exp_all, exp_hc, exp_llmnr, exp_hlth
    )


def _default_native_windows_network_firewall_and_dns_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_network_firewall_and_dns_posture

        return read_win32_windows_network_firewall_and_dns_posture()
    except Exception:
        return None


async def execute_read_windows_network_firewall_and_dns_posture(
    spec: ReadWindowsNetworkFirewallAndDnsPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_dns_fw_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsNetworkFirewallAndDnsPostureOutcome:
    """Zero-screenshot, zero-packet, zero-elevation, zero-PII Windows DNS/DoH, Hosts count & Firewall defaults sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsNetworkFirewallAndDnsPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_network_firewall_and_dns_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsNetworkFirewallAndDnsPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_network_firewall_and_dns_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_dns_fw_fn
        if native_dns_fw_fn is not None
        else _default_native_windows_network_firewall_and_dns_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsNetworkFirewallAndDnsPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="dns_firewall_posture_unavailable",
            reason=(
                f"read_windows_network_firewall_and_dns_posture: Windows DNS/Firewall posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    dns_st = str(raw.get("dnscache_service_state") or "unknown").strip().lower()
    dns_start = str(raw.get("dnscache_start_type") or "unknown").strip().lower()
    fw_st = str(raw.get("firewall_service_state") or "unknown").strip().lower()
    fw_start = str(raw.get("firewall_start_type") or "unknown").strip().lower()
    doh = str(raw.get("doh_auto_upgrade_mode") or "default").strip().lower()
    llmnr_dis = bool(raw.get("llmnr_disabled_by_policy", False))
    mdns_dis = bool(raw.get("mdns_disabled", False))
    ipv6_dis = bool(raw.get("ipv6_disabled_components_nonzero", False))
    h_read = bool(raw.get("hosts_file_readable", False))
    h_cnt = max(0, int(raw.get("hosts_file_custom_entry_count") or 0))
    h_ovr = bool(raw.get("hosts_file_has_custom_overrides", h_cnt > 0))
    dom_en = bool(raw.get("domain_firewall_enabled", False))
    prv_en = bool(raw.get("private_firewall_enabled", False))
    pub_en = bool(raw.get("public_firewall_enabled", False))
    dom_in = bool(raw.get("domain_default_inbound_block", True))
    prv_in = bool(raw.get("private_default_inbound_block", True))
    pub_in = bool(raw.get("public_default_inbound_block", True))
    dom_out = bool(raw.get("domain_default_outbound_block", False))
    prv_out = bool(raw.get("private_default_outbound_block", False))
    pub_out = bool(raw.get("public_default_outbound_block", False))
    all_fw = bool(raw.get("all_firewall_profiles_enabled", dom_en and prv_en and pub_en))
    hlth = bool(raw.get("dns_and_firewall_posture_healthy", dns_st == "running" and fw_st == "running"))
    elapsed = _ms()

    common: dict[str, Any] = {
        "dnscache_service_state": dns_st,
        "dnscache_start_type": dns_start,
        "firewall_service_state": fw_st,
        "firewall_start_type": fw_start,
        "doh_auto_upgrade_mode": doh,
        "llmnr_disabled_by_policy": llmnr_dis,
        "mdns_disabled": mdns_dis,
        "ipv6_disabled_components_nonzero": ipv6_dis,
        "hosts_file_readable": h_read,
        "hosts_file_custom_entry_count": h_cnt,
        "hosts_file_has_custom_overrides": h_ovr,
        "domain_firewall_enabled": dom_en,
        "private_firewall_enabled": prv_en,
        "public_firewall_enabled": pub_en,
        "domain_default_inbound_block": dom_in,
        "private_default_inbound_block": prv_in,
        "public_default_inbound_block": pub_in,
        "domain_default_outbound_block": dom_out,
        "private_default_outbound_block": prv_out,
        "public_default_outbound_block": pub_out,
        "all_firewall_profiles_enabled": all_fw,
        "dns_and_firewall_posture_healthy": hlth,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_dnscache_running, dns_st == "running", "dnscache_running", "dnscache_running_mismatch"),
        (
            spec.expect_firewall_service_running,
            fw_st == "running",
            "firewall_service_running",
            "firewall_service_running_mismatch",
        ),
        (
            spec.expect_all_firewall_profiles_enabled,
            all_fw,
            "all_firewall_profiles_enabled",
            "firewall_profiles_mismatch",
        ),
        (spec.expect_hosts_file_clean, not h_ovr, "hosts_file_clean", "hosts_file_overrides_present"),
        (spec.expect_llmnr_disabled, llmnr_dis, "llmnr_disabled_by_policy", "llmnr_policy_mismatch"),
        (
            spec.expect_dns_and_firewall_healthy,
            hlth,
            "dns_and_firewall_posture_healthy",
            "dns_firewall_healthy_mismatch",
        ),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsNetworkFirewallAndDnsPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_network_firewall_and_dns_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadWindowsNetworkFirewallAndDnsPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_network_firewall_and_dns_posture: dnscache={dns_st}, mpssvc={fw_st}, "
            f"fw_all={all_fw}, doh={doh}, hosts_entries={h_cnt} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 91st Zero-Coordinate Primitive: `read_windows_certificate_store_and_trust_posture`
# ---------------------------------------------------------------------------

_READ_CERT_STORE_TRUST_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_trust_store_healthy",
        "expect_cryptsvc_running",
        "expect_root_auto_update_enabled",
        "expect_no_user_custom_root_cas",
        "expect_min_lm_root_ca_count",
        "expect_max_disallowed_certs",
        "expect_strict_padding_check",
    }
)


@dataclass(frozen=True, slots=True)
class ReadWindowsCertificateStoreAndTrustPostureSpec:
    expect_trust_store_healthy: bool | None = None
    expect_cryptsvc_running: bool | None = None
    expect_root_auto_update_enabled: bool | None = None
    expect_no_user_custom_root_cas: bool | None = None
    expect_min_lm_root_ca_count: int | None = None
    expect_max_disallowed_certs: int | None = None
    expect_strict_padding_check: bool | None = None


_RCS_S0 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_trust_store_healthy.__set__
_RCS_S1 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_cryptsvc_running.__set__
_RCS_S2 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_root_auto_update_enabled.__set__
_RCS_S3 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_no_user_custom_root_cas.__set__
_RCS_S4 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_min_lm_root_ca_count.__set__
_RCS_S5 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_max_disallowed_certs.__set__
_RCS_S6 = ReadWindowsCertificateStoreAndTrustPostureSpec.expect_strict_padding_check.__set__


def _new_read_windows_certificate_store_and_trust_posture_spec(
    expect_trust_store_healthy: bool | None = None,
    expect_cryptsvc_running: bool | None = None,
    expect_root_auto_update_enabled: bool | None = None,
    expect_no_user_custom_root_cas: bool | None = None,
    expect_min_lm_root_ca_count: int | None = None,
    expect_max_disallowed_certs: int | None = None,
    expect_strict_padding_check: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsCertificateStoreAndTrustPostureSpec,
    _s0: Any = _RCS_S0,
    _s1: Any = _RCS_S1,
    _s2: Any = _RCS_S2,
    _s3: Any = _RCS_S3,
    _s4: Any = _RCS_S4,
    _s5: Any = _RCS_S5,
    _s6: Any = _RCS_S6,
) -> ReadWindowsCertificateStoreAndTrustPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_trust_store_healthy)
    _s1(obj, expect_cryptsvc_running)
    _s2(obj, expect_root_auto_update_enabled)
    _s3(obj, expect_no_user_custom_root_cas)
    _s4(obj, expect_min_lm_root_ca_count)
    _s5(obj, expect_max_disallowed_certs)
    _s6(obj, expect_strict_padding_check)
    return obj


@dataclass(slots=True)
class ReadWindowsCertificateStoreAndTrustPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    cryptsvc_service_state: str = "unknown"
    cryptsvc_start_type: str = "unknown"
    lm_root_ca_count: int = 0
    lm_intermediate_ca_count: int = 0
    lm_trusted_publisher_count: int = 0
    lm_disallowed_cert_count: int = 0
    user_custom_root_ca_count: int = 0
    user_personal_cert_count: int = 0
    root_auto_update_enabled: bool = True
    disallowed_cert_auto_update_enabled: bool = True
    strict_authenticode_padding_check_enabled: bool = False
    has_user_custom_root_cas: bool = False
    has_disallowed_certs: bool = False
    has_trusted_publishers: bool = False
    trust_store_healthy: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "cryptsvc_service_state": self.cryptsvc_service_state,
            "cryptsvc_start_type": self.cryptsvc_start_type,
            "lm_root_ca_count": self.lm_root_ca_count,
            "lm_intermediate_ca_count": self.lm_intermediate_ca_count,
            "lm_trusted_publisher_count": self.lm_trusted_publisher_count,
            "lm_disallowed_cert_count": self.lm_disallowed_cert_count,
            "user_custom_root_ca_count": self.user_custom_root_ca_count,
            "user_personal_cert_count": self.user_personal_cert_count,
            "root_auto_update_enabled": self.root_auto_update_enabled,
            "disallowed_cert_auto_update_enabled": self.disallowed_cert_auto_update_enabled,
            "strict_authenticode_padding_check_enabled": self.strict_authenticode_padding_check_enabled,
            "has_user_custom_root_cas": self.has_user_custom_root_cas,
            "has_disallowed_certs": self.has_disallowed_certs,
            "has_trusted_publishers": self.has_trusted_publishers,
            "trust_store_healthy": self.trust_store_healthy,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_certificate_store_and_trust_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsCertificateStoreAndTrustPostureSpec:
    """Validates a `kind: 'read_windows_certificate_store_and_trust_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_certificate_store_and_trust_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_certificate_store_and_trust_posture"
        and kind_v.strip().lower() != "read_windows_certificate_store_and_trust_posture"
    ):
        raise ValueError("action kind must be 'read_windows_certificate_store_and_trust_posture'")
    if len(raw) == 1:
        return _new_read_windows_certificate_store_and_trust_posture_spec()
    if not (raw.keys() <= _READ_CERT_STORE_TRUST_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_CERT_STORE_TRUST_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_certificate_store_and_trust_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_hlth: bool | None = None
    if "expect_trust_store_healthy" in raw:
        exp_hlth = raw["expect_trust_store_healthy"]
        if exp_hlth is not None and type(exp_hlth) is not bool:
            raise ValueError(
                "read_windows_certificate_store_and_trust_posture.expect_trust_store_healthy must be a boolean"
            )

    exp_svc: bool | None = None
    if "expect_cryptsvc_running" in raw:
        exp_svc = raw["expect_cryptsvc_running"]
        if exp_svc is not None and type(exp_svc) is not bool:
            raise ValueError(
                "read_windows_certificate_store_and_trust_posture.expect_cryptsvc_running must be a boolean"
            )

    exp_auto: bool | None = None
    if "expect_root_auto_update_enabled" in raw:
        exp_auto = raw["expect_root_auto_update_enabled"]
        if exp_auto is not None and type(exp_auto) is not bool:
            raise ValueError(
                "read_windows_certificate_store_and_trust_posture.expect_root_auto_update_enabled must be a boolean"
            )

    exp_no_user: bool | None = None
    if "expect_no_user_custom_root_cas" in raw:
        exp_no_user = raw["expect_no_user_custom_root_cas"]
        if exp_no_user is not None and type(exp_no_user) is not bool:
            raise ValueError(
                "read_windows_certificate_store_and_trust_posture.expect_no_user_custom_root_cas must be a boolean"
            )

    exp_min_root: int | None = None
    if "expect_min_lm_root_ca_count" in raw:
        v = raw["expect_min_lm_root_ca_count"]
        if v is not None:
            if type(v) is not int or v < 0 or v > 10000:
                raise ValueError(
                    "read_windows_certificate_store_and_trust_posture.expect_min_lm_root_ca_count must be an integer in [0, 10000]"
                )
            exp_min_root = v

    exp_max_dis: int | None = None
    if "expect_max_disallowed_certs" in raw:
        v = raw["expect_max_disallowed_certs"]
        if v is not None:
            if type(v) is not int or v < 0 or v > 10000:
                raise ValueError(
                    "read_windows_certificate_store_and_trust_posture.expect_max_disallowed_certs must be an integer in [0, 10000]"
                )
            exp_max_dis = v

    exp_pad: bool | None = None
    if "expect_strict_padding_check" in raw:
        exp_pad = raw["expect_strict_padding_check"]
        if exp_pad is not None and type(exp_pad) is not bool:
            raise ValueError(
                "read_windows_certificate_store_and_trust_posture.expect_strict_padding_check must be a boolean"
            )

    return _new_read_windows_certificate_store_and_trust_posture_spec(
        exp_hlth, exp_svc, exp_auto, exp_no_user, exp_min_root, exp_max_dis, exp_pad
    )


def _default_native_windows_certificate_store_and_trust_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_certificate_store_and_trust_posture

        return read_win32_windows_certificate_store_and_trust_posture()
    except Exception:
        return None


async def execute_read_windows_certificate_store_and_trust_posture(
    spec: ReadWindowsCertificateStoreAndTrustPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_cert_trust_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsCertificateStoreAndTrustPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-PII Windows Root/Intermediate CA & Code-Signing Trust Store sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsCertificateStoreAndTrustPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_certificate_store_and_trust_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsCertificateStoreAndTrustPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_certificate_store_and_trust_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_cert_trust_fn
        if native_cert_trust_fn is not None
        else _default_native_windows_certificate_store_and_trust_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsCertificateStoreAndTrustPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="certificate_trust_posture_unavailable",
            reason=(
                f"read_windows_certificate_store_and_trust_posture: Windows certificate store posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    crypt_st = str(raw.get("cryptsvc_service_state") or "unknown").strip().lower()
    crypt_start = str(raw.get("cryptsvc_start_type") or "unknown").strip().lower()
    lm_root = max(0, int(raw.get("lm_root_ca_count") or 0))
    lm_ca = max(0, int(raw.get("lm_intermediate_ca_count") or 0))
    lm_pub = max(0, int(raw.get("lm_trusted_publisher_count") or 0))
    lm_dis = max(0, int(raw.get("lm_disallowed_cert_count") or 0))
    cu_root = max(0, int(raw.get("user_custom_root_ca_count") or 0))
    cu_my = max(0, int(raw.get("user_personal_cert_count") or 0))
    root_auto = bool(raw.get("root_auto_update_enabled", True))
    dis_auto = bool(raw.get("disallowed_cert_auto_update_enabled", True))
    strict_pad = bool(raw.get("strict_authenticode_padding_check_enabled", False))
    has_cu_root = bool(raw.get("has_user_custom_root_cas", cu_root > 0))
    has_dis = bool(raw.get("has_disallowed_certs", lm_dis > 0))
    has_pub = bool(raw.get("has_trusted_publishers", lm_pub > 0))
    hlth = bool(raw.get("trust_store_healthy", lm_root >= 10 and crypt_st == "running"))
    elapsed = _ms()

    common: dict[str, Any] = {
        "cryptsvc_service_state": crypt_st,
        "cryptsvc_start_type": crypt_start,
        "lm_root_ca_count": lm_root,
        "lm_intermediate_ca_count": lm_ca,
        "lm_trusted_publisher_count": lm_pub,
        "lm_disallowed_cert_count": lm_dis,
        "user_custom_root_ca_count": cu_root,
        "user_personal_cert_count": cu_my,
        "root_auto_update_enabled": root_auto,
        "disallowed_cert_auto_update_enabled": dis_auto,
        "strict_authenticode_padding_check_enabled": strict_pad,
        "has_user_custom_root_cas": has_cu_root,
        "has_disallowed_certs": has_dis,
        "has_trusted_publishers": has_pub,
        "trust_store_healthy": hlth,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_trust_store_healthy, hlth, "trust_store_healthy", "trust_store_healthy_mismatch"),
        (spec.expect_cryptsvc_running, crypt_st == "running", "cryptsvc_running", "cryptsvc_running_mismatch"),
        (
            spec.expect_root_auto_update_enabled,
            root_auto,
            "root_auto_update_enabled",
            "root_auto_update_mismatch",
        ),
        (
            spec.expect_no_user_custom_root_cas,
            not has_cu_root,
            "no_user_custom_root_cas",
            "user_custom_root_cas_present",
        ),
        (
            spec.expect_strict_padding_check,
            strict_pad,
            "strict_authenticode_padding_check_enabled",
            "strict_padding_check_mismatch",
        ),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsCertificateStoreAndTrustPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_certificate_store_and_trust_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    if spec.expect_min_lm_root_ca_count is not None and lm_root < spec.expect_min_lm_root_ca_count:
        return ReadWindowsCertificateStoreAndTrustPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="lm_root_ca_count_below_min",
            reason=(
                f"read_windows_certificate_store_and_trust_posture expected lm_root_ca_count>="
                f"{spec.expect_min_lm_root_ca_count}, got {lm_root} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    if spec.expect_max_disallowed_certs is not None and lm_dis > spec.expect_max_disallowed_certs:
        return ReadWindowsCertificateStoreAndTrustPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="disallowed_certs_above_max",
            reason=(
                f"read_windows_certificate_store_and_trust_posture expected lm_disallowed_cert_count<="
                f"{spec.expect_max_disallowed_certs}, got {lm_dis} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    return ReadWindowsCertificateStoreAndTrustPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_certificate_store_and_trust_posture: cryptsvc={crypt_st}, lm_root={lm_root}, "
            f"lm_ca={lm_ca}, user_custom_roots={cu_root}, healthy={hlth} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 92nd Zero-Coordinate Primitive: `read_windows_remote_access_and_smb_posture`
# ---------------------------------------------------------------------------

_READ_REMOTE_ACCESS_SMB_ALLOWED_FIELDS = frozenset(
    {
        "kind",
        "expect_rdp_disabled",
        "expect_rdp_hardened_or_disabled",
        "expect_smb1_disabled",
        "expect_no_insecure_smb_guest",
        "expect_no_remote_shell_running",
        "expect_remote_assistance_disabled",
        "expect_remote_access_hardened",
    }
)


@dataclass(frozen=True, slots=True)
class ReadWindowsRemoteAccessAndSmbPostureSpec:
    expect_rdp_disabled: bool | None = None
    expect_rdp_hardened_or_disabled: bool | None = None
    expect_smb1_disabled: bool | None = None
    expect_no_insecure_smb_guest: bool | None = None
    expect_no_remote_shell_running: bool | None = None
    expect_remote_assistance_disabled: bool | None = None
    expect_remote_access_hardened: bool | None = None


_RRA_S0 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_rdp_disabled.__set__
_RRA_S1 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_rdp_hardened_or_disabled.__set__
_RRA_S2 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_smb1_disabled.__set__
_RRA_S3 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_no_insecure_smb_guest.__set__
_RRA_S4 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_no_remote_shell_running.__set__
_RRA_S5 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_remote_assistance_disabled.__set__
_RRA_S6 = ReadWindowsRemoteAccessAndSmbPostureSpec.expect_remote_access_hardened.__set__


def _new_read_windows_remote_access_and_smb_posture_spec(
    expect_rdp_disabled: bool | None = None,
    expect_rdp_hardened_or_disabled: bool | None = None,
    expect_smb1_disabled: bool | None = None,
    expect_no_insecure_smb_guest: bool | None = None,
    expect_no_remote_shell_running: bool | None = None,
    expect_remote_assistance_disabled: bool | None = None,
    expect_remote_access_hardened: bool | None = None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowsRemoteAccessAndSmbPostureSpec,
    _s0: Any = _RRA_S0,
    _s1: Any = _RRA_S1,
    _s2: Any = _RRA_S2,
    _s3: Any = _RRA_S3,
    _s4: Any = _RRA_S4,
    _s5: Any = _RRA_S5,
    _s6: Any = _RRA_S6,
) -> ReadWindowsRemoteAccessAndSmbPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_rdp_disabled)
    _s1(obj, expect_rdp_hardened_or_disabled)
    _s2(obj, expect_smb1_disabled)
    _s3(obj, expect_no_insecure_smb_guest)
    _s4(obj, expect_no_remote_shell_running)
    _s5(obj, expect_remote_assistance_disabled)
    _s6(obj, expect_remote_access_hardened)
    return obj


@dataclass(slots=True)
class ReadWindowsRemoteAccessAndSmbPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | unavailable | denied | blocked_by_emergency_stop
    rdp_enabled: bool = False
    rdp_nla_required: bool = False
    rdp_service_state: str = "unknown"
    remote_assistance_enabled: bool = False
    winrm_service_state: str = "unknown"
    winrm_start_type: str = "unknown"
    openssh_server_installed: bool = False
    openssh_server_service_state: str = "not_installed"
    smb_server_service_state: str = "unknown"
    smb1_protocol_enabled: bool = False
    smb_server_require_signing: bool = False
    smb_client_require_signing: bool = False
    smb_insecure_guest_auth_allowed: bool = False
    any_remote_shell_running: bool = False
    rdp_hardened_or_disabled: bool = True
    remote_access_posture_hardened: bool = True
    redacted: bool = False
    error_code: str = ""
    tier: str = ""
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "rdp_enabled": self.rdp_enabled,
            "rdp_nla_required": self.rdp_nla_required,
            "rdp_service_state": self.rdp_service_state,
            "remote_assistance_enabled": self.remote_assistance_enabled,
            "winrm_service_state": self.winrm_service_state,
            "winrm_start_type": self.winrm_start_type,
            "openssh_server_installed": self.openssh_server_installed,
            "openssh_server_service_state": self.openssh_server_service_state,
            "smb_server_service_state": self.smb_server_service_state,
            "smb1_protocol_enabled": self.smb1_protocol_enabled,
            "smb_server_require_signing": self.smb_server_require_signing,
            "smb_client_require_signing": self.smb_client_require_signing,
            "smb_insecure_guest_auth_allowed": self.smb_insecure_guest_auth_allowed,
            "any_remote_shell_running": self.any_remote_shell_running,
            "rdp_hardened_or_disabled": self.rdp_hardened_or_disabled,
            "remote_access_posture_hardened": self.remote_access_posture_hardened,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_remote_access_and_smb_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsRemoteAccessAndSmbPostureSpec:
    """Validates a `kind: 'read_windows_remote_access_and_smb_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_remote_access_and_smb_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_remote_access_and_smb_posture"
        and kind_v.strip().lower() != "read_windows_remote_access_and_smb_posture"
    ):
        raise ValueError("action kind must be 'read_windows_remote_access_and_smb_posture'")
    if len(raw) == 1:
        return _new_read_windows_remote_access_and_smb_posture_spec()
    if not (raw.keys() <= _READ_REMOTE_ACCESS_SMB_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_REMOTE_ACCESS_SMB_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_remote_access_and_smb_posture has unsupported fields: {', '.join(unknown)}"
        )

    vals: list[bool | None] = []
    for fname in (
        "expect_rdp_disabled",
        "expect_rdp_hardened_or_disabled",
        "expect_smb1_disabled",
        "expect_no_insecure_smb_guest",
        "expect_no_remote_shell_running",
        "expect_remote_assistance_disabled",
        "expect_remote_access_hardened",
    ):
        v = raw.get(fname)
        if v is not None and type(v) is not bool:
            raise ValueError(f"read_windows_remote_access_and_smb_posture.{fname} must be a boolean")
        vals.append(v)

    return _new_read_windows_remote_access_and_smb_posture_spec(*vals)


def _default_native_windows_remote_access_and_smb_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_remote_access_and_smb_posture

        return read_win32_windows_remote_access_and_smb_posture()
    except Exception:
        return None


async def execute_read_windows_remote_access_and_smb_posture(
    spec: ReadWindowsRemoteAccessAndSmbPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_remote_smb_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsRemoteAccessAndSmbPostureOutcome:
    """Zero-screenshot, zero-packet, zero-elevation, zero-PII Windows Remote Access (RDP/NLA/WinRM/OpenSSH) & SMB posture sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsRemoteAccessAndSmbPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_remote_access_and_smb_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsRemoteAccessAndSmbPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_remote_access_and_smb_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_remote_smb_fn
        if native_remote_smb_fn is not None
        else _default_native_windows_remote_access_and_smb_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsRemoteAccessAndSmbPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="remote_access_smb_posture_unavailable",
            reason=(
                f"read_windows_remote_access_and_smb_posture: Windows remote access / SMB posture unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    rdp_en = bool(raw.get("rdp_enabled", False))
    rdp_nla = bool(raw.get("rdp_nla_required", False))
    rdp_st = str(raw.get("rdp_service_state") or "unknown").strip().lower()
    ra_en = bool(raw.get("remote_assistance_enabled", False))
    winrm_st = str(raw.get("winrm_service_state") or "unknown").strip().lower()
    winrm_start = str(raw.get("winrm_start_type") or "unknown").strip().lower()
    sshd_st = str(raw.get("openssh_server_service_state") or "not_installed").strip().lower()
    sshd_inst = bool(raw.get("openssh_server_installed", sshd_st != "not_installed"))
    smb_st = str(raw.get("smb_server_service_state") or "unknown").strip().lower()
    smb1_en = bool(raw.get("smb1_protocol_enabled", False))
    smb_srv_sig = bool(raw.get("smb_server_require_signing", False))
    smb_cli_sig = bool(raw.get("smb_client_require_signing", False))
    smb_guest = bool(raw.get("smb_insecure_guest_auth_allowed", False))
    any_shell = bool(raw.get("any_remote_shell_running", winrm_st == "running" or sshd_st == "running"))
    rdp_hard = bool(raw.get("rdp_hardened_or_disabled", (not rdp_en) or rdp_nla))
    hardened = bool(
        raw.get(
            "remote_access_posture_hardened",
            rdp_hard and (not smb1_en) and (not smb_guest) and (not ra_en),
        )
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "rdp_enabled": rdp_en,
        "rdp_nla_required": rdp_nla,
        "rdp_service_state": rdp_st,
        "remote_assistance_enabled": ra_en,
        "winrm_service_state": winrm_st,
        "winrm_start_type": winrm_start,
        "openssh_server_installed": sshd_inst,
        "openssh_server_service_state": sshd_st,
        "smb_server_service_state": smb_st,
        "smb1_protocol_enabled": smb1_en,
        "smb_server_require_signing": smb_srv_sig,
        "smb_client_require_signing": smb_cli_sig,
        "smb_insecure_guest_auth_allowed": smb_guest,
        "any_remote_shell_running": any_shell,
        "rdp_hardened_or_disabled": rdp_hard,
        "remote_access_posture_hardened": hardened,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (spec.expect_rdp_disabled, not rdp_en, "rdp_disabled", "rdp_enabled_unexpected"),
        (
            spec.expect_rdp_hardened_or_disabled,
            rdp_hard,
            "rdp_hardened_or_disabled",
            "rdp_not_hardened",
        ),
        (spec.expect_smb1_disabled, not smb1_en, "smb1_disabled", "smb1_enabled_unexpected"),
        (
            spec.expect_no_insecure_smb_guest,
            not smb_guest,
            "no_insecure_smb_guest",
            "smb_insecure_guest_allowed",
        ),
        (
            spec.expect_no_remote_shell_running,
            not any_shell,
            "no_remote_shell_running",
            "remote_shell_running_unexpected",
        ),
        (
            spec.expect_remote_assistance_disabled,
            not ra_en,
            "remote_assistance_disabled",
            "remote_assistance_enabled",
        ),
        (
            spec.expect_remote_access_hardened,
            hardened,
            "remote_access_posture_hardened",
            "remote_access_posture_not_hardened",
        ),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsRemoteAccessAndSmbPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_remote_access_and_smb_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadWindowsRemoteAccessAndSmbPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_remote_access_and_smb_posture: rdp={rdp_en}(nla={rdp_nla}), "
            f"winrm={winrm_st}, sshd={sshd_st}, smb1={smb1_en}, hardened={hardened} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 93rd Zero-Coordinate Semantic Primitive: `read_windows_smartscreen_and_exploit_protection_posture`
# ---------------------------------------------------------------------------

_READ_SMARTSCREEN_EXPLOIT_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_dep_enabled",
        "expect_smart_app_control_mode",
        "expect_smartscreen_shell_enabled",
        "expect_smartscreen_edge_enabled",
        "expect_controlled_folder_access_enabled",
        "expect_network_protection_enabled",
        "expect_lsa_ppl_enabled",
        "expect_baseline_ok",
    )
)

_VALID_SAC_MODES = frozenset(("off", "enforced", "evaluation", "unknown"))


@dataclass(frozen=True, slots=True)
class ReadWindowsSmartScreenAndExploitProtectionPostureSpec:
    expect_dep_enabled: bool | None = None
    expect_smart_app_control_mode: str | None = None
    expect_smartscreen_shell_enabled: bool | None = None
    expect_smartscreen_edge_enabled: bool | None = None
    expect_controlled_folder_access_enabled: bool | None = None
    expect_network_protection_enabled: bool | None = None
    expect_lsa_ppl_enabled: bool | None = None
    expect_baseline_ok: bool | None = None


_RSE_NEW = object.__new__
_RSE_S0 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_dep_enabled.__set__
_RSE_S1 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_smart_app_control_mode.__set__
_RSE_S2 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_smartscreen_shell_enabled.__set__
_RSE_S3 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_smartscreen_edge_enabled.__set__
_RSE_S4 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_controlled_folder_access_enabled.__set__
_RSE_S5 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_network_protection_enabled.__set__
_RSE_S6 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_lsa_ppl_enabled.__set__
_RSE_S7 = ReadWindowsSmartScreenAndExploitProtectionPostureSpec.expect_baseline_ok.__set__


def _new_read_windows_smartscreen_and_exploit_protection_posture_spec(
    expect_dep_enabled: bool | None = None,
    expect_smart_app_control_mode: str | None = None,
    expect_smartscreen_shell_enabled: bool | None = None,
    expect_smartscreen_edge_enabled: bool | None = None,
    expect_controlled_folder_access_enabled: bool | None = None,
    expect_network_protection_enabled: bool | None = None,
    expect_lsa_ppl_enabled: bool | None = None,
    expect_baseline_ok: bool | None = None,
    _new: Any = _RSE_NEW,
    _cls: Any = ReadWindowsSmartScreenAndExploitProtectionPostureSpec,
    _s0: Any = _RSE_S0,
    _s1: Any = _RSE_S1,
    _s2: Any = _RSE_S2,
    _s3: Any = _RSE_S3,
    _s4: Any = _RSE_S4,
    _s5: Any = _RSE_S5,
    _s6: Any = _RSE_S6,
    _s7: Any = _RSE_S7,
) -> ReadWindowsSmartScreenAndExploitProtectionPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_dep_enabled)
    _s1(obj, expect_smart_app_control_mode)
    _s2(obj, expect_smartscreen_shell_enabled)
    _s3(obj, expect_smartscreen_edge_enabled)
    _s4(obj, expect_controlled_folder_access_enabled)
    _s5(obj, expect_network_protection_enabled)
    _s6(obj, expect_lsa_ppl_enabled)
    _s7(obj, expect_baseline_ok)
    return obj


@dataclass(slots=True)
class ReadWindowsSmartScreenAndExploitProtectionPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | denied | unavailable | blocked_by_emergency_stop
    system_dep_policy: str = "unknown"
    dep_enabled: bool = False
    smart_app_control_mode: str = "unknown"
    smartscreen_shell_enabled: bool = False
    smartscreen_shell_level: str = "unknown"
    smartscreen_edge_enabled: bool = False
    pua_protection_mode: str = "disabled"
    controlled_folder_access_mode: str = "disabled"
    asr_rules_configured_count: int = 0
    network_protection_mode: str = "disabled"
    lsa_protection_run_as_ppl: bool = False
    exploit_and_smartscreen_baseline_ok: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: int | None = None
    rule_id: str | None = None
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: UiaTreeSnapshot | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "system_dep_policy": self.system_dep_policy,
            "dep_enabled": self.dep_enabled,
            "smart_app_control_mode": self.smart_app_control_mode,
            "smartscreen_shell_enabled": self.smartscreen_shell_enabled,
            "smartscreen_shell_level": self.smartscreen_shell_level,
            "smartscreen_edge_enabled": self.smartscreen_edge_enabled,
            "pua_protection_mode": self.pua_protection_mode,
            "controlled_folder_access_mode": self.controlled_folder_access_mode,
            "asr_rules_configured_count": self.asr_rules_configured_count,
            "network_protection_mode": self.network_protection_mode,
            "lsa_protection_run_as_ppl": self.lsa_protection_run_as_ppl,
            "exploit_and_smartscreen_baseline_ok": self.exploit_and_smartscreen_baseline_ok,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_smartscreen_and_exploit_protection_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsSmartScreenAndExploitProtectionPostureSpec:
    """Validates a `kind: 'read_windows_smartscreen_and_exploit_protection_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_smartscreen_and_exploit_protection_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_smartscreen_and_exploit_protection_posture"
        and kind_v.strip().lower() != "read_windows_smartscreen_and_exploit_protection_posture"
    ):
        raise ValueError("action kind must be 'read_windows_smartscreen_and_exploit_protection_posture'")
    if len(raw) == 1:
        return _new_read_windows_smartscreen_and_exploit_protection_posture_spec()
    if not (raw.keys() <= _READ_SMARTSCREEN_EXPLOIT_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_SMARTSCREEN_EXPLOIT_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_smartscreen_and_exploit_protection_posture has unsupported fields: {', '.join(unknown)}"
        )

    exp_dep = raw.get("expect_dep_enabled")
    if exp_dep is not None and type(exp_dep) is not bool:
        raise ValueError("read_windows_smartscreen_and_exploit_protection_posture.expect_dep_enabled must be a boolean")

    exp_sac_raw = raw.get("expect_smart_app_control_mode")
    exp_sac: str | None = None
    if exp_sac_raw is not None:
        if type(exp_sac_raw) is not str and not isinstance(exp_sac_raw, str):
            raise ValueError(
                "read_windows_smartscreen_and_exploit_protection_posture.expect_smart_app_control_mode must be a string"
            )
        exp_sac = exp_sac_raw.strip().lower()
        if exp_sac not in _VALID_SAC_MODES:
            raise ValueError(
                "read_windows_smartscreen_and_exploit_protection_posture.expect_smart_app_control_mode "
                "must be one of: off, enforced, evaluation, unknown"
            )

    bool_vals: list[bool | None] = []
    for fname in (
        "expect_smartscreen_shell_enabled",
        "expect_smartscreen_edge_enabled",
        "expect_controlled_folder_access_enabled",
        "expect_network_protection_enabled",
        "expect_lsa_ppl_enabled",
        "expect_baseline_ok",
    ):
        v = raw.get(fname)
        if v is not None and type(v) is not bool:
            raise ValueError(f"read_windows_smartscreen_and_exploit_protection_posture.{fname} must be a boolean")
        bool_vals.append(v)

    return _new_read_windows_smartscreen_and_exploit_protection_posture_spec(exp_dep, exp_sac, *bool_vals)


def _default_native_windows_smartscreen_and_exploit_protection_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_smartscreen_and_exploit_protection_posture

        return read_win32_windows_smartscreen_and_exploit_protection_posture()
    except Exception:
        return None


async def execute_read_windows_smartscreen_and_exploit_protection_posture(
    spec: ReadWindowsSmartScreenAndExploitProtectionPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_smartscreen_exploit_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsSmartScreenAndExploitProtectionPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-PII Windows SmartScreen, Smart App Control & Exploit Protection sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_smartscreen_and_exploit_protection_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_smartscreen_and_exploit_protection_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_smartscreen_exploit_fn
        if native_smartscreen_exploit_fn is not None
        else _default_native_windows_smartscreen_and_exploit_protection_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="smartscreen_exploit_posture_unavailable",
            reason=(
                f"read_windows_smartscreen_and_exploit_protection_posture: Windows SmartScreen/Exploit posture "
                f"unavailable ({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    dep_pol = str(raw.get("system_dep_policy") or "unknown").strip().lower()
    dep_en = bool(raw.get("dep_enabled", dep_pol in ("always_on", "opt_in", "opt_out")))
    sac_mode = str(raw.get("smart_app_control_mode") or "unknown").strip().lower()
    ss_shell_en = bool(raw.get("smartscreen_shell_enabled", False))
    ss_shell_lvl = str(raw.get("smartscreen_shell_level") or "unknown").strip().lower()
    ss_edge_en = bool(raw.get("smartscreen_edge_enabled", False))
    pua_mode = str(raw.get("pua_protection_mode") or "disabled").strip().lower()
    cfa_mode = str(raw.get("controlled_folder_access_mode") or "disabled").strip().lower()
    asr_cnt = max(0, int(raw.get("asr_rules_configured_count") or 0))
    np_mode = str(raw.get("network_protection_mode") or "disabled").strip().lower()
    lsa_ppl = bool(raw.get("lsa_protection_run_as_ppl", False))
    baseline_ok = bool(raw.get("exploit_and_smartscreen_baseline_ok", dep_en and ss_shell_en))
    elapsed = _ms()

    common: dict[str, Any] = {
        "system_dep_policy": dep_pol,
        "dep_enabled": dep_en,
        "smart_app_control_mode": sac_mode,
        "smartscreen_shell_enabled": ss_shell_en,
        "smartscreen_shell_level": ss_shell_lvl,
        "smartscreen_edge_enabled": ss_edge_en,
        "pua_protection_mode": pua_mode,
        "controlled_folder_access_mode": cfa_mode,
        "asr_rules_configured_count": asr_cnt,
        "network_protection_mode": np_mode,
        "lsa_protection_run_as_ppl": lsa_ppl,
        "exploit_and_smartscreen_baseline_ok": baseline_ok,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    if spec.expect_smart_app_control_mode is not None and sac_mode != spec.expect_smart_app_control_mode:
        return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
            ok=False,
            status="assertion_failed",
            error_code="smart_app_control_mode_mismatch",
            reason=(
                f"read_windows_smartscreen_and_exploit_protection_posture expected "
                f"smart_app_control_mode={spec.expect_smart_app_control_mode!r}, got {sac_mode!r} ({elapsed:.2f} ms)"
            ),
            **common,
        )

    for exp_v, got_v, fname, err_code in (
        (spec.expect_dep_enabled, dep_en, "dep_enabled", "dep_disabled_unexpected"),
        (
            spec.expect_smartscreen_shell_enabled,
            ss_shell_en,
            "smartscreen_shell_enabled",
            "smartscreen_shell_mismatch",
        ),
        (
            spec.expect_smartscreen_edge_enabled,
            ss_edge_en,
            "smartscreen_edge_enabled",
            "smartscreen_edge_mismatch",
        ),
        (
            spec.expect_controlled_folder_access_enabled,
            cfa_mode == "enabled",
            "controlled_folder_access_enabled",
            "controlled_folder_access_mismatch",
        ),
        (
            spec.expect_network_protection_enabled,
            np_mode == "enabled",
            "network_protection_enabled",
            "network_protection_mismatch",
        ),
        (spec.expect_lsa_ppl_enabled, lsa_ppl, "lsa_protection_run_as_ppl", "lsa_ppl_mismatch"),
        (
            spec.expect_baseline_ok,
            baseline_ok,
            "exploit_and_smartscreen_baseline_ok",
            "smartscreen_exploit_baseline_failed",
        ),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_smartscreen_and_exploit_protection_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadWindowsSmartScreenAndExploitProtectionPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_smartscreen_and_exploit_protection_posture: dep={dep_pol}, sac={sac_mode}, "
            f"shell_ss={ss_shell_en}({ss_shell_lvl}), pua={pua_mode}, cfa={cfa_mode}, "
            f"asr_rules={asr_cnt}, net_prot={np_mode}, lsa_ppl={lsa_ppl} in {elapsed:.2f} ms"
        ),
        **common,
    )


# ---------------------------------------------------------------------------
# 94th Zero-Coordinate Semantic Primitive: `read_windows_sign_in_and_lock_policy_posture`
# ---------------------------------------------------------------------------

_READ_SIGN_IN_LOCK_ALLOWED_FIELDS = frozenset(
    (
        "kind",
        "expect_auto_admin_logon_disabled",
        "expect_account_lockout_enabled",
        "expect_no_inactivity_lock_timeout",
        "expect_dynamic_lock_disabled",
        "expect_no_legal_notice_banner",
        "expect_passwordless_hello_only",
        "expect_unattended_lock_policy_safe",
    )
)


@dataclass(frozen=True, slots=True)
class ReadWindowsSignInAndLockPolicyPostureSpec:
    expect_auto_admin_logon_disabled: bool | None = None
    expect_account_lockout_enabled: bool | None = None
    expect_no_inactivity_lock_timeout: bool | None = None
    expect_dynamic_lock_disabled: bool | None = None
    expect_no_legal_notice_banner: bool | None = None
    expect_passwordless_hello_only: bool | None = None
    expect_unattended_lock_policy_safe: bool | None = None


_RSIL_NEW = object.__new__
_RSIL_S0 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_auto_admin_logon_disabled.__set__
_RSIL_S1 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_account_lockout_enabled.__set__
_RSIL_S2 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_no_inactivity_lock_timeout.__set__
_RSIL_S3 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_dynamic_lock_disabled.__set__
_RSIL_S4 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_no_legal_notice_banner.__set__
_RSIL_S5 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_passwordless_hello_only.__set__
_RSIL_S6 = ReadWindowsSignInAndLockPolicyPostureSpec.expect_unattended_lock_policy_safe.__set__


def _new_read_windows_sign_in_and_lock_policy_posture_spec(
    expect_auto_admin_logon_disabled: bool | None = None,
    expect_account_lockout_enabled: bool | None = None,
    expect_no_inactivity_lock_timeout: bool | None = None,
    expect_dynamic_lock_disabled: bool | None = None,
    expect_no_legal_notice_banner: bool | None = None,
    expect_passwordless_hello_only: bool | None = None,
    expect_unattended_lock_policy_safe: bool | None = None,
    _new: Any = _RSIL_NEW,
    _cls: Any = ReadWindowsSignInAndLockPolicyPostureSpec,
    _s0: Any = _RSIL_S0,
    _s1: Any = _RSIL_S1,
    _s2: Any = _RSIL_S2,
    _s3: Any = _RSIL_S3,
    _s4: Any = _RSIL_S4,
    _s5: Any = _RSIL_S5,
    _s6: Any = _RSIL_S6,
) -> ReadWindowsSignInAndLockPolicyPostureSpec:
    obj = _new(_cls)
    _s0(obj, expect_auto_admin_logon_disabled)
    _s1(obj, expect_account_lockout_enabled)
    _s2(obj, expect_no_inactivity_lock_timeout)
    _s3(obj, expect_dynamic_lock_disabled)
    _s4(obj, expect_no_legal_notice_banner)
    _s5(obj, expect_passwordless_hello_only)
    _s6(obj, expect_unattended_lock_policy_safe)
    return obj


@dataclass(slots=True)
class ReadWindowsSignInAndLockPolicyPostureOutcome:
    ok: bool
    status: str  # ok | assertion_failed | denied | unavailable | blocked_by_emergency_stop
    auto_admin_logon_enabled: bool = False
    cached_logons_count: int = 0
    inactivity_lock_timeout_secs: int = 0
    dynamic_lock_enabled: bool = False
    require_ctrl_alt_del_logon: bool = False
    hide_last_signed_in_user: bool = False
    legal_notice_banner_present: bool = False
    lock_screen_disabled_by_policy: bool = False
    passwordless_windows_hello_only: bool = False
    min_password_length: int = 0
    max_password_age_days: int | None = None
    password_history_length: int = 0
    account_lockout_enabled: bool = False
    lockout_threshold: int = 0
    lockout_duration_minutes: int = 0
    lockout_observation_window_minutes: int = 0
    unattended_lock_policy_safe: bool = False
    redacted: bool = False
    error_code: str = ""
    tier: int | None = None
    rule_id: str | None = None
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: UiaTreeSnapshot | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "auto_admin_logon_enabled": self.auto_admin_logon_enabled,
            "cached_logons_count": self.cached_logons_count,
            "inactivity_lock_timeout_secs": self.inactivity_lock_timeout_secs,
            "dynamic_lock_enabled": self.dynamic_lock_enabled,
            "require_ctrl_alt_del_logon": self.require_ctrl_alt_del_logon,
            "hide_last_signed_in_user": self.hide_last_signed_in_user,
            "legal_notice_banner_present": self.legal_notice_banner_present,
            "lock_screen_disabled_by_policy": self.lock_screen_disabled_by_policy,
            "passwordless_windows_hello_only": self.passwordless_windows_hello_only,
            "min_password_length": self.min_password_length,
            "max_password_age_days": self.max_password_age_days,
            "password_history_length": self.password_history_length,
            "account_lockout_enabled": self.account_lockout_enabled,
            "lockout_threshold": self.lockout_threshold,
            "lockout_duration_minutes": self.lockout_duration_minutes,
            "lockout_observation_window_minutes": self.lockout_observation_window_minutes,
            "unattended_lock_policy_safe": self.unattended_lock_policy_safe,
            "redacted": self.redacted,
            "error_code": self.error_code,
            "tier": self.tier,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "elapsed_ms": round(self.elapsed_ms, 2),
        }


def parse_read_windows_sign_in_and_lock_policy_posture_spec(
    raw: dict[str, Any],
    *,
    index: int = 0,
) -> ReadWindowsSignInAndLockPolicyPostureSpec:
    """Validates a `kind: 'read_windows_sign_in_and_lock_policy_posture'` action dictionary."""
    _ = index
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError("read_windows_sign_in_and_lock_policy_posture action must be an object")
    kind_v = raw.get("kind")
    if (type(kind_v) is not str and not isinstance(kind_v, str)) or (
        kind_v != "read_windows_sign_in_and_lock_policy_posture"
        and kind_v.strip().lower() != "read_windows_sign_in_and_lock_policy_posture"
    ):
        raise ValueError("action kind must be 'read_windows_sign_in_and_lock_policy_posture'")
    if len(raw) == 1:
        return _new_read_windows_sign_in_and_lock_policy_posture_spec()
    if not (raw.keys() <= _READ_SIGN_IN_LOCK_ALLOWED_FIELDS):
        unknown = sorted(raw.keys() - _READ_SIGN_IN_LOCK_ALLOWED_FIELDS)
        raise ValueError(
            f"read_windows_sign_in_and_lock_policy_posture has unsupported fields: {', '.join(unknown)}"
        )

    vals: list[bool | None] = []
    for fname in (
        "expect_auto_admin_logon_disabled",
        "expect_account_lockout_enabled",
        "expect_no_inactivity_lock_timeout",
        "expect_dynamic_lock_disabled",
        "expect_no_legal_notice_banner",
        "expect_passwordless_hello_only",
        "expect_unattended_lock_policy_safe",
    ):
        v = raw.get(fname)
        if v is not None and type(v) is not bool:
            raise ValueError(f"read_windows_sign_in_and_lock_policy_posture.{fname} must be a boolean")
        vals.append(v)

    return _new_read_windows_sign_in_and_lock_policy_posture_spec(*vals)


def _default_native_windows_sign_in_and_lock_policy_posture() -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import read_win32_windows_sign_in_and_lock_policy_posture

        return read_win32_windows_sign_in_and_lock_policy_posture()
    except Exception:
        return None


async def execute_read_windows_sign_in_and_lock_policy_posture(
    spec: ReadWindowsSignInAndLockPolicyPostureSpec,
    *,
    ipc: Any = None,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    native_sign_in_lock_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> ReadWindowsSignInAndLockPolicyPostureOutcome:
    """Zero-screenshot, zero-elevation, zero-PII Windows Sign-In, Lock-Screen & Account Lockout Policy sentinel."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadWindowsSignInAndLockPolicyPostureOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_windows_sign_in_and_lock_policy_posture: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=0) if ipc is not None else None
    fg = uia0.foreground if uia0 is not None else None

    if fg is not None:
        never_dec = gatekeeper._check_never_touch(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        if never_dec is not None and never_dec.verdict == GateVerdict.DENY:
            return ReadWindowsSignInAndLockPolicyPostureOutcome(
                ok=False,
                status="denied",
                redacted=True,
                error_code=never_dec.rule_id or "tier3_redacted",
                tier=never_dec.tier.value,
                rule_id=never_dec.rule_id,
                reason=(
                    f"read_windows_sign_in_and_lock_policy_posture blocked by Tier-3 privacy policy: "
                    f"{never_dec.reason}"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    reader = (
        native_sign_in_lock_fn
        if native_sign_in_lock_fn is not None
        else _default_native_windows_sign_in_and_lock_policy_posture
    )
    raw = await asyncio.to_thread(reader)
    if not isinstance(raw, dict):
        elapsed = _ms()
        return ReadWindowsSignInAndLockPolicyPostureOutcome(
            ok=False,
            status="unavailable",
            error_code="sign_in_lock_policy_unavailable",
            reason=(
                f"read_windows_sign_in_and_lock_policy_posture: Windows sign-in/lock policy unavailable "
                f"({elapsed:.2f} ms)"
            ),
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    auto_logon = bool(raw.get("auto_admin_logon_enabled", False))
    cached_logons = max(0, int(raw.get("cached_logons_count") or 0))
    inact_secs = max(0, int(raw.get("inactivity_lock_timeout_secs") or 0))
    dyn_lock = bool(raw.get("dynamic_lock_enabled", False))
    req_cad = bool(raw.get("require_ctrl_alt_del_logon", False))
    hide_last = bool(raw.get("hide_last_signed_in_user", False))
    legal_banner = bool(raw.get("legal_notice_banner_present", False))
    ls_disabled = bool(raw.get("lock_screen_disabled_by_policy", False))
    pwless_hello = bool(raw.get("passwordless_windows_hello_only", False))
    min_pw = max(0, int(raw.get("min_password_length") or 0))
    max_pw_raw = raw.get("max_password_age_days")
    max_pw_days = int(max_pw_raw) if isinstance(max_pw_raw, int) and not isinstance(max_pw_raw, bool) else None
    pw_hist = max(0, int(raw.get("password_history_length") or 0))
    lock_thr = max(0, int(raw.get("lockout_threshold") or 0))
    lock_en = bool(raw.get("account_lockout_enabled", lock_thr > 0))
    lock_dur = int(raw.get("lockout_duration_minutes") or 0)
    lock_obs = max(0, int(raw.get("lockout_observation_window_minutes") or 0))
    unatt_safe = bool(
        raw.get(
            "unattended_lock_policy_safe",
            inact_secs == 0 and (not dyn_lock) and (not legal_banner),
        )
    )
    elapsed = _ms()

    common: dict[str, Any] = {
        "auto_admin_logon_enabled": auto_logon,
        "cached_logons_count": cached_logons,
        "inactivity_lock_timeout_secs": inact_secs,
        "dynamic_lock_enabled": dyn_lock,
        "require_ctrl_alt_del_logon": req_cad,
        "hide_last_signed_in_user": hide_last,
        "legal_notice_banner_present": legal_banner,
        "lock_screen_disabled_by_policy": ls_disabled,
        "passwordless_windows_hello_only": pwless_hello,
        "min_password_length": min_pw,
        "max_password_age_days": max_pw_days,
        "password_history_length": pw_hist,
        "account_lockout_enabled": lock_en,
        "lockout_threshold": lock_thr,
        "lockout_duration_minutes": lock_dur,
        "lockout_observation_window_minutes": lock_obs,
        "unattended_lock_policy_safe": unatt_safe,
        "elapsed_ms": elapsed,
        "last_uia": uia0,
    }

    for exp_v, got_v, fname, err_code in (
        (
            spec.expect_auto_admin_logon_disabled,
            not auto_logon,
            "auto_admin_logon_disabled",
            "auto_admin_logon_enabled_unexpected",
        ),
        (
            spec.expect_account_lockout_enabled,
            lock_en,
            "account_lockout_enabled",
            "account_lockout_mismatch",
        ),
        (
            spec.expect_no_inactivity_lock_timeout,
            inact_secs == 0,
            "no_inactivity_lock_timeout",
            "inactivity_lock_timeout_configured",
        ),
        (
            spec.expect_dynamic_lock_disabled,
            not dyn_lock,
            "dynamic_lock_disabled",
            "dynamic_lock_enabled_unexpected",
        ),
        (
            spec.expect_no_legal_notice_banner,
            not legal_banner,
            "no_legal_notice_banner",
            "legal_notice_banner_present",
        ),
        (
            spec.expect_passwordless_hello_only,
            pwless_hello,
            "passwordless_windows_hello_only",
            "passwordless_hello_mismatch",
        ),
        (
            spec.expect_unattended_lock_policy_safe,
            unatt_safe,
            "unattended_lock_policy_safe",
            "unattended_lock_policy_unsafe",
        ),
    ):
        if exp_v is not None and got_v != exp_v:
            return ReadWindowsSignInAndLockPolicyPostureOutcome(
                ok=False,
                status="assertion_failed",
                error_code=err_code,
                reason=(
                    f"read_windows_sign_in_and_lock_policy_posture expected {fname}={exp_v}, "
                    f"got {got_v} ({elapsed:.2f} ms)"
                ),
                **common,
            )

    return ReadWindowsSignInAndLockPolicyPostureOutcome(
        ok=True,
        status="ok",
        reason=(
            f"read_windows_sign_in_and_lock_policy_posture: auto_logon={auto_logon}, "
            f"inactivity_lock={inact_secs}s, dynamic_lock={dyn_lock}, lockout_thr={lock_thr}, "
            f"pwless_hello={pwless_hello}, unattended_safe={unatt_safe} in {elapsed:.2f} ms"
        ),
        **common,
    )











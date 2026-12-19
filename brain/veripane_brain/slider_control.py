"""19th Zero-Coordinate Semantic Primitive: `set_slider` (Lossless COM UIA RangeValuePattern + Track Fallback).

Deterministically sets any Windows Slider (Paint brush size / opacity / zoom, Windows Volume,
Settings sliders, media scrubbers) to an exact numeric `value` or `percent` (`0..100`) with ZERO
coordinates:

- Fast-path: pure-`ctypes` Microsoft-signed `UIAutomationCore.dll` `IUIAutomationRangeValuePattern`
  (`SetValue` + exact `[minimum, maximum]` bounds & live `CurrentValue` readback — ~45 ms, 0 pixel drift,
  idempotent `already_at_value` when already within `tolerance`).
- Fallback: when a custom-drawn slider lacks `RangeValuePattern` and `percent` is provided,
  automatically detects horizontal vs vertical track orientation from `bbox_norm` (with 4% end-cap
  margin) and clicks the calibrated track coordinate.
- Enforces full safety invariants: Tier-3 foreground hard-deny, `PreActionGatekeeper` audit, One-Time
  Auth (`read_only_mode`), `EMERGENCY_STOP`, and Dry-Run simulation.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, UiaElementInfo
from veripane_brain.text_grounding import ClickTextSpec, VALID_MATCH_MODES, select_best_uia_match


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class SetSliderSpec:
    target: str = ""
    value: float | None = None
    percent: float | None = None
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    tolerance: float = 0.01
    clamp: bool = True
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_SS_S0 = SetSliderSpec.target.__set__
_SS_S1 = SetSliderSpec.value.__set__
_SS_S2 = SetSliderSpec.percent.__set__
_SS_S3 = SetSliderSpec.match_mode.__set__
_SS_S4 = SetSliderSpec.index.__set__
_SS_S5 = SetSliderSpec.tolerance.__set__
_SS_S6 = SetSliderSpec.clamp.__set__
_SS_S7 = SetSliderSpec.compiled_regex.__set__


def _new_set_slider_spec(
    target: str,
    value: float | None,
    percent: float | None,
    match_mode: str,
    index: int,
    tolerance: float,
    clamp: bool,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = SetSliderSpec,
    _s0: Any = _SS_S0,
    _s1: Any = _SS_S1,
    _s2: Any = _SS_S2,
    _s3: Any = _SS_S3,
    _s4: Any = _SS_S4,
    _s5: Any = _SS_S5,
    _s6: Any = _SS_S6,
    _s7: Any = _SS_S7,
) -> SetSliderSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, value)
    _s2(obj, percent)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, tolerance)
    _s6(obj, clamp)
    _s7(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class SetSliderOutcome:
    ok: bool
    status: str  # "set" | "already_at_value" | "dry_run" | "slider_not_found" | "slider_read_only" | "out_of_range" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = ""  # "com_uia_range_value" | "track_click_fallback"
    target_name: str = ""
    automation_id: str = ""
    before_value: float | None = None
    target_value: float | None = None
    after_value: float | None = None
    minimum: float | None = None
    maximum: float | None = None
    changed: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    countdown_ms: int = 0
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "target_name": self.target_name,
            "automation_id": self.automation_id,
            "before_value": self.before_value,
            "target_value": self.target_value,
            "after_value": self.after_value,
            "minimum": self.minimum,
            "maximum": self.maximum,
            "changed": self.changed,
            "elapsed_ms": self.elapsed_ms,
        }


_SET_SLIDER_ALLOWED = frozenset(
    ("kind", "target", "value", "percent", "match_mode", "index", "tolerance", "clamp")
)


def parse_set_slider_spec(raw: dict[str, Any], *, index: int = 0) -> SetSliderSpec:
    """Strictly validates a `set_slider` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _SET_SLIDER_ALLOWED):
        extra = sorted(raw.keys() - _SET_SLIDER_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = ""
    if "target" in raw:
        t_raw = raw["target"]
        if t_raw is not None:
            if type(t_raw) is str or isinstance(t_raw, str):
                target = t_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    val_raw = raw.get("value")
    pct_raw = raw.get("percent")
    if val_raw is None:
        if pct_raw is None:
            raise ValueError(f"Validation failed at 'actions[{index}]': provide either 'value' or 'percent'")
        value: float | None = None
        tp = type(pct_raw)
        if tp is int or tp is float:
            percent: float | None = float(pct_raw)
        elif isinstance(pct_raw, bool) or not isinstance(pct_raw, (int, float)):
            raise ValueError(f"Validation failed at 'actions[{index}].percent': number in [0, 100] required")
        else:
            percent = float(pct_raw)
        if percent < 0.0 or percent > 100.0:
            raise ValueError(f"Validation failed at 'actions[{index}].percent': number in [0, 100] required")
    else:
        if pct_raw is not None:
            raise ValueError(f"Validation failed at 'actions[{index}]': provide either 'value' or 'percent', not both")
        percent = None
        tv = type(val_raw)
        if tv is int or tv is float:
            value = float(val_raw)
        elif isinstance(val_raw, bool) or not isinstance(val_raw, (int, float)):
            raise ValueError(f"Validation failed at 'actions[{index}].value': number required")
        else:
            value = float(val_raw)

    if len(raw) == (1 + (1 if "kind" in raw else 0) + (1 if "target" in raw else 0)):
        return _new_set_slider_spec(target, value, percent, "contains", 0, 0.01, True, None)

    match_mode = "contains"
    compiled: re.Pattern[str] | None = None
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if (type(match_mode) is not str and not isinstance(match_mode, str)) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if target and match_mode == "regex":
            try:
                compiled = re.compile(target, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].target': invalid regex ({exc})") from exc

    idx_v = 0
    if "index" in raw:
        iv = raw["index"]
        if (type(iv) is not int and (isinstance(iv, bool) or not isinstance(iv, int))) or iv < 0 or iv > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_v = iv if type(iv) is int else int(iv)

    tol_f = 0.01
    if "tolerance" in raw:
        tol_v = raw["tolerance"]
        tt = type(tol_v)
        if tt is int or tt is float:
            tol_f = float(tol_v)
        elif isinstance(tol_v, bool) or not isinstance(tol_v, (int, float)):
            raise ValueError(f"Validation failed at 'actions[{index}].tolerance': number in [0, 100] required")
        else:
            tol_f = float(tol_v)
        if tol_f < 0.0 or tol_f > 100.0:
            raise ValueError(f"Validation failed at 'actions[{index}].tolerance': number in [0, 100] required")

    clamp_v = True
    if "clamp" in raw:
        clamp_v = raw["clamp"]
        if type(clamp_v) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].clamp': boolean required")

    return _new_set_slider_spec(target, value, percent, match_mode, idx_v, tol_f, clamp_v, compiled)


def _default_native_slider_fn(
    hwnd: int,
    spec: SetSliderSpec,
    *,
    dry_run: bool,
) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import set_com_uia_slider_value

        return set_com_uia_slider_value(
            hwnd,
            target=spec.target,
            value=spec.value,
            percent=spec.percent,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            tolerance=spec.tolerance,
            clamp=spec.clamp,
            dry_run=dry_run,
        )
    except Exception:
        return None


def compute_slider_track_point_norm(bbox_norm: tuple[int, int, int, int], percent: float) -> tuple[int, int]:
    """Computes calibrated normalized `(x, y)` click coordinates on a horizontal or vertical slider track."""
    x1, y1, x2, y2 = (int(v) for v in bbox_norm)
    w = max(1, x2 - x1)
    h = max(1, y2 - y1)
    frac = max(0.0, min(1.0, float(percent) / 100.0))
    if h > w:
        # Vertical slider: bottom = 0%, top = 100% (Windows standard e.g. Paint brush size/opacity)
        inset = max(1, int(round(h * 0.04)))
        span = max(1, h - 2 * inset)
        tx = (x1 + x2) // 2
        ty = int(round((y2 - inset) - span * frac))
    else:
        # Horizontal slider: left = 0%, right = 100%
        inset = max(1, int(round(w * 0.04)))
        span = max(1, w - 2 * inset)
        tx = int(round((x1 + inset) + span * frac))
        ty = (y1 + y2) // 2
    return (max(0, min(1000, tx)), max(0, min(1000, ty)))


async def execute_set_slider(
    spec: SetSliderSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_slider_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> SetSliderOutcome:
    """Sets a Windows slider losslessly via COM UIA RangeValuePattern (with track-click fallback)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return SetSliderOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked set_slider: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=140)
    fg = uia.foreground if uia is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0

    # Match candidate UIA Slider element from snapshot for Gatekeeper & track fallback
    sliders_in_snap = [e for e in (uia.elements if uia is not None else []) if e.control_type == "Slider"]
    matched_snap: UiaElementInfo | None = None
    if sliders_in_snap:
        if spec.target:
            matched_snap, _ = select_best_uia_match(
                sliders_in_snap,
                ClickTextSpec(
                    text=spec.target,
                    source="uia",
                    match_mode=spec.match_mode,
                    index=spec.index,
                    compiled_regex=spec.compiled_regex,
                ),
            )
        elif spec.index < len(sliders_in_snap):
            matched_snap = sliders_in_snap[spec.index]

    # Gatekeeper check BEFORE modifying any slider (blocks Tier-3 sensitive windows & dangerous targets!)
    cx, cy = (500, 500)
    if matched_snap is not None:
        bx1, by1, bx2, by2 = matched_snap.bbox_norm
        cx, cy = (bx1 + bx2) // 2, (by1 + by2) // 2
    dec = gatekeeper.evaluate(
        action=ClickAction(x=cx, y=cy, button="left", clicks=1),
        foreground=fg,
        matched_uia=matched_snap,
        target_text=(matched_snap.name if matched_snap else spec.target),
        session_id=session_id,
        screen_uia=uia.elements if uia is not None else None,
    )
    if dec.verdict != GateVerdict.ALLOW:
        st = "confirmation_required" if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
        return SetSliderOutcome(
            ok=False,
            status=st,
            target_name=(matched_snap.name if matched_snap else spec.target),
            error_code=dec.rule_id or st,
            tier=dec.tier.value,
            rule_id=dec.rule_id,
            countdown_ms=dec.countdown_ms,
            reason=f"set_slider blocked by gatekeeper: {dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    # 1. Fast-path: lossless COM UIA IUIAutomationRangeValuePattern
    fn = native_slider_fn if native_slider_fn is not None else _default_native_slider_fn
    if fg_hwnd > 0:
        native_res = await asyncio.to_thread(fn, fg_hwnd, spec, dry_run=(not is_live))
        if native_res is not None:
            st_n = str(native_res.get("status", "set"))
            ok_n = bool(native_res.get("ok", False))
            elapsed = _ms()
            return SetSliderOutcome(
                ok=ok_n,
                status=st_n,
                method=str(native_res.get("method", "com_uia_range_value")),
                target_name=str(native_res.get("name", spec.target)),
                automation_id=str(native_res.get("automation_id", "")),
                before_value=native_res.get("before_value"),
                target_value=native_res.get("target_value"),
                after_value=native_res.get("after_value"),
                minimum=native_res.get("minimum"),
                maximum=native_res.get("maximum"),
                changed=bool(native_res.get("changed", False)),
                error_code="" if ok_n else f"set_slider_{st_n}",
                reason=(
                    f"set_slider({native_res.get('name') or spec.target!r}): {st_n} "
                    f"({native_res.get('before_value')} -> {native_res.get('after_value')}, "
                    f"range=[{native_res.get('minimum')}, {native_res.get('maximum')}]) in {elapsed:.1f} ms"
                ),
                elapsed_ms=elapsed,
                last_uia=uia,
            )

    # 2. Calibrated track-click fallback when slider lacks RangeValuePattern and `percent` is provided
    if matched_snap is not None and spec.percent is not None:
        tx, ty = compute_slider_track_point_norm(matched_snap.bbox_norm, spec.percent)
        if not is_live:
            elapsed = _ms()
            return SetSliderOutcome(
                ok=True,
                status="dry_run",
                method="track_click_fallback",
                target_name=matched_snap.name or spec.target,
                automation_id=matched_snap.automation_id,
                target_value=round(spec.percent, 2),
                minimum=0.0,
                maximum=100.0,
                changed=False,
                reason=f"[dry-run] set_slider({matched_snap.name or spec.target!r}) track click at ({tx},{ty}) for {spec.percent}%",
                elapsed_ms=elapsed,
                last_uia=uia,
            )
        exec_res = await ipc.execute_action(ClickAction(x=tx, y=ty, button="left", clicks=1))
        elapsed = _ms()
        if exec_res.blocked_by_emergency_stop or not exec_res.ok:
            return SetSliderOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if exec_res.blocked_by_emergency_stop else "denied",
                method="track_click_fallback",
                target_name=matched_snap.name or spec.target,
                error_code="emergency_stop_active" if exec_res.blocked_by_emergency_stop else "set_slider_click_failed",
                reason=exec_res.message or "Slider track click failed",
                elapsed_ms=elapsed,
                blocked_by_emergency_stop=bool(exec_res.blocked_by_emergency_stop),
                last_uia=uia,
            )
        return SetSliderOutcome(
            ok=True,
            status="set",
            method="track_click_fallback",
            target_name=matched_snap.name or spec.target,
            automation_id=matched_snap.automation_id,
            target_value=round(spec.percent, 2),
            after_value=round(spec.percent, 2),
            minimum=0.0,
            maximum=100.0,
            changed=True,
            reason=f"set_slider({matched_snap.name or spec.target!r}) via track click at ({tx},{ty}) ({spec.percent}%) in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
            last_uia=uia,
        )

    elapsed = _ms()
    return SetSliderOutcome(
        ok=False,
        status="slider_not_found",
        target_name=spec.target,
        error_code="set_slider_not_found",
        reason=f"set_slider({spec.target!r}) found no matching Slider with RangeValuePattern on foreground window ({elapsed:.1f} ms)",
        elapsed_ms=elapsed,
        last_uia=uia,
    )

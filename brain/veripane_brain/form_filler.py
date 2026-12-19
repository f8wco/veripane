"""24th Zero-Coordinate Semantic Primitive: `fill_form` (Atomic Multi-Field Desktop Form Filler).

Fills multiple heterogeneous Windows form fields (`text`, `toggle`, `select`, `slider` — auto-detected
or explicitly typed) plus an optional `submit_button` in ONE declarative zero-coordinate MCP action:

- **Atomic Pre-Audit Before Field #1**: Evaluates EVERY field target, EVERY text payload, AND the
  optional `submit_button` through `PreActionGatekeeper` BEFORE mutating a single control on screen.
  If a form contains a password field, CAPTCHA, shell command, or dangerous submit button (e.g.,
  `"支付"` / `"确认付款"` / `"发送"` / `"永久删除"`), `fill_form` aborts immediately with **0 fields
  modified**!
- **Smart Auto-Routing**: Automatically routes `bool` values or `CheckBox`/`RadioButton` controls to
  idempotent `set_toggle` (0 clicks if already set), `ComboBox` controls to idempotent `select_option`,
  `Slider` controls to lossless COM UIA `set_slider`, and `Edit`/labeled inputs to `type_into`.
- **Full Safety Invariants**: Enforces `EMERGENCY_STOP` before every field and before submit,
  Tier-3 hard denies, One-Time Auth write guard, and Dry-Run preview.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import (
    ClickAction,
    HotkeyAction,
    TypeTextAction,
    UiaElementInfo,
)
from veripane_brain.slider_control import SetSliderSpec, execute_set_slider
from veripane_brain.text_grounding import (
    ClickTextSpec,
    SelectOptionSpec,
    SetToggleSpec,
    TypeIntoSpec,
    VALID_CLICK_TEXT_SOURCES,
    VALID_MATCH_MODES,
    execute_select_option,
    execute_set_toggle,
    resolve_click_text_target,
    resolve_type_into_target,
    select_best_uia_match,
)

_VALID_FIELD_TYPES = frozenset({"auto", "text", "toggle", "select", "slider"})


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class FormFieldSpec:
    target: str
    value: Any
    field_type: str = "auto"  # "auto" | "text" | "toggle" | "select" | "slider"
    clear_first: bool = True
    match_mode: str = "contains"
    index: int = 0


_FFI_S0 = FormFieldSpec.target.__set__
_FFI_S1 = FormFieldSpec.value.__set__
_FFI_S2 = FormFieldSpec.field_type.__set__
_FFI_S3 = FormFieldSpec.clear_first.__set__
_FFI_S4 = FormFieldSpec.match_mode.__set__
_FFI_S5 = FormFieldSpec.index.__set__


def _new_form_field_spec(
    target: str,
    value: Any,
    field_type: str,
    clear_first: bool,
    match_mode: str,
    index: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = FormFieldSpec,
    _s0: Any = _FFI_S0,
    _s1: Any = _FFI_S1,
    _s2: Any = _FFI_S2,
    _s3: Any = _FFI_S3,
    _s4: Any = _FFI_S4,
    _s5: Any = _FFI_S5,
) -> FormFieldSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, value)
    _s2(obj, field_type)
    _s3(obj, clear_first)
    _s4(obj, match_mode)
    _s5(obj, index)
    return obj


@dataclass(frozen=True, slots=True)
class FillFormSpec:
    fields: tuple[FormFieldSpec, ...]
    submit_button: str = ""
    submit_match_mode: str = "contains"
    source: str = "auto"  # "auto" | "uia" | "ocr"
    timeout_ms: int = 2000
    stop_on_error: bool = True


_FF_S0 = FillFormSpec.fields.__set__
_FF_S1 = FillFormSpec.submit_button.__set__
_FF_S2 = FillFormSpec.submit_match_mode.__set__
_FF_S3 = FillFormSpec.source.__set__
_FF_S4 = FillFormSpec.timeout_ms.__set__
_FF_S5 = FillFormSpec.stop_on_error.__set__


def _new_fill_form_spec(
    fields: tuple[FormFieldSpec, ...],
    submit_button: str,
    submit_match_mode: str,
    source: str,
    timeout_ms: int,
    stop_on_error: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = FillFormSpec,
    _s0: Any = _FF_S0,
    _s1: Any = _FF_S1,
    _s2: Any = _FF_S2,
    _s3: Any = _FF_S3,
    _s4: Any = _FF_S4,
    _s5: Any = _FF_S5,
) -> FillFormSpec:
    obj = _new(_cls)
    _s0(obj, fields)
    _s1(obj, submit_button)
    _s2(obj, submit_match_mode)
    _s3(obj, source)
    _s4(obj, timeout_ms)
    _s5(obj, stop_on_error)
    return obj


@dataclass(slots=True)
class FillFormOutcome:
    ok: bool
    status: str  # "filled" | "dry_run" | "partial_failure" | "field_failed" | "submit_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    filled_count: int = 0
    already_set_count: int = 0
    failed_count: int = 0
    total_fields: int = 0
    submitted: bool = False
    submit_button: str = ""
    field_results: list[dict[str, Any]] = field(default_factory=list)
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "filled_count": self.filled_count,
            "already_set_count": self.already_set_count,
            "failed_count": self.failed_count,
            "total_fields": self.total_fields,
            "submitted": self.submitted,
            "submit_button": self.submit_button,
            "field_results": self.field_results,
            "elapsed_ms": self.elapsed_ms,
        }


def _normalize_toggle_state(val: Any) -> str:
    if isinstance(val, bool):
        return "on" if val else "off"
    s = str(val).strip().lower()
    if s in ("on", "true", "1", "yes", "checked"):
        return "on"
    if s in ("off", "false", "0", "no", "unchecked"):
        return "off"
    raise ValueError(f"invalid toggle value {val!r}; expected bool or 'on'/'off'")


_FILL_FORM_ALLOWED = frozenset(
    ("kind", "fields", "submit_button", "submit_match_mode", "source", "timeout_ms", "stop_on_error")
)
_FORM_FIELD_ALLOWED = frozenset(
    ("target", "value", "field_type", "type", "clear_first", "match_mode", "index")
)
_FORM_FIELD_VAL_TYPES = (str, bool, int, float)


def parse_fill_form_spec(raw: dict[str, Any], *, index: int = 0) -> FillFormSpec:
    """Strictly validates a `fill_form` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _FILL_FORM_ALLOWED):
        extra = sorted(raw.keys() - _FILL_FORM_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    raw_fields = raw.get("fields")
    if (type(raw_fields) is not list and not isinstance(raw_fields, list)) or not raw_fields or len(raw_fields) > 20:
        raise ValueError(
            f"Validation failed at 'actions[{index}].fields': non-empty list of 1..20 field objects required"
        )

    parsed_fields: list[FormFieldSpec] = []
    _append = parsed_fields.append
    for j, rf in enumerate(raw_fields):
        if type(rf) is not dict and not isinstance(rf, dict):
            raise ValueError(f"Validation failed at 'actions[{index}].fields[{j}]': expected object")
        if not (rf.keys() <= _FORM_FIELD_ALLOWED):
            f_extra = sorted(rf.keys() - _FORM_FIELD_ALLOWED)
            raise ValueError(
                f"Validation failed at 'actions[{index}].fields[{j}].{f_extra[0]}': unknown field '{f_extra[0]}'"
            )
        tgt = rf.get("target")
        if (type(tgt) is not str and not isinstance(tgt, str)) or not (tgt_s := tgt.strip()):
            raise ValueError(f"Validation failed at 'actions[{index}].fields[{j}].target': non-empty string required")
        val = rf.get("value")
        if val is None:
            raise ValueError(f"Validation failed at 'actions[{index}].fields[{j}].value': value required")
        tv = type(val)
        if tv is not str and tv is not bool and tv is not int and tv is not float and not isinstance(val, _FORM_FIELD_VAL_TYPES):
            raise ValueError(
                f"Validation failed at 'actions[{index}].fields[{j}].value': string, boolean, or number required"
            )

        if len(rf) == 2:
            _append(_new_form_field_spec(tgt_s, val, "auto", True, "contains", 0))
            continue

        if "field_type" in rf:
            ft_raw = rf["field_type"]
            if (type(ft_raw) is not str and not isinstance(ft_raw, str)) or ft_raw not in _VALID_FIELD_TYPES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].fields[{j}].field_type': must be one of {sorted(_VALID_FIELD_TYPES)}"
                )
        elif "type" in rf:
            ft_raw = rf["type"]
            if (type(ft_raw) is not str and not isinstance(ft_raw, str)) or ft_raw not in _VALID_FIELD_TYPES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].fields[{j}].field_type': must be one of {sorted(_VALID_FIELD_TYPES)}"
                )
        else:
            ft_raw = "auto"

        if ft_raw == "toggle":
            try:
                _normalize_toggle_state(val)
            except ValueError as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].fields[{j}].value': {exc}") from exc
        elif ft_raw == "slider" and (tv is bool or (tv is not int and tv is not float and (isinstance(val, bool) or not isinstance(val, (int, float))))):
            raise ValueError(
                f"Validation failed at 'actions[{index}].fields[{j}].value': numeric value required for slider field"
            )

        clear_first = True
        if "clear_first" in rf:
            clear_first = rf["clear_first"]
            if type(clear_first) is not bool:
                raise ValueError(f"Validation failed at 'actions[{index}].fields[{j}].clear_first': boolean required")

        mm = "contains"
        if "match_mode" in rf:
            mm = rf["match_mode"]
            if (type(mm) is not str and not isinstance(mm, str)) or mm not in VALID_MATCH_MODES:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].fields[{j}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
                )

        fidx = 0
        if "index" in rf:
            fi = rf["index"]
            if (type(fi) is not int and (isinstance(fi, bool) or not isinstance(fi, int))) or fi < 0 or fi > 50:
                raise ValueError(
                    f"Validation failed at 'actions[{index}].fields[{j}].index': integer in [0, 50] required"
                )
            fidx = fi if type(fi) is int else int(fi)

        _append(_new_form_field_spec(tgt_s, val, ft_raw, clear_first, mm, fidx))

    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_fill_form_spec(tuple(parsed_fields), "", "contains", "auto", 2000, True)

    sub_btn = ""
    if "submit_button" in raw:
        sb = raw["submit_button"]
        if sb is not None:
            if type(sb) is str or isinstance(sb, str):
                sub_btn = sb.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].submit_button': string required")

    sub_mm = "contains"
    if "submit_match_mode" in raw:
        sub_mm = raw["submit_match_mode"]
        if (type(sub_mm) is not str and not isinstance(sub_mm, str)) or sub_mm not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].submit_match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )

    src = "auto"
    if "source" in raw:
        src = raw["source"]
        if (type(src) is not str and not isinstance(src, str)) or src not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}"
            )

    tmo = 2000
    if "timeout_ms" in raw:
        tv_m = raw["timeout_ms"]
        if (type(tv_m) is not int and (isinstance(tv_m, bool) or not isinstance(tv_m, int))) or tv_m < 100 or tv_m > 10000:
            raise ValueError(f"Validation failed at 'actions[{index}].timeout_ms': integer in [100, 10000] required")
        tmo = tv_m if type(tv_m) is int else int(tv_m)

    stop_err = True
    if "stop_on_error" in raw:
        stop_err = raw["stop_on_error"]
        if type(stop_err) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].stop_on_error': boolean required")

    return _new_fill_form_spec(tuple(parsed_fields), sub_btn, sub_mm, src, tmo, stop_err)


def _infer_field_type(f: FormFieldSpec, elements: list[UiaElementInfo]) -> str:
    if f.field_type != "auto":
        return f.field_type
    if isinstance(f.value, bool):
        return "toggle"
    if elements:
        el, _ = select_best_uia_match(
            elements,
            ClickTextSpec(text=f.target, source="uia", match_mode=f.match_mode, index=f.index),
        )
        if el is not None:
            ct = (el.control_type or "").lower()
            if ct in ("checkbox", "radiobutton"):
                return "toggle"
            if ct == "combobox":
                return "select"
            if ct == "slider" and not isinstance(f.value, bool) and isinstance(f.value, (int, float)):
                return "slider"
    return "text"


async def execute_fill_form(
    spec: FillFormSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
) -> FillFormOutcome:
    """Atomically pre-audits and fills all fields in `spec.fields`, optionally clicking `spec.submit_button`."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return FillFormOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            total_fields=len(spec.fields),
            submit_button=spec.submit_button,
            error_code="emergency_stop_active",
            reason="Blocked fill_form: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=120)
    fg = uia0.foreground if uia0 is not None else None
    els0 = uia0.elements if uia0 is not None else []

    # 1. ATOMIC PRE-AUDIT across EVERY field target, text payload, AND submit_button BEFORE touching field #1!
    for idx_f, fld in enumerate(spec.fields):
        # Audit field target label (catches Tier-3 password inputs, CAPTCHAs, blacklisted apps, dangerous controls)
        dec_tgt = gatekeeper.evaluate(
            action=ClickAction(x=500, y=500, button="left", clicks=1),
            foreground=fg,
            matched_uia=UiaElementInfo(
                name=fld.target,
                control_type="Edit",
                automation_id="",
                bbox_norm=(480, 480, 520, 520),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            ),
            target_text=fld.target,
            session_id=session_id,
            screen_uia=els0,
        )
        if dec_tgt.verdict != GateVerdict.ALLOW:
            st = "confirmation_required" if dec_tgt.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
            return FillFormOutcome(
                ok=False,
                status=st,
                total_fields=len(spec.fields),
                submit_button=spec.submit_button,
                error_code=dec_tgt.rule_id or st,
                tier=dec_tgt.tier.value,
                rule_id=dec_tgt.rule_id,
                danger_category=dec_tgt.danger_category,
                countdown_ms=dec_tgt.countdown_ms,
                reason=f"fill_form pre-audit blocked field[{idx_f}] ({fld.target!r}) before modifying any field: {dec_tgt.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        if not isinstance(fld.value, bool):
            dec_val = gatekeeper.evaluate(
                action=TypeTextAction(text=str(fld.value)),
                foreground=fg,
                target_text=fld.target,
                session_id=session_id,
                screen_uia=els0,
            )
            if dec_val.verdict != GateVerdict.ALLOW:
                st = "confirmation_required" if dec_val.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
                return FillFormOutcome(
                    ok=False,
                    status=st,
                    total_fields=len(spec.fields),
                    submit_button=spec.submit_button,
                    error_code=dec_val.rule_id or st,
                    tier=dec_val.tier.value,
                    rule_id=dec_val.rule_id,
                    danger_category=dec_val.danger_category,
                    countdown_ms=dec_val.countdown_ms,
                    reason=f"fill_form pre-audit blocked value for field[{idx_f}] ({fld.target!r}) before modifying any field: {dec_val.reason}",
                    elapsed_ms=_ms(),
                    last_uia=uia0,
                )

    if spec.submit_button:
        dec_sub = gatekeeper.evaluate(
            action=ClickAction(x=500, y=500, button="left", clicks=1),
            foreground=fg,
            matched_uia=UiaElementInfo(
                name=spec.submit_button,
                control_type="Button",
                automation_id="",
                bbox_norm=(480, 480, 520, 520),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            ),
            target_text=spec.submit_button,
            session_id=session_id,
            screen_uia=els0,
        )
        if dec_sub.verdict != GateVerdict.ALLOW:
            st = "confirmation_required" if dec_sub.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
            return FillFormOutcome(
                ok=False,
                status=st,
                total_fields=len(spec.fields),
                submit_button=spec.submit_button,
                error_code=dec_sub.rule_id or st,
                tier=dec_sub.tier.value,
                rule_id=dec_sub.rule_id,
                danger_category=dec_sub.danger_category,
                countdown_ms=dec_sub.countdown_ms,
                reason=f"fill_form pre-audit blocked submit_button {spec.submit_button!r} before modifying any field: {dec_sub.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    if not is_live:
        dry_results = [
            {
                "target": f.target,
                "resolved_type": _infer_field_type(f, els0),
                "ok": True,
                "status": "dry_run",
            }
            for f in spec.fields
        ]
        return FillFormOutcome(
            ok=True,
            status="dry_run",
            filled_count=len(spec.fields),
            total_fields=len(spec.fields),
            submitted=bool(spec.submit_button),
            submit_button=spec.submit_button,
            field_results=dry_results,
            reason=f"[dry-run] fill_form ({len(spec.fields)} fields" + (f", submit={spec.submit_button!r})" if spec.submit_button else ")"),
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    # 2. Execute each field sequentially with E-Stop check before EVERY field!
    field_results: list[dict[str, Any]] = []
    filled_count = 0
    already_set_count = 0
    failed_count = 0
    last_uia = uia0

    for fld in spec.fields:
        if is_emergency_stopped():
            return FillFormOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                filled_count=filled_count,
                already_set_count=already_set_count,
                failed_count=failed_count,
                total_fields=len(spec.fields),
                submit_button=spec.submit_button,
                field_results=field_results,
                error_code="emergency_stop_active",
                reason="Aborted fill_form: EMERGENCY_STOP triggered mid-form",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=last_uia,
            )

        cur_els = last_uia.elements if last_uia is not None else []
        ftype = _infer_field_type(fld, cur_els)
        f_ok = False
        f_status = "failed"
        f_reason = ""
        f_blocked_es = False

        if ftype == "toggle":
            try:
                desired = _normalize_toggle_state(fld.value)
            except ValueError as exc:
                f_reason = str(exc)
                desired = ""
            if desired:
                tog_out = await execute_set_toggle(
                    SetToggleSpec(
                        target=fld.target,
                        state=desired,
                        match_mode=fld.match_mode,
                        index=fld.index,
                        timeout_ms=spec.timeout_ms,
                    ),
                    ipc=ipc,
                    gatekeeper=gatekeeper,
                    session_id=session_id,
                    is_live=True,
                    is_emergency_stopped=is_emergency_stopped,
                )
                if tog_out.last_uia is not None:
                    last_uia = tog_out.last_uia
                f_ok = tog_out.ok
                f_status = tog_out.status
                f_reason = tog_out.reason
                f_blocked_es = tog_out.blocked_by_emergency_stop
                if f_ok and tog_out.status == "already_in_state":
                    already_set_count += 1

        elif ftype == "select":
            sel_out = await execute_select_option(
                SelectOptionSpec(
                    target=fld.target,
                    option=str(fld.value),
                    match_mode=fld.match_mode,
                    index=fld.index,
                    timeout_ms=spec.timeout_ms,
                ),
                ipc=ipc,
                gatekeeper=gatekeeper,
                session_id=session_id,
                is_live=True,
                is_emergency_stopped=is_emergency_stopped,
            )
            if sel_out.last_uia is not None:
                last_uia = sel_out.last_uia
            f_ok = sel_out.ok
            f_status = sel_out.status
            f_reason = sel_out.reason
            f_blocked_es = sel_out.blocked_by_emergency_stop
            if f_ok and sel_out.status == "already_selected":
                already_set_count += 1

        elif ftype == "slider":
            sl_out = await execute_set_slider(
                SetSliderSpec(
                    target=fld.target,
                    value=float(fld.value),
                    match_mode=fld.match_mode,
                    index=fld.index,
                ),
                ipc=ipc,
                gatekeeper=gatekeeper,
                session_id=session_id,
                is_live=True,
                is_emergency_stopped=is_emergency_stopped,
            )
            if sl_out.last_uia is not None:
                last_uia = sl_out.last_uia
            f_ok = sl_out.ok
            f_status = sl_out.status
            f_reason = sl_out.reason
            f_blocked_es = sl_out.blocked_by_emergency_stop
            if f_ok and sl_out.status == "already_at_value":
                already_set_count += 1

        else:  # "text"
            tspec = TypeIntoSpec(
                target=fld.target,
                text=str(fld.value),
                source=spec.source,
                match_mode=fld.match_mode,
                index=fld.index,
                clear_first=fld.clear_first,
                submit=False,
                timeout_ms=spec.timeout_ms,
            )
            gt = await resolve_type_into_target(
                tspec,
                ipc=ipc,
                is_emergency_stopped=is_emergency_stopped,
                ocr_fn=ocr_fn,
            )
            if gt.last_uia is not None:
                last_uia = gt.last_uia
            if gt.blocked_by_emergency_stop:
                f_blocked_es = True
                f_status = "blocked_by_emergency_stop"
                f_reason = gt.reason
            elif not gt.matched:
                f_status = "target_not_found"
                f_reason = gt.reason
            else:
                clk = ClickAction(x=gt.center_norm[0], y=gt.center_norm[1], button="left", clicks=1)
                r1 = await ipc.execute_action(clk)
                if r1.blocked_by_emergency_stop or not r1.ok:
                    f_blocked_es = bool(r1.blocked_by_emergency_stop)
                    f_status = "blocked_by_emergency_stop" if f_blocked_es else "click_failed"
                    f_reason = r1.message
                else:
                    await asyncio.sleep(0.06)
                    if fld.clear_first:
                        # Works on BOTH modern multiline inputs (Ctrl+A) and classic Win32 Edit (End+Shift+Home)!
                        await ipc.execute_action(HotkeyAction(keys=["ctrl", "a"]))
                        await asyncio.sleep(0.02)
                        await ipc.execute_action(HotkeyAction(keys=["backspace"]))
                        await asyncio.sleep(0.02)
                        await ipc.execute_action(HotkeyAction(keys=["end"]))
                        await asyncio.sleep(0.015)
                        await ipc.execute_action(HotkeyAction(keys=["shift", "home"]))
                        await asyncio.sleep(0.015)
                        await ipc.execute_action(HotkeyAction(keys=["backspace"]))
                        await asyncio.sleep(0.02)
                    r2 = await ipc.execute_action(TypeTextAction(text=str(fld.value)))
                    if r2.blocked_by_emergency_stop or not r2.ok:
                        f_blocked_es = bool(r2.blocked_by_emergency_stop)
                        f_status = "blocked_by_emergency_stop" if f_blocked_es else "type_failed"
                        f_reason = r2.message
                    else:
                        f_ok = True
                        f_status = "typed"
                        f_reason = f"Typed into {gt.name or fld.target!r}"

        field_results.append(
            {
                "target": fld.target,
                "resolved_type": ftype,
                "ok": f_ok,
                "status": f_status,
                "detail": f_reason,
            }
        )
        if f_blocked_es:
            return FillFormOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                filled_count=filled_count,
                already_set_count=already_set_count,
                failed_count=failed_count + 1,
                total_fields=len(spec.fields),
                submit_button=spec.submit_button,
                field_results=field_results,
                error_code="emergency_stop_active",
                reason=f_reason or "Aborted fill_form by EMERGENCY_STOP",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=last_uia,
            )
        if f_ok:
            filled_count += 1
        else:
            failed_count += 1
            if spec.stop_on_error:
                return FillFormOutcome(
                    ok=False,
                    status="field_failed",
                    filled_count=filled_count,
                    already_set_count=already_set_count,
                    failed_count=failed_count,
                    total_fields=len(spec.fields),
                    submit_button=spec.submit_button,
                    field_results=field_results,
                    error_code="fill_form_field_failed",
                    reason=f"fill_form failed on field {fld.target!r}: {f_reason}",
                    elapsed_ms=_ms(),
                    last_uia=last_uia,
                )

    # 3. Optional submit button click (only when all fields succeeded!)
    submitted = False
    if spec.submit_button and failed_count == 0:
        if is_emergency_stopped():
            return FillFormOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                filled_count=filled_count,
                already_set_count=already_set_count,
                failed_count=failed_count,
                total_fields=len(spec.fields),
                submit_button=spec.submit_button,
                field_results=field_results,
                error_code="emergency_stop_active",
                reason="Aborted fill_form submit: EMERGENCY_STOP active",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=last_uia,
            )
        cspec = ClickTextSpec(
            text=spec.submit_button,
            source=spec.source,
            match_mode=spec.submit_match_mode,
            timeout_ms=spec.timeout_ms,
        )
        gt_sub = await resolve_click_text_target(
            cspec, ipc=ipc, is_emergency_stopped=is_emergency_stopped, ocr_fn=ocr_fn, max_uia=120
        )
        if gt_sub.last_uia is not None:
            last_uia = gt_sub.last_uia
        if gt_sub.blocked_by_emergency_stop or not gt_sub.matched:
            return FillFormOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if gt_sub.blocked_by_emergency_stop else "submit_failed",
                filled_count=filled_count,
                already_set_count=already_set_count,
                failed_count=failed_count,
                total_fields=len(spec.fields),
                submitted=False,
                submit_button=spec.submit_button,
                field_results=field_results,
                error_code="emergency_stop_active" if gt_sub.blocked_by_emergency_stop else "fill_form_submit_not_found",
                reason=f"fill_form submit_button {spec.submit_button!r} failed: {gt_sub.reason}",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=bool(gt_sub.blocked_by_emergency_stop),
                last_uia=last_uia,
            )
        sub_clk = ClickAction(x=gt_sub.center_norm[0], y=gt_sub.center_norm[1], button="left", clicks=1)
        r_sub = await ipc.execute_action(sub_clk)
        if r_sub.blocked_by_emergency_stop or not r_sub.ok:
            return FillFormOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if r_sub.blocked_by_emergency_stop else "submit_failed",
                filled_count=filled_count,
                already_set_count=already_set_count,
                failed_count=failed_count,
                total_fields=len(spec.fields),
                submitted=False,
                submit_button=spec.submit_button,
                field_results=field_results,
                error_code="emergency_stop_active" if r_sub.blocked_by_emergency_stop else "fill_form_submit_failed",
                reason=r_sub.message or "Submit click failed",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=bool(r_sub.blocked_by_emergency_stop),
                last_uia=last_uia,
            )
        submitted = True

    elapsed = _ms()
    ok_all = failed_count == 0
    return FillFormOutcome(
        ok=ok_all,
        status="filled" if ok_all else "partial_failure",
        filled_count=filled_count,
        already_set_count=already_set_count,
        failed_count=failed_count,
        total_fields=len(spec.fields),
        submitted=submitted,
        submit_button=spec.submit_button,
        field_results=field_results,
        reason=(
            f"fill_form completed {filled_count}/{len(spec.fields)} fields"
            + (f" (submitted via {spec.submit_button!r})" if submitted else "")
            + f" in {elapsed:.1f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=last_uia,
    )

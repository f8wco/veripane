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
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, UiaElementInfo
from veripane_brain.text_grounding import VALID_MATCH_MODES

_VALID_TOGGLE_EXPECT = frozenset({"on", "off", "indeterminate"})
_VALID_EXPAND_EXPECT = frozenset({"collapsed", "expanded", "partially_expanded", "leaf"})


@dataclass(frozen=True)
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


@dataclass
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


def parse_read_control_state_spec(raw: dict[str, Any], *, index: int = 0) -> ReadControlStateSpec:
    """Strictly validates a `read_control_state` action dict before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {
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
    }
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    def _str_field(name: str) -> str:
        v = raw.get(name, "")
        if v is None:
            return ""
        if not isinstance(v, str):
            raise ValueError(f"Validation failed at '{prefix}.{name}': string required")
        return v.strip()

    target = _str_field("target")
    control_type = _str_field("control_type")
    automation_id = _str_field("automation_id")
    if not target and not control_type and not automation_id:
        raise ValueError(
            f"Validation failed at '{prefix}': specify at least one of 'target', 'control_type', or 'automation_id'"
        )

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
        )

    idx_val = raw.get("index", 0)
    if not isinstance(idx_val, int) or isinstance(idx_val, bool) or idx_val < 0 or idx_val > 50:
        raise ValueError(f"Validation failed at '{prefix}.index': integer in [0, 50] required")

    req_match = raw.get("require_match", True)
    if not isinstance(req_match, bool):
        raise ValueError(f"Validation failed at '{prefix}.require_match': boolean required")

    def _opt_bool(name: str) -> bool | None:
        v = raw.get(name)
        if v is None:
            return None
        if not isinstance(v, bool):
            raise ValueError(f"Validation failed at '{prefix}.{name}': boolean required")
        return v

    def _opt_num(name: str) -> float | None:
        v = raw.get(name)
        if v is None:
            return None
        if not isinstance(v, (int, float)) or isinstance(v, bool):
            raise ValueError(f"Validation failed at '{prefix}.{name}': number required")
        return float(v)

    exp_toggle = raw.get("expect_toggle")
    if exp_toggle is not None:
        if not isinstance(exp_toggle, str) or exp_toggle.strip().lower() not in _VALID_TOGGLE_EXPECT:
            raise ValueError(
                f"Validation failed at '{prefix}.expect_toggle': must be one of {sorted(_VALID_TOGGLE_EXPECT)}"
            )
        exp_toggle = exp_toggle.strip().lower()

    exp_expand = raw.get("expect_expand_state")
    if exp_expand is not None:
        if not isinstance(exp_expand, str) or exp_expand.strip().lower() not in _VALID_EXPAND_EXPECT:
            raise ValueError(
                f"Validation failed at '{prefix}.expect_expand_state': must be one of {sorted(_VALID_EXPAND_EXPECT)}"
            )
        exp_expand = exp_expand.strip().lower()

    exp_val_contains = raw.get("expect_value_contains")
    if exp_val_contains is not None:
        if not isinstance(exp_val_contains, str):
            raise ValueError(f"Validation failed at '{prefix}.expect_value_contains': string required")

    exp_rmin = _opt_num("expect_range_min")
    exp_rmax = _opt_num("expect_range_max")
    if exp_rmin is not None and exp_rmax is not None and exp_rmin > exp_rmax:
        raise ValueError(f"Validation failed at '{prefix}': expect_range_min cannot exceed expect_range_max")

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return ReadControlStateSpec(
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        require_match=req_match,
        expect_enabled=_opt_bool("expect_enabled"),
        expect_toggle=exp_toggle,
        expect_selected=_opt_bool("expect_selected"),
        expect_expand_state=exp_expand,
        expect_value_contains=exp_val_contains,
        expect_range_min=exp_rmin,
        expect_range_max=exp_rmax,
        compiled_regex=compiled_rx,
    )


def _match_snapshot_elements(
    elements: list[UiaElementInfo],
    spec: ReadControlStateSpec,
) -> dict[str, Any] | None:
    """Fallback control-state extraction from cached `UiaSnapshotEvent.elements`."""

    def _m(cand: str, needle: str) -> bool:
        if not needle:
            return True
        c = (cand or "").strip()
        if not c:
            return False
        if spec.match_mode == "regex":
            return bool(spec.compiled_regex is not None and spec.compiled_regex.search(c))
        if spec.match_mode == "exact":
            return c.lower() == needle.lower()
        return needle.lower() in c.lower()

    ct_low = spec.control_type.lower()
    matched: list[UiaElementInfo] = []
    for el in elements:
        if ct_low and (el.control_type or "").lower() != ct_low:
            continue
        if spec.automation_id and not _m(el.automation_id or "", spec.automation_id):
            continue
        if spec.target and not (_m(el.name or "", spec.target) or _m(el.automation_id or "", spec.target)):
            continue
        matched.append(el)

    if not matched or spec.index >= len(matched):
        return None

    el = matched[spec.index]
    x1, y1, x2, y2 = el.bbox_norm
    is_pwd = (el.control_type or "").lower() == "passwordbox"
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

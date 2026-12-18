"""26th Zero-Coordinate Semantic Primitive: `invoke_control` (Zero-Cursor-Hijack Native COM UIA Invoke).

Invokes any Windows UIA Button, MenuItem, Hyperlink, CheckBox, RadioButton, TabItem, or ListItem
directly through Windows `IUIAutomationInvokePattern` (`10000`) — with optional fallback to
`TogglePattern` (`10015`), `SelectionItemPattern` (`10010`), or `ExpandCollapsePattern` (`10005`) —
WITHOUT moving the physical mouse cursor (`cursor_moved == False`) and WITHOUT needing screenshots!

Why this matters:
- Works cleanly even when the human user's mouse cursor is parked elsewhere (zero cursor-hijack!).
- Instant single-IPC invocation (~20–60 ms) on Calculator, Notepad, WinUI 3, Settings, dialogs,
  Ribbon toolbars, and Electron/Chromium buttons.
- Optional `fallback_click=True` gracefully degrades to physical `click` if a custom-drawn control
  doesn't expose any COM invocation pattern.

Safety invariants (NEVER bypassed):
1. Immediate `EMERGENCY_STOP` check BEFORE locating AND inside the pre-invoke hook!
2. Pre-audit via `PreActionGatekeeper` on foreground window + requested `target` / `automation_id`
   (Tier-1 One-Time Auth, Tier-2 5-danger confirmation, Tier-3 password/UAC/bank hard deny).
3. Mandatory POST-MATCH Gatekeeper re-audit on the REAL matched control's `name` + `automation_id`
   + `control_type` BEFORE `Invoke()` / `Toggle()` / `Select()` fires — so passing only
   `automation_id="btnPay"` can NEVER smuggle past a `"确认付款"` / `"永久删除"` confirmation gate!
4. Disabled controls are refused cleanly (`control_disabled`) with zero invocations.
5. Dry-Run previews matched control & pattern with zero invocations.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.gatekeeper import GateDecision, GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, ScrollAction, TypeTextAction, UiaElementInfo
from veripane_brain.text_grounding import VALID_MATCH_MODES


@dataclass(frozen=True)
class InvokeControlSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    allow_pattern_fallback: bool = True
    fallback_click: bool = False
    post_delay_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class InvokeControlOutcome:
    ok: bool
    status: str  # "invoked" | "invoked_via_click" | "dry_run" | "not_found" | "control_disabled" | "pattern_unsupported" | "invoke_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = ""
    pattern_used: str = ""
    matched_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    cursor_moved: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "pattern_used": self.pattern_used,
            "matched_name": self.matched_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "cursor_moved": self.cursor_moved,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_invoke_control_spec(raw: dict[str, Any], *, index: int = 0) -> InvokeControlSpec:
    """Strictly validates an `invoke_control` action dict before batch step 1 executes."""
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
        "allow_pattern_fallback",
        "fallback_click",
        "post_delay_ms",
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

    allow_fb = raw.get("allow_pattern_fallback", True)
    if not isinstance(allow_fb, bool):
        raise ValueError(f"Validation failed at '{prefix}.allow_pattern_fallback': boolean required")

    fb_click = raw.get("fallback_click", False)
    if not isinstance(fb_click, bool):
        raise ValueError(f"Validation failed at '{prefix}.fallback_click': boolean required")

    post_delay = raw.get("post_delay_ms", 0)
    if not isinstance(post_delay, int) or isinstance(post_delay, bool) or post_delay < 0 or post_delay > 5000:
        raise ValueError(f"Validation failed at '{prefix}.post_delay_ms': integer in [0, 5000] required")

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return InvokeControlSpec(
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        allow_pattern_fallback=allow_fb,
        fallback_click=fb_click,
        post_delay_ms=int(post_delay),
        compiled_regex=compiled_rx,
    )


def _default_native_invoke(
    hwnd: int,
    monitor: Any,
    spec: InvokeControlSpec,
    *,
    dry_run: bool,
    pre_invoke_check: Callable[[dict[str, Any]], tuple[bool, str]],
) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import invoke_com_uia_control

        return invoke_com_uia_control(
            hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            allow_pattern_fallback=spec.allow_pattern_fallback,
            dry_run=dry_run,
            pre_invoke_check=pre_invoke_check,
        )
    except Exception:
        return None


def _decision_to_outcome(
    dec: GateDecision,
    *,
    elapsed_ms: float,
    last_uia: Any = None,
    meta: dict[str, Any] | None = None,
) -> InvokeControlOutcome:
    is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
    m = meta or {}
    return InvokeControlOutcome(
        ok=False,
        status="confirmation_required" if is_confirm else "denied",
        method="com_uia_pattern",
        pattern_used=str(m.get("pattern_used") or ""),
        matched_name=str(m.get("matched_name") or ""),
        control_type=str(m.get("control_type") or ""),
        automation_id=str(m.get("automation_id") or ""),
        bbox_norm=list(m.get("bbox_norm") or [0, 0, 0, 0]),
        cursor_moved=False,
        error_code="confirmation_required" if is_confirm else "denied",
        tier=dec.tier.value,
        rule_id=dec.rule_id,
        danger_category=dec.danger_category,
        reason=dec.reason,
        elapsed_ms=elapsed_ms,
        last_uia=last_uia,
    )


async def execute_invoke_control(
    spec: InvokeControlSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_invoke_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> InvokeControlOutcome:
    """Executes `invoke_control` with zero-cursor-movement COM UIA patterns and full Gatekeeper audit."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return InvokeControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP before invoke_control.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=80)
    fg = uia.foreground if uia is not None else None
    mon = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Pre-audit on foreground window + requested selector label (blocks Tier-3 / Tier-2 / missing auth!)
    pre_label = " ".join(p for p in (spec.target, spec.automation_id) if p).strip()
    pre_dec = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        screen_uia=uia.elements if uia is not None else None,
        target_text=pre_label,
        session_id=session_id,
    )
    if pre_dec.verdict != GateVerdict.ALLOW:
        return _decision_to_outcome(pre_dec, elapsed_ms=_ms(), last_uia=uia)

    # 2. Mandatory post-match safety callback invoked inside COM UIA right BEFORE Invoke()/Toggle()/Select()!
    blocked_decision: dict[str, Any] = {}

    def _post_match_audit(meta: dict[str, Any]) -> tuple[bool, str]:
        if is_emergency_stopped():
            blocked_decision["estop"] = True
            return (False, "Blocked by EMERGENCY_STOP right before COM UIA invocation.")
        matched_name = str(meta.get("matched_name") or "")
        matched_aid = str(meta.get("automation_id") or "")
        matched_ct = str(meta.get("control_type") or "")
        bbox = list(meta.get("bbox_norm") or [0, 0, 0, 0])
        cx, cy = (500, 500)
        if len(bbox) == 4 and bbox[2] > bbox[0] and bbox[3] > bbox[1]:
            cx = max(0, min(1000, (int(bbox[0]) + int(bbox[2])) // 2))
            cy = max(0, min(1000, (int(bbox[1]) + int(bbox[3])) // 2))
        real_label = " ".join(p for p in (matched_name, matched_aid) if p).strip()
        synth_el = UiaElementInfo(
            name=matched_name,
            control_type=matched_ct or "Button",
            automation_id=matched_aid,
            bbox_norm=(bbox[0], bbox[1], bbox[2], bbox[3]) if len(bbox) == 4 else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(meta.get("is_enabled", True)),
        )
        post_dec = gatekeeper.evaluate(
            action=ClickAction(x=cx, y=cy),
            foreground=fg,
            matched_uia=synth_el,
            screen_uia=uia.elements if uia is not None else None,
            target_text=real_label,
            session_id=session_id,
        )
        if post_dec.verdict != GateVerdict.ALLOW:
            blocked_decision["decision"] = post_dec
            blocked_decision["meta"] = meta
            return (False, post_dec.reason)
        return (True, "")

    hwnd = int(fg.hwnd) if fg is not None and int(fg.hwnd) > 0 else 0
    invoker = native_invoke_fn or _default_native_invoke
    native_res = await asyncio.to_thread(
        invoker,
        hwnd,
        mon,
        spec,
        dry_run=not is_live,
        pre_invoke_check=_post_match_audit,
    )

    if blocked_decision.get("estop"):
        return InvokeControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP right before COM UIA invocation.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
            last_uia=uia,
        )
    if "decision" in blocked_decision:
        return _decision_to_outcome(
            blocked_decision["decision"],
            elapsed_ms=_ms(),
            last_uia=uia,
            meta=blocked_decision.get("meta"),
        )

    if native_res is None:
        return InvokeControlOutcome(
            ok=False,
            status="not_found",
            method="com_uia_pattern",
            error_code="control_not_found",
            reason=f"No UIA control matched target={spec.target!r}, control_type={spec.control_type!r}, automation_id={spec.automation_id!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    st = str(native_res.get("status") or "")
    matched_name = str(native_res.get("matched_name") or "")
    ct_name = str(native_res.get("control_type") or "")
    aid = str(native_res.get("automation_id") or "")
    bbox = list(native_res.get("bbox_norm") or [0, 0, 0, 0])
    pat = str(native_res.get("pattern_used") or "")

    # Optional physical click fallback ONLY when caller explicitly sets `fallback_click=True`
    if st == "pattern_unsupported" and spec.fallback_click and len(bbox) == 4 and bbox[2] > bbox[0] and bbox[3] > bbox[1]:
        cx = max(0, min(1000, (int(bbox[0]) + int(bbox[2])) // 2))
        cy = max(0, min(1000, (int(bbox[1]) + int(bbox[3])) // 2))
        ok_aud, why_aud = _post_match_audit(native_res)
        if not ok_aud:
            if blocked_decision.get("estop"):
                return InvokeControlOutcome(
                    ok=False,
                    status="blocked_by_emergency_stop",
                    error_code="emergency_stop_active",
                    reason=why_aud,
                    elapsed_ms=_ms(),
                    blocked_by_emergency_stop=True,
                    last_uia=uia,
                )
            if "decision" in blocked_decision:
                return _decision_to_outcome(
                    blocked_decision["decision"],
                    elapsed_ms=_ms(),
                    last_uia=uia,
                    meta=native_res,
                )
        if not is_live:
            return InvokeControlOutcome(
                ok=True,
                status="dry_run",
                method="fallback_click",
                pattern_used="None",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                cursor_moved=False,
                reason=f"[DRY-RUN] Would fallback-click {matched_name or aid!r} ({ct_name}) at ({cx}, {cy}).",
                elapsed_ms=_ms(),
                last_uia=uia,
            )
        click_res = await ipc.execute_action(ClickAction(x=cx, y=cy, button="left", clicks=1))
        if getattr(click_res, "blocked_by_emergency_stop", False):
            return InvokeControlOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                method="fallback_click",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                cursor_moved=True,
                error_code="emergency_stop_active",
                reason="Blocked by EMERGENCY_STOP during fallback_click.",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=uia,
            )
        if not getattr(click_res, "ok", False):
            return InvokeControlOutcome(
                ok=False,
                status="invoke_failed",
                method="fallback_click",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                cursor_moved=True,
                error_code="fallback_click_failed",
                reason=str(getattr(click_res, "message", "Fallback click failed")),
                elapsed_ms=_ms(),
                last_uia=uia,
            )
        if spec.post_delay_ms > 0:
            await asyncio.sleep(spec.post_delay_ms / 1000.0)
        return InvokeControlOutcome(
            ok=True,
            status="invoked_via_click",
            method="fallback_click",
            pattern_used="SendInput",
            matched_name=matched_name,
            control_type=ct_name,
            automation_id=aid,
            bbox_norm=bbox,
            cursor_moved=True,
            reason=f"Control {matched_name or aid!r} lacked InvokePattern; clicked at ({cx}, {cy}).",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    ok_native = bool(native_res.get("ok"))
    if ok_native and is_live and spec.post_delay_ms > 0:
        await asyncio.sleep(spec.post_delay_ms / 1000.0)

    return InvokeControlOutcome(
        ok=ok_native,
        status=st or ("invoked" if ok_native else "invoke_failed"),
        method=str(native_res.get("method") or "com_uia_pattern"),
        pattern_used=pat,
        matched_name=matched_name,
        control_type=ct_name,
        automation_id=aid,
        bbox_norm=bbox,
        cursor_moved=bool(native_res.get("cursor_moved", False)),
        error_code="" if ok_native else (st or "invoke_failed"),
        reason=str(native_res.get("reason") or ""),
        elapsed_ms=_ms(),
        last_uia=uia,
    )


# ---------------------------------------------------------------------------
# 28th Zero-Coordinate Primitive: `focus_control` (Zero-Cursor COM UIA SetFocus)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FocusControlSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    verify_focus: bool = True
    fallback_click: bool = False
    post_delay_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class FocusControlOutcome:
    ok: bool
    status: str  # "focused" | "already_focused" | "focused_via_click" | "dry_run" | "not_found" | "control_disabled" | "not_focusable" | "focus_not_verified" | "focus_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = ""
    matched_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    before_focused: bool = False
    after_focused: bool = False
    changed: bool = False
    cursor_moved: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "matched_name": self.matched_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "before_focused": self.before_focused,
            "after_focused": self.after_focused,
            "changed": self.changed,
            "cursor_moved": self.cursor_moved,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_focus_control_spec(raw: dict[str, Any], *, index: int = 0) -> FocusControlSpec:
    """Strictly validates a `focus_control` action dict before batch step 1 executes."""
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
        "verify_focus",
        "fallback_click",
        "post_delay_ms",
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

    ver_f = raw.get("verify_focus", True)
    if not isinstance(ver_f, bool):
        raise ValueError(f"Validation failed at '{prefix}.verify_focus': boolean required")

    fb_click = raw.get("fallback_click", False)
    if not isinstance(fb_click, bool):
        raise ValueError(f"Validation failed at '{prefix}.fallback_click': boolean required")

    post_delay = raw.get("post_delay_ms", 0)
    if not isinstance(post_delay, int) or isinstance(post_delay, bool) or post_delay < 0 or post_delay > 5000:
        raise ValueError(f"Validation failed at '{prefix}.post_delay_ms': integer in [0, 5000] required")

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return FocusControlSpec(
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        verify_focus=ver_f,
        fallback_click=fb_click,
        post_delay_ms=int(post_delay),
        compiled_regex=compiled_rx,
    )


def _default_native_focus(
    hwnd: int,
    monitor: Any,
    spec: FocusControlSpec,
    *,
    dry_run: bool,
    pre_focus_check: Callable[[dict[str, Any]], tuple[bool, str]],
) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import focus_com_uia_control

        return focus_com_uia_control(
            hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            dry_run=dry_run,
            pre_focus_check=pre_focus_check,
        )
    except Exception:
        return None


def _focus_decision_to_outcome(
    dec: GateDecision,
    *,
    elapsed_ms: float,
    last_uia: Any = None,
    meta: dict[str, Any] | None = None,
) -> FocusControlOutcome:
    is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
    m = meta or {}
    return FocusControlOutcome(
        ok=False,
        status="confirmation_required" if is_confirm else "denied",
        method="com_uia_set_focus",
        matched_name=str(m.get("matched_name") or ""),
        control_type=str(m.get("control_type") or ""),
        automation_id=str(m.get("automation_id") or ""),
        bbox_norm=list(m.get("bbox_norm") or [0, 0, 0, 0]),
        cursor_moved=False,
        error_code="confirmation_required" if is_confirm else "denied",
        tier=dec.tier.value,
        rule_id=dec.rule_id,
        danger_category=dec.danger_category,
        reason=dec.reason,
        elapsed_ms=elapsed_ms,
        last_uia=last_uia,
    )


async def execute_focus_control(
    spec: FocusControlSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_focus_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> FocusControlOutcome:
    """Moves keyboard focus to a UIA control via `SetFocus()` with zero cursor movement and full Gatekeeper audit."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return FocusControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP before focus_control.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    # Hard Tier-3 block on explicitly targeting PasswordBox!
    if spec.control_type.lower() == "passwordbox":
        return FocusControlOutcome(
            ok=False,
            status="denied",
            method="com_uia_set_focus",
            control_type="PasswordBox",
            error_code="tier3_password_control_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_box",
            reason="Tier-3 hard deny: focus_control never focuses PasswordBox controls.",
            elapsed_ms=_ms(),
        )

    uia = await ipc.request_uia(max_elements=80)
    fg = uia.foreground if uia is not None else None
    mon = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    pre_label = " ".join(p for p in (spec.target, spec.automation_id) if p).strip()
    pre_dec = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        screen_uia=uia.elements if uia is not None else None,
        target_text=pre_label,
        session_id=session_id,
    )
    if pre_dec.verdict != GateVerdict.ALLOW:
        return _focus_decision_to_outcome(pre_dec, elapsed_ms=_ms(), last_uia=uia)

    blocked_decision: dict[str, Any] = {}

    def _post_match_audit(meta: dict[str, Any]) -> tuple[bool, str]:
        if is_emergency_stopped():
            blocked_decision["estop"] = True
            return (False, "Blocked by EMERGENCY_STOP right before COM UIA SetFocus().")
        matched_name = str(meta.get("matched_name") or "")
        matched_aid = str(meta.get("automation_id") or "")
        matched_ct = str(meta.get("control_type") or "")
        if matched_ct.lower() == "passwordbox":
            blocked_decision["pwd"] = meta
            return (False, "Tier-3 hard deny: matched control is a PasswordBox.")
        bbox = list(meta.get("bbox_norm") or [0, 0, 0, 0])
        cx, cy = (500, 500)
        if len(bbox) == 4 and bbox[2] > bbox[0] and bbox[3] > bbox[1]:
            cx = max(0, min(1000, (int(bbox[0]) + int(bbox[2])) // 2))
            cy = max(0, min(1000, (int(bbox[1]) + int(bbox[3])) // 2))
        real_label = " ".join(p for p in (matched_name, matched_aid) if p).strip()
        synth_el = UiaElementInfo(
            name=matched_name,
            control_type=matched_ct or "Edit",
            automation_id=matched_aid,
            bbox_norm=(bbox[0], bbox[1], bbox[2], bbox[3]) if len(bbox) == 4 else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(meta.get("is_enabled", True)),
        )
        post_dec = gatekeeper.evaluate(
            action=ClickAction(x=cx, y=cy),
            foreground=fg,
            matched_uia=synth_el,
            screen_uia=uia.elements if uia is not None else None,
            target_text=real_label,
            session_id=session_id,
        )
        if post_dec.verdict != GateVerdict.ALLOW:
            blocked_decision["decision"] = post_dec
            blocked_decision["meta"] = meta
            return (False, post_dec.reason)
        return (True, "")

    hwnd = int(fg.hwnd) if fg is not None and int(fg.hwnd) > 0 else 0
    focuser = native_focus_fn or _default_native_focus
    native_res = await asyncio.to_thread(
        focuser,
        hwnd,
        mon,
        spec,
        dry_run=not is_live,
        pre_focus_check=_post_match_audit,
    )

    if blocked_decision.get("estop"):
        return FocusControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP right before COM UIA SetFocus().",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
            last_uia=uia,
        )
    if "pwd" in blocked_decision:
        pm = blocked_decision["pwd"]
        return FocusControlOutcome(
            ok=False,
            status="denied",
            method="com_uia_set_focus",
            matched_name=str(pm.get("matched_name") or ""),
            control_type="PasswordBox",
            automation_id=str(pm.get("automation_id") or ""),
            error_code="tier3_password_control_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_box",
            reason="Tier-3 hard deny: matched control is a PasswordBox.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )
    if "decision" in blocked_decision:
        return _focus_decision_to_outcome(
            blocked_decision["decision"],
            elapsed_ms=_ms(),
            last_uia=uia,
            meta=blocked_decision.get("meta"),
        )

    if native_res is None:
        return FocusControlOutcome(
            ok=False,
            status="not_found",
            method="com_uia_set_focus",
            error_code="control_not_found",
            reason=f"No UIA control matched target={spec.target!r}, control_type={spec.control_type!r}, automation_id={spec.automation_id!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    st = str(native_res.get("status") or "")
    matched_name = str(native_res.get("matched_name") or "")
    ct_name = str(native_res.get("control_type") or "")
    aid = str(native_res.get("automation_id") or "")
    bbox = list(native_res.get("bbox_norm") or [0, 0, 0, 0])
    before_f = bool(native_res.get("before_focused", False))
    after_f = bool(native_res.get("after_focused", False))
    changed = bool(native_res.get("changed", False))

    need_fallback = (
        spec.fallback_click
        and (st in ("not_focusable", "focus_failed") or (st == "focused" and spec.verify_focus and not after_f))
        and len(bbox) == 4
        and bbox[2] > bbox[0]
        and bbox[3] > bbox[1]
    )
    if need_fallback:
        cx = max(0, min(1000, (int(bbox[0]) + int(bbox[2])) // 2))
        cy = max(0, min(1000, (int(bbox[1]) + int(bbox[3])) // 2))
        if not is_live:
            return FocusControlOutcome(
                ok=True,
                status="dry_run",
                method="fallback_click",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                before_focused=before_f,
                after_focused=after_f,
                changed=False,
                cursor_moved=False,
                reason=f"[DRY-RUN] Would fallback-click to focus {matched_name or aid!r} at ({cx}, {cy}).",
                elapsed_ms=_ms(),
                last_uia=uia,
            )
        click_res = await ipc.execute_action(ClickAction(x=cx, y=cy, button="left", clicks=1))
        if getattr(click_res, "blocked_by_emergency_stop", False):
            return FocusControlOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                method="fallback_click",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                cursor_moved=True,
                error_code="emergency_stop_active",
                reason="Blocked by EMERGENCY_STOP during focus_control fallback_click.",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=uia,
            )
        if not getattr(click_res, "ok", False):
            return FocusControlOutcome(
                ok=False,
                status="focus_failed",
                method="fallback_click",
                matched_name=matched_name,
                control_type=ct_name,
                automation_id=aid,
                bbox_norm=bbox,
                cursor_moved=True,
                error_code="fallback_click_failed",
                reason=str(getattr(click_res, "message", "Fallback click failed")),
                elapsed_ms=_ms(),
                last_uia=uia,
            )
        if spec.post_delay_ms > 0:
            await asyncio.sleep(spec.post_delay_ms / 1000.0)
        return FocusControlOutcome(
            ok=True,
            status="focused_via_click",
            method="fallback_click",
            matched_name=matched_name,
            control_type=ct_name,
            automation_id=aid,
            bbox_norm=bbox,
            before_focused=before_f,
            after_focused=True,
            changed=True,
            cursor_moved=True,
            reason=f"Focused {matched_name or aid!r} ({ct_name}) via fallback_click at ({cx}, {cy}).",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    if st == "focused" and is_live and spec.verify_focus and not after_f:
        return FocusControlOutcome(
            ok=False,
            status="focus_not_verified",
            method="com_uia_set_focus",
            matched_name=matched_name,
            control_type=ct_name,
            automation_id=aid,
            bbox_norm=bbox,
            before_focused=before_f,
            after_focused=False,
            changed=False,
            cursor_moved=False,
            error_code="focus_not_verified",
            reason=f"SetFocus() returned S_OK on {matched_name or aid!r} ({ct_name}) but CurrentHasKeyboardFocus remained False.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    ok_native = bool(native_res.get("ok"))
    if ok_native and is_live and spec.post_delay_ms > 0:
        await asyncio.sleep(spec.post_delay_ms / 1000.0)

    return FocusControlOutcome(
        ok=ok_native,
        status=st or ("focused" if ok_native else "focus_failed"),
        method=str(native_res.get("method") or "com_uia_set_focus"),
        matched_name=matched_name,
        control_type=ct_name,
        automation_id=aid,
        bbox_norm=bbox,
        before_focused=before_f,
        after_focused=after_f,
        changed=changed,
        cursor_moved=bool(native_res.get("cursor_moved", False)),
        error_code="" if ok_native else (st or "focus_failed"),
        reason=str(native_res.get("reason") or ""),
        elapsed_ms=_ms(),
        last_uia=uia,
    )


# ---------------------------------------------------------------------------
# 29th Zero-Coordinate Primitive: `set_value` (Zero-Cursor, Zero-Clipboard COM UIA ValuePattern)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SetValueSpec:
    value: str
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    verify_value: bool = True
    skip_if_unchanged: bool = True
    post_delay_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class SetValueOutcome:
    ok: bool
    status: str  # "set" | "already_at_value" | "dry_run" | "not_found" | "control_disabled" | "control_read_only" | "pattern_unsupported" | "value_mismatch" | "set_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = "com_uia_value_pattern"
    matched_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    before_value: str | None = None
    after_value: str | None = None
    changed: bool = False
    cursor_moved: bool = False
    clipboard_touched: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        def _safe(v: str | None) -> str | None:
            if v is None:
                return None
            return "[REDACTED]" if contains_sensitive_secret(v) else v

        return {
            "status": self.status,
            "method": self.method,
            "matched_name": self.matched_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "before_value": _safe(self.before_value),
            "after_value": _safe(self.after_value),
            "changed": self.changed,
            "cursor_moved": self.cursor_moved,
            "clipboard_touched": self.clipboard_touched,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_set_value_spec(raw: dict[str, Any], *, index: int = 0) -> SetValueSpec:
    """Strictly validates a `set_value` action dict before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {
        "kind",
        "value",
        "target",
        "control_type",
        "automation_id",
        "match_mode",
        "index",
        "verify_value",
        "skip_if_unchanged",
        "post_delay_ms",
    }
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    val = raw.get("value")
    if not isinstance(val, str):
        raise ValueError(f"Validation failed at '{prefix}.value': string required (empty string allowed to clear)")
    if len(val) > 8000:
        raise ValueError(f"Validation failed at '{prefix}.value': max length 8000 chars")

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

    ver_v = raw.get("verify_value", True)
    if not isinstance(ver_v, bool):
        raise ValueError(f"Validation failed at '{prefix}.verify_value': boolean required")

    skip_u = raw.get("skip_if_unchanged", True)
    if not isinstance(skip_u, bool):
        raise ValueError(f"Validation failed at '{prefix}.skip_if_unchanged': boolean required")

    post_delay = raw.get("post_delay_ms", 0)
    if not isinstance(post_delay, int) or isinstance(post_delay, bool) or post_delay < 0 or post_delay > 5000:
        raise ValueError(f"Validation failed at '{prefix}.post_delay_ms': integer in [0, 5000] required")

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return SetValueSpec(
        value=val,
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        verify_value=ver_v,
        skip_if_unchanged=skip_u,
        post_delay_ms=int(post_delay),
        compiled_regex=compiled_rx,
    )


def _default_native_set_value(
    hwnd: int,
    monitor: Any,
    spec: SetValueSpec,
    *,
    dry_run: bool,
    pre_set_check: Callable[[dict[str, Any]], tuple[bool, str]],
) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import set_com_uia_control_value

        return set_com_uia_control_value(
            hwnd,
            monitor,
            value=spec.value,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            skip_if_unchanged=spec.skip_if_unchanged,
            dry_run=dry_run,
            pre_set_check=pre_set_check,
        )
    except Exception:
        return None


def _set_val_decision_to_outcome(
    dec: GateDecision,
    *,
    elapsed_ms: float,
    last_uia: Any = None,
    meta: dict[str, Any] | None = None,
) -> SetValueOutcome:
    is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
    m = meta or {}
    return SetValueOutcome(
        ok=False,
        status="confirmation_required" if is_confirm else "denied",
        matched_name=str(m.get("matched_name") or ""),
        control_type=str(m.get("control_type") or ""),
        automation_id=str(m.get("automation_id") or ""),
        bbox_norm=list(m.get("bbox_norm") or [0, 0, 0, 0]),
        error_code="confirmation_required" if is_confirm else "denied",
        tier=dec.tier.value,
        rule_id=dec.rule_id,
        danger_category=dec.danger_category,
        reason=dec.reason,
        elapsed_ms=elapsed_ms,
        last_uia=last_uia,
    )


async def execute_set_value(
    spec: SetValueSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_set_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> SetValueOutcome:
    """Atomically writes a string to a UIA control via `ValuePattern.SetValue()` with zero cursor/clipboard side effects."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return SetValueOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP before set_value.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    if spec.control_type.lower() == "passwordbox":
        return SetValueOutcome(
            ok=False,
            status="denied",
            control_type="PasswordBox",
            error_code="tier3_password_control_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_box",
            reason="Tier-3 hard deny: set_value never writes to PasswordBox controls.",
            elapsed_ms=_ms(),
        )

    uia = await ipc.request_uia(max_elements=80)
    fg = uia.foreground if uia is not None else None
    mon = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Pre-audit foreground + selector AND written text payload via Gatekeeper!
    pre_label = " ".join(p for p in (spec.target, spec.automation_id) if p).strip()
    pre_dec = gatekeeper.evaluate(
        action=TypeTextAction(text=spec.value or " "),
        foreground=fg,
        screen_uia=uia.elements if uia is not None else None,
        target_text=pre_label,
        session_id=session_id,
    )
    if pre_dec.verdict != GateVerdict.ALLOW:
        return _set_val_decision_to_outcome(pre_dec, elapsed_ms=_ms(), last_uia=uia)

    blocked_decision: dict[str, Any] = {}

    def _post_match_audit(meta: dict[str, Any]) -> tuple[bool, str]:
        if is_emergency_stopped():
            blocked_decision["estop"] = True
            return (False, "Blocked by EMERGENCY_STOP right before ValuePattern.SetValue().")
        matched_name = str(meta.get("matched_name") or "")
        matched_aid = str(meta.get("automation_id") or "")
        matched_ct = str(meta.get("control_type") or "")
        if matched_ct.lower() == "passwordbox":
            blocked_decision["pwd"] = meta
            return (False, "Tier-3 hard deny: matched control is a PasswordBox.")
        bbox = list(meta.get("bbox_norm") or [0, 0, 0, 0])
        real_label = " ".join(p for p in (matched_name, matched_aid) if p).strip()
        synth_el = UiaElementInfo(
            name=matched_name,
            control_type=matched_ct or "Edit",
            automation_id=matched_aid,
            bbox_norm=(bbox[0], bbox[1], bbox[2], bbox[3]) if len(bbox) == 4 else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(meta.get("is_enabled", True)),
        )
        post_dec = gatekeeper.evaluate(
            action=TypeTextAction(text=spec.value or " "),
            foreground=fg,
            matched_uia=synth_el,
            screen_uia=uia.elements if uia is not None else None,
            target_text=real_label,
            session_id=session_id,
        )
        if post_dec.verdict != GateVerdict.ALLOW:
            blocked_decision["decision"] = post_dec
            blocked_decision["meta"] = meta
            return (False, post_dec.reason)
        return (True, "")

    hwnd = int(fg.hwnd) if fg is not None and int(fg.hwnd) > 0 else 0
    setter = native_set_fn or _default_native_set_value
    native_res = await asyncio.to_thread(
        setter,
        hwnd,
        mon,
        spec,
        dry_run=not is_live,
        pre_set_check=_post_match_audit,
    )

    if blocked_decision.get("estop"):
        return SetValueOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP right before ValuePattern.SetValue().",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
            last_uia=uia,
        )
    if "pwd" in blocked_decision:
        pm = blocked_decision["pwd"]
        return SetValueOutcome(
            ok=False,
            status="denied",
            matched_name=str(pm.get("matched_name") or ""),
            control_type="PasswordBox",
            automation_id=str(pm.get("automation_id") or ""),
            error_code="tier3_password_control_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id="tier3_password_box",
            reason="Tier-3 hard deny: matched control is a PasswordBox.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )
    if "decision" in blocked_decision:
        return _set_val_decision_to_outcome(
            blocked_decision["decision"],
            elapsed_ms=_ms(),
            last_uia=uia,
            meta=blocked_decision.get("meta"),
        )

    if native_res is None:
        return SetValueOutcome(
            ok=False,
            status="not_found",
            error_code="control_not_found",
            reason=f"No UIA control matched target={spec.target!r}, control_type={spec.control_type!r}, automation_id={spec.automation_id!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    st = str(native_res.get("status") or "")
    matched_name = str(native_res.get("matched_name") or "")
    ct_name = str(native_res.get("control_type") or "")
    aid = str(native_res.get("automation_id") or "")
    bbox = list(native_res.get("bbox_norm") or [0, 0, 0, 0])
    before_v = native_res.get("before_value")
    after_v = native_res.get("after_value")
    changed = bool(native_res.get("changed", False))

    if st == "set" and is_live and spec.verify_value and after_v is not None and after_v != spec.value:
        return SetValueOutcome(
            ok=False,
            status="value_mismatch",
            matched_name=matched_name,
            control_type=ct_name,
            automation_id=aid,
            bbox_norm=bbox,
            before_value=before_v,
            after_value=after_v,
            changed=True,
            cursor_moved=False,
            clipboard_touched=False,
            error_code="value_mismatch",
            reason=f"ValuePattern.SetValue() readback mismatch on {matched_name or aid!r}: expected {spec.value!r}, got {after_v!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    ok_native = bool(native_res.get("ok"))
    if ok_native and is_live and spec.post_delay_ms > 0:
        await asyncio.sleep(spec.post_delay_ms / 1000.0)

    return SetValueOutcome(
        ok=ok_native,
        status=st or ("set" if ok_native else "set_failed"),
        matched_name=matched_name,
        control_type=ct_name,
        automation_id=aid,
        bbox_norm=bbox,
        before_value=before_v,
        after_value=after_v,
        changed=changed,
        cursor_moved=False,
        clipboard_touched=False,
        error_code="" if ok_native else (st or "set_failed"),
        reason=str(native_res.get("reason") or ""),
        elapsed_ms=_ms(),
        last_uia=uia,
    )


# ---------------------------------------------------------------------------
# 30th Zero-Coordinate Primitive: `scroll_control` (Zero-Cursor COM UIA ScrollPattern & ScrollItemPattern)
# ---------------------------------------------------------------------------

VALID_SCROLL_CONTROL_DIRECTIONS = frozenset({"down", "up", "right", "left"})
VALID_SCROLL_CONTROL_AMOUNTS = frozenset({"small", "large"})


@dataclass(frozen=True)
class ScrollControlSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    scroll_into_view: bool = False
    vertical_percent: float | None = None
    horizontal_percent: float | None = None
    direction: str = ""  # "" | "down" | "up" | "right" | "left"
    amount: str = "large"  # "small" | "large"
    count: int = 1
    skip_if_unchanged: bool = True
    post_delay_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class ScrollControlOutcome:
    ok: bool
    status: str  # "scrolled" | "scrolled_into_view" | "already_at_position" | "already_in_view" | "dry_run" | "not_found" | "control_disabled" | "not_scrollable" | "pattern_unsupported" | "scroll_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = "com_uia_scroll_pattern"
    matched_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    before_vertical_percent: float | None = None
    after_vertical_percent: float | None = None
    before_horizontal_percent: float | None = None
    after_horizontal_percent: float | None = None
    before_offscreen: bool | None = None
    after_offscreen: bool | None = None
    vertically_scrollable: bool | None = None
    horizontally_scrollable: bool | None = None
    changed: bool = False
    cursor_moved: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "matched_name": self.matched_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "before_vertical_percent": self.before_vertical_percent,
            "after_vertical_percent": self.after_vertical_percent,
            "before_horizontal_percent": self.before_horizontal_percent,
            "after_horizontal_percent": self.after_horizontal_percent,
            "before_offscreen": self.before_offscreen,
            "after_offscreen": self.after_offscreen,
            "vertically_scrollable": self.vertically_scrollable,
            "horizontally_scrollable": self.horizontally_scrollable,
            "changed": self.changed,
            "cursor_moved": self.cursor_moved,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_scroll_control_spec(raw: dict[str, Any], *, index: int = 0) -> ScrollControlSpec:
    """Strictly validates a `scroll_control` action dict before batch step 1 executes."""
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
        "scroll_into_view",
        "vertical_percent",
        "horizontal_percent",
        "direction",
        "amount",
        "count",
        "skip_if_unchanged",
        "post_delay_ms",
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

    match_mode = raw.get("match_mode", "contains")
    if not isinstance(match_mode, str) or match_mode not in VALID_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
        )

    idx_val = raw.get("index", 0)
    if not isinstance(idx_val, int) or isinstance(idx_val, bool) or idx_val < 0 or idx_val > 50:
        raise ValueError(f"Validation failed at '{prefix}.index': integer in [0, 50] required")

    siv = raw.get("scroll_into_view", False)
    if not isinstance(siv, bool):
        raise ValueError(f"Validation failed at '{prefix}.scroll_into_view': boolean required")

    def _pct_field(name: str) -> float | None:
        v = raw.get(name, None)
        if v is None:
            return None
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError(f"Validation failed at '{prefix}.{name}': number in [0, 100] required")
        fv = float(v)
        if not (0.0 <= fv <= 100.0):
            raise ValueError(f"Validation failed at '{prefix}.{name}': must be between 0 and 100")
        return round(fv, 2)

    vp = _pct_field("vertical_percent")
    hp = _pct_field("horizontal_percent")

    direction_raw = raw.get("direction", "")
    if direction_raw is None:
        direction = ""
    elif isinstance(direction_raw, str):
        direction = direction_raw.strip().lower()
    else:
        raise ValueError(f"Validation failed at '{prefix}.direction': string required")
    if direction and direction not in VALID_SCROLL_CONTROL_DIRECTIONS:
        raise ValueError(
            f"Validation failed at '{prefix}.direction': must be one of {sorted(VALID_SCROLL_CONTROL_DIRECTIONS)}"
        )

    amount = raw.get("amount", "large")
    if not isinstance(amount, str) or amount.strip().lower() not in VALID_SCROLL_CONTROL_AMOUNTS:
        raise ValueError(
            f"Validation failed at '{prefix}.amount': must be one of {sorted(VALID_SCROLL_CONTROL_AMOUNTS)}"
        )
    amount = amount.strip().lower()

    count = raw.get("count", 1)
    if not isinstance(count, int) or isinstance(count, bool) or count < 1 or count > 50:
        raise ValueError(f"Validation failed at '{prefix}.count': integer in [1, 50] required")

    skip_u = raw.get("skip_if_unchanged", True)
    if not isinstance(skip_u, bool):
        raise ValueError(f"Validation failed at '{prefix}.skip_if_unchanged': boolean required")

    post_delay = raw.get("post_delay_ms", 0)
    if not isinstance(post_delay, int) or isinstance(post_delay, bool) or post_delay < 0 or post_delay > 5000:
        raise ValueError(f"Validation failed at '{prefix}.post_delay_ms': integer in [0, 5000] required")

    # Mode coherence checks
    has_pct = (vp is not None) or (hp is not None)
    if siv:
        if has_pct or direction:
            raise ValueError(
                f"Validation failed at '{prefix}': 'scroll_into_view=true' cannot be combined with 'vertical_percent'/'horizontal_percent'/'direction'"
            )
        if not target and not control_type and not automation_id:
            raise ValueError(
                f"Validation failed at '{prefix}': 'scroll_into_view=true' requires at least one of 'target', 'control_type', or 'automation_id'"
            )
    else:
        if has_pct and direction:
            raise ValueError(
                f"Validation failed at '{prefix}': specify either 'vertical_percent'/'horizontal_percent' OR 'direction', not both"
            )
        if not has_pct and not direction:
            raise ValueError(
                f"Validation failed at '{prefix}': specify 'scroll_into_view=true', 'vertical_percent'/'horizontal_percent', or 'direction'"
            )

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return ScrollControlSpec(
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        scroll_into_view=siv,
        vertical_percent=vp,
        horizontal_percent=hp,
        direction=direction,
        amount=amount,
        count=int(count),
        skip_if_unchanged=skip_u,
        post_delay_ms=int(post_delay),
        compiled_regex=compiled_rx,
    )


def _default_native_scroll_control(
    hwnd: int,
    monitor: Any,
    spec: ScrollControlSpec,
    *,
    dry_run: bool,
    pre_scroll_check: Callable[[dict[str, Any]], tuple[bool, str]],
) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import scroll_com_uia_control

        return scroll_com_uia_control(
            hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            scroll_into_view=spec.scroll_into_view,
            vertical_percent=spec.vertical_percent,
            horizontal_percent=spec.horizontal_percent,
            direction=spec.direction,
            amount=spec.amount,
            count=spec.count,
            skip_if_unchanged=spec.skip_if_unchanged,
            dry_run=dry_run,
            pre_scroll_check=pre_scroll_check,
        )
    except Exception:
        return None


def _scroll_ctl_decision_to_outcome(
    dec: GateDecision,
    *,
    elapsed_ms: float,
    last_uia: Any = None,
    meta: dict[str, Any] | None = None,
) -> ScrollControlOutcome:
    is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
    m = meta or {}
    return ScrollControlOutcome(
        ok=False,
        status="confirmation_required" if is_confirm else "denied",
        matched_name=str(m.get("matched_name") or ""),
        control_type=str(m.get("control_type") or ""),
        automation_id=str(m.get("automation_id") or ""),
        bbox_norm=list(m.get("bbox_norm") or [0, 0, 0, 0]),
        error_code="confirmation_required" if is_confirm else "denied",
        tier=dec.tier.value,
        rule_id=dec.rule_id,
        danger_category=dec.danger_category,
        reason=dec.reason,
        elapsed_ms=elapsed_ms,
        last_uia=last_uia,
    )


async def execute_scroll_control(
    spec: ScrollControlSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_scroll_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> ScrollControlOutcome:
    """Scrolls a UIA container or brings an item into view via COM UIA patterns with zero cursor movement."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ScrollControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP before scroll_control.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=80)
    fg = uia.foreground if uia is not None else None
    mon = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Pre-audit foreground + selector via Gatekeeper (Tier-3 password/bank/UAC hard deny + One-Time Auth)
    pre_label = " ".join(p for p in (spec.target, spec.automation_id) if p).strip()
    pre_dec = gatekeeper.evaluate(
        action=ScrollAction(x=500, y=500, delta_y=-120),
        foreground=fg,
        screen_uia=uia.elements if uia is not None else None,
        target_text=pre_label,
        session_id=session_id,
    )
    if pre_dec.verdict != GateVerdict.ALLOW:
        return _scroll_ctl_decision_to_outcome(pre_dec, elapsed_ms=_ms(), last_uia=uia)

    blocked_decision: dict[str, Any] = {}

    def _post_match_audit(meta: dict[str, Any]) -> tuple[bool, str]:
        if is_emergency_stopped():
            blocked_decision["estop"] = True
            return (False, "Blocked by EMERGENCY_STOP right before COM UIA Scroll.")
        matched_name = str(meta.get("matched_name") or "")
        matched_aid = str(meta.get("automation_id") or "")
        matched_ct = str(meta.get("control_type") or "")
        bbox = list(meta.get("bbox_norm") or [0, 0, 0, 0])
        real_label = " ".join(p for p in (matched_name, matched_aid) if p).strip()
        synth_el = UiaElementInfo(
            name=matched_name,
            control_type=matched_ct or "List",
            automation_id=matched_aid,
            bbox_norm=(bbox[0], bbox[1], bbox[2], bbox[3]) if len(bbox) == 4 else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(meta.get("is_enabled", True)),
        )
        post_dec = gatekeeper.evaluate(
            action=ScrollAction(x=500, y=500, delta_y=-120),
            foreground=fg,
            matched_uia=synth_el,
            screen_uia=uia.elements if uia is not None else None,
            target_text=real_label,
            session_id=session_id,
        )
        if post_dec.verdict != GateVerdict.ALLOW:
            blocked_decision["decision"] = post_dec
            blocked_decision["meta"] = meta
            return (False, post_dec.reason)
        return (True, "")

    hwnd = int(fg.hwnd) if fg is not None and int(fg.hwnd) > 0 else 0
    scroller = native_scroll_fn or _default_native_scroll_control
    native_res = await asyncio.to_thread(
        scroller,
        hwnd,
        mon,
        spec,
        dry_run=not is_live,
        pre_scroll_check=_post_match_audit,
    )

    if blocked_decision.get("estop"):
        return ScrollControlOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP right before COM UIA Scroll.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
            last_uia=uia,
        )
    if "decision" in blocked_decision:
        return _scroll_ctl_decision_to_outcome(
            blocked_decision["decision"],
            elapsed_ms=_ms(),
            last_uia=uia,
            meta=blocked_decision.get("meta"),
        )

    if native_res is None:
        return ScrollControlOutcome(
            ok=False,
            status="not_found",
            method="com_uia_scroll_item_pattern" if spec.scroll_into_view else "com_uia_scroll_pattern",
            error_code="control_not_found",
            reason=f"No UIA scrollable control matched target={spec.target!r}, control_type={spec.control_type!r}, automation_id={spec.automation_id!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    ok_native = bool(native_res.get("ok"))
    st = str(native_res.get("status") or ("scrolled" if ok_native else "scroll_failed"))
    if ok_native and is_live and spec.post_delay_ms > 0:
        await asyncio.sleep(spec.post_delay_ms / 1000.0)

    return ScrollControlOutcome(
        ok=ok_native,
        status=st,
        method=str(native_res.get("method") or ("com_uia_scroll_item_pattern" if spec.scroll_into_view else "com_uia_scroll_pattern")),
        matched_name=str(native_res.get("matched_name") or ""),
        control_type=str(native_res.get("control_type") or ""),
        automation_id=str(native_res.get("automation_id") or ""),
        bbox_norm=list(native_res.get("bbox_norm") or [0, 0, 0, 0]),
        before_vertical_percent=native_res.get("before_vertical_percent"),
        after_vertical_percent=native_res.get("after_vertical_percent"),
        before_horizontal_percent=native_res.get("before_horizontal_percent"),
        after_horizontal_percent=native_res.get("after_horizontal_percent"),
        before_offscreen=native_res.get("before_offscreen"),
        after_offscreen=native_res.get("after_offscreen"),
        vertically_scrollable=native_res.get("vertically_scrollable"),
        horizontally_scrollable=native_res.get("horizontally_scrollable"),
        changed=bool(native_res.get("changed", False)),
        cursor_moved=False,
        error_code="" if ok_native else st,
        reason=str(native_res.get("reason") or ""),
        elapsed_ms=_ms(),
        last_uia=uia,
    )


# ---------------------------------------------------------------------------
# 32nd Zero-Coordinate Primitive: `select_list_item` (Zero-Cursor COM UIA SelectionItem + ScrollIntoView)
# ---------------------------------------------------------------------------

VALID_LIST_SELECT_MODES = frozenset({"select", "add", "remove"})


@dataclass(frozen=True)
class SelectListItemSpec:
    target: str = ""
    control_type: str = ""
    automation_id: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    mode: str = "select"  # "select" | "add" | "remove"
    scroll_into_view: bool = True
    verify_selected: bool = True
    skip_if_unchanged: bool = True
    post_delay_ms: int = 0
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
class SelectListItemOutcome:
    ok: bool
    status: str  # "selected" | "added_to_selection" | "removed_from_selection" | "already_selected" | "already_unselected" | "dry_run" | "not_found" | "control_disabled" | "pattern_unsupported" | "selection_not_verified" | "select_failed" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = "com_uia_selection_item_pattern"
    matched_name: str = ""
    control_type: str = ""
    automation_id: str = ""
    bbox_norm: list[int] = field(default_factory=lambda: [0, 0, 0, 0])
    before_selected: bool | None = None
    after_selected: bool | None = None
    before_offscreen: bool | None = None
    after_offscreen: bool | None = None
    scrolled_into_view: bool = False
    changed: bool = False
    cursor_moved: bool = False
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "method": self.method,
            "matched_name": self.matched_name,
            "control_type": self.control_type,
            "automation_id": self.automation_id,
            "bbox_norm": self.bbox_norm,
            "before_selected": self.before_selected,
            "after_selected": self.after_selected,
            "before_offscreen": self.before_offscreen,
            "after_offscreen": self.after_offscreen,
            "scrolled_into_view": self.scrolled_into_view,
            "changed": self.changed,
            "cursor_moved": self.cursor_moved,
            "elapsed_ms": self.elapsed_ms,
        }


def parse_select_list_item_spec(raw: dict[str, Any], *, index: int = 0) -> SelectListItemSpec:
    """Strictly validates a `select_list_item` action dict before batch step 1 executes."""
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
        "mode",
        "scroll_into_view",
        "verify_selected",
        "skip_if_unchanged",
        "post_delay_ms",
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

    mode = raw.get("mode", "select")
    if not isinstance(mode, str) or mode.strip().lower() not in VALID_LIST_SELECT_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.mode': must be one of {sorted(VALID_LIST_SELECT_MODES)}"
        )
    mode = mode.strip().lower()

    siv = raw.get("scroll_into_view", True)
    if not isinstance(siv, bool):
        raise ValueError(f"Validation failed at '{prefix}.scroll_into_view': boolean required")

    ver_sel = raw.get("verify_selected", True)
    if not isinstance(ver_sel, bool):
        raise ValueError(f"Validation failed at '{prefix}.verify_selected': boolean required")

    skip_u = raw.get("skip_if_unchanged", True)
    if not isinstance(skip_u, bool):
        raise ValueError(f"Validation failed at '{prefix}.skip_if_unchanged': boolean required")

    post_delay = raw.get("post_delay_ms", 0)
    if not isinstance(post_delay, int) or isinstance(post_delay, bool) or post_delay < 0 or post_delay > 5000:
        raise ValueError(f"Validation failed at '{prefix}.post_delay_ms': integer in [0, 5000] required")

    compiled_rx: re.Pattern[str] | None = None
    if match_mode == "regex":
        pattern_src = target or automation_id
        if pattern_src:
            try:
                compiled_rx = re.compile(pattern_src, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at '{prefix}': invalid regex ({exc})") from exc

    return SelectListItemSpec(
        target=target,
        control_type=control_type,
        automation_id=automation_id,
        match_mode=match_mode,
        index=int(idx_val),
        mode=mode,
        scroll_into_view=siv,
        verify_selected=ver_sel,
        skip_if_unchanged=skip_u,
        post_delay_ms=int(post_delay),
        compiled_regex=compiled_rx,
    )


def _default_native_select_list_item(
    hwnd: int,
    monitor: Any,
    spec: SelectListItemSpec,
    *,
    dry_run: bool,
    pre_select_check: Callable[[dict[str, Any]], tuple[bool, str]],
) -> dict[str, Any] | None:
    if hwnd <= 0:
        return None
    try:
        from veripane_core_py.uia import select_com_uia_list_item

        return select_com_uia_list_item(
            hwnd,
            monitor,
            target=spec.target,
            control_type=spec.control_type,
            automation_id=spec.automation_id,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            mode=spec.mode,
            scroll_into_view=spec.scroll_into_view,
            skip_if_unchanged=spec.skip_if_unchanged,
            dry_run=dry_run,
            pre_select_check=pre_select_check,
        )
    except Exception:
        return None


def _select_list_decision_to_outcome(
    dec: GateDecision,
    *,
    elapsed_ms: float,
    last_uia: Any = None,
    meta: dict[str, Any] | None = None,
) -> SelectListItemOutcome:
    is_confirm = dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
    m = meta or {}
    return SelectListItemOutcome(
        ok=False,
        status="confirmation_required" if is_confirm else "denied",
        matched_name=str(m.get("matched_name") or ""),
        control_type=str(m.get("control_type") or ""),
        automation_id=str(m.get("automation_id") or ""),
        bbox_norm=list(m.get("bbox_norm") or [0, 0, 0, 0]),
        error_code="confirmation_required" if is_confirm else "denied",
        tier=dec.tier.value,
        rule_id=dec.rule_id,
        danger_category=dec.danger_category,
        reason=dec.reason,
        elapsed_ms=elapsed_ms,
        last_uia=last_uia,
    )


async def execute_select_list_item(
    spec: SelectListItemSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_select_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> SelectListItemOutcome:
    """Selects, adds, or removes a ListItem/DataItem/TreeItem via COM UIA SelectionItemPattern with zero cursor movement."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return SelectListItemOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP before select_list_item.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=80)
    fg = uia.foreground if uia is not None else None
    mon = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    pre_label = " ".join(p for p in (spec.target, spec.automation_id) if p).strip()
    pre_dec = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=fg,
        screen_uia=uia.elements if uia is not None else None,
        target_text=pre_label,
        session_id=session_id,
    )
    if pre_dec.verdict != GateVerdict.ALLOW:
        return _select_list_decision_to_outcome(pre_dec, elapsed_ms=_ms(), last_uia=uia)

    blocked_decision: dict[str, Any] = {}

    def _post_match_audit(meta: dict[str, Any]) -> tuple[bool, str]:
        if is_emergency_stopped():
            blocked_decision["estop"] = True
            return (False, "Blocked by EMERGENCY_STOP right before SelectionItemPattern.")
        matched_name = str(meta.get("matched_name") or "")
        matched_aid = str(meta.get("automation_id") or "")
        matched_ct = str(meta.get("control_type") or "")
        bbox = list(meta.get("bbox_norm") or [0, 0, 0, 0])
        real_label = " ".join(p for p in (matched_name, matched_aid) if p).strip()
        synth_el = UiaElementInfo(
            name=matched_name,
            control_type=matched_ct or "ListItem",
            automation_id=matched_aid,
            bbox_norm=(bbox[0], bbox[1], bbox[2], bbox[3]) if len(bbox) == 4 else (0, 0, 0, 0),
            bbox_px=(0, 0, 0, 0),
            is_enabled=bool(meta.get("is_enabled", True)),
        )
        post_dec = gatekeeper.evaluate(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            matched_uia=synth_el,
            screen_uia=uia.elements if uia is not None else None,
            target_text=real_label,
            session_id=session_id,
        )
        if post_dec.verdict != GateVerdict.ALLOW:
            blocked_decision["decision"] = post_dec
            blocked_decision["meta"] = meta
            return (False, post_dec.reason)
        return (True, "")

    hwnd = int(fg.hwnd) if fg is not None and int(fg.hwnd) > 0 else 0
    selector = native_select_fn or _default_native_select_list_item
    native_res = await asyncio.to_thread(
        selector,
        hwnd,
        mon,
        spec,
        dry_run=not is_live,
        pre_select_check=_post_match_audit,
    )

    if blocked_decision.get("estop"):
        return SelectListItemOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked by EMERGENCY_STOP right before SelectionItemPattern.",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
            last_uia=uia,
        )
    if "decision" in blocked_decision:
        return _select_list_decision_to_outcome(
            blocked_decision["decision"],
            elapsed_ms=_ms(),
            last_uia=uia,
            meta=blocked_decision.get("meta"),
        )

    if native_res is None:
        return SelectListItemOutcome(
            ok=False,
            status="not_found",
            error_code="control_not_found",
            reason=f"No UIA list item matched target={spec.target!r}, control_type={spec.control_type!r}, automation_id={spec.automation_id!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    ok_native = bool(native_res.get("ok"))
    st = str(native_res.get("status") or ("selected" if ok_native else "select_failed"))
    after_sel = native_res.get("after_selected")
    desired_sel = spec.mode in ("select", "add")
    if (
        ok_native
        and is_live
        and spec.verify_selected
        and st in ("selected", "added_to_selection", "removed_from_selection")
        and after_sel is not None
        and bool(after_sel) != desired_sel
    ):
        return SelectListItemOutcome(
            ok=False,
            status="selection_not_verified",
            matched_name=str(native_res.get("matched_name") or ""),
            control_type=str(native_res.get("control_type") or ""),
            automation_id=str(native_res.get("automation_id") or ""),
            bbox_norm=list(native_res.get("bbox_norm") or [0, 0, 0, 0]),
            before_selected=native_res.get("before_selected"),
            after_selected=bool(after_sel),
            before_offscreen=native_res.get("before_offscreen"),
            after_offscreen=native_res.get("after_offscreen"),
            scrolled_into_view=bool(native_res.get("scrolled_into_view", False)),
            changed=False,
            cursor_moved=False,
            error_code="selection_not_verified",
            reason=f"SelectionItemPattern (mode={spec.mode}) completed but CurrentIsSelected={after_sel!r} != {desired_sel!r}.",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    if ok_native and is_live and spec.post_delay_ms > 0:
        await asyncio.sleep(spec.post_delay_ms / 1000.0)

    return SelectListItemOutcome(
        ok=ok_native,
        status=st,
        method=str(native_res.get("method") or "com_uia_selection_item_pattern"),
        matched_name=str(native_res.get("matched_name") or ""),
        control_type=str(native_res.get("control_type") or ""),
        automation_id=str(native_res.get("automation_id") or ""),
        bbox_norm=list(native_res.get("bbox_norm") or [0, 0, 0, 0]),
        before_selected=native_res.get("before_selected"),
        after_selected=after_sel,
        before_offscreen=native_res.get("before_offscreen"),
        after_offscreen=native_res.get("after_offscreen"),
        scrolled_into_view=bool(native_res.get("scrolled_into_view", False)),
        changed=bool(native_res.get("changed", False)),
        cursor_moved=False,
        error_code="" if ok_native else st,
        reason=str(native_res.get("reason") or ""),
        elapsed_ms=_ms(),
        last_uia=uia,
    )

"""20th Zero-Coordinate Semantic Primitive: `select_tab` (Idempotent Multi-Tab Switching).

Switches tabs cleanly across multi-tab Windows applications (Win11 Notepad, Edge/Chrome,
File Explorer, Windows Terminal, VS Code, Property Sheets) by title (`target`) or zero-based
tab index (`index`) with ZERO coordinates:

- Fast-path: pure-`ctypes` Microsoft-signed `UIAutomationCore.dll` `IUIAutomationSelectionItemPattern`
  (`Select()` + `get_CurrentIsSelected()` readback — idempotent `already_selected` when active,
  ~45 ms, zero mouse clicks).
- Fallback: clicks the grounded `TabItem` center coordinate when a custom app lacks `SelectionItemPattern`.
- Enforces full safety invariants: Tier-3 foreground hard-deny, `PreActionGatekeeper` audit,
  One-Time Auth (`read_only_mode`), `EMERGENCY_STOP`, and Dry-Run simulation.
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
class SelectTabSpec:
    target: str = ""
    index: int = 0
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_ST_S0 = SelectTabSpec.target.__set__
_ST_S1 = SelectTabSpec.index.__set__
_ST_S2 = SelectTabSpec.match_mode.__set__
_ST_S3 = SelectTabSpec.compiled_regex.__set__


def _new_select_tab_spec(
    target: str,
    index: int,
    match_mode: str,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = SelectTabSpec,
    _s0: Any = _ST_S0,
    _s1: Any = _ST_S1,
    _s2: Any = _ST_S2,
    _s3: Any = _ST_S3,
) -> SelectTabSpec:
    obj = _new(_cls)
    _s0(obj, target)
    _s1(obj, index)
    _s2(obj, match_mode)
    _s3(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class SelectTabOutcome:
    ok: bool
    status: str  # "selected" | "already_selected" | "dry_run" | "tab_not_found" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = ""  # "com_uia_selection_item" | "tab_click_fallback"
    tab_name: str = ""
    automation_id: str = ""
    tab_index: int = 0
    tab_count: int = 0
    before_selected: bool | None = None
    after_selected: bool | None = None
    changed: bool = False
    tabs: list[str] = field(default_factory=list)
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
            "tab_name": self.tab_name,
            "automation_id": self.automation_id,
            "tab_index": self.tab_index,
            "tab_count": self.tab_count,
            "before_selected": self.before_selected,
            "after_selected": self.after_selected,
            "changed": self.changed,
            "tabs": self.tabs,
            "elapsed_ms": self.elapsed_ms,
        }


_SELECT_TAB_ALLOWED = frozenset(("kind", "target", "index", "match_mode"))


def parse_select_tab_spec(raw: dict[str, Any], *, index: int = 0) -> SelectTabSpec:
    """Strictly validates a `select_tab` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _SELECT_TAB_ALLOWED):
        extra = sorted(raw.keys() - _SELECT_TAB_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = ""
    if "target" in raw:
        t_raw = raw["target"]
        if t_raw is not None:
            if type(t_raw) is str or isinstance(t_raw, str):
                target = t_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    has_idx = "index" in raw
    idx_v = 0
    if has_idx:
        iv = raw["index"]
        if (type(iv) is not int and (isinstance(iv, bool) or not isinstance(iv, int))) or iv < 0 or iv > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_v = iv if type(iv) is int else int(iv)
    elif not target:
        raise ValueError(f"Validation failed at 'actions[{index}]': provide 'target' or explicit 'index'")

    if "match_mode" not in raw:
        return _new_select_tab_spec(target, idx_v, "contains", None)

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

    return _new_select_tab_spec(target, idx_v, match_mode, compiled)


def _default_native_tab_fn(hwnd: int, spec: SelectTabSpec, *, dry_run: bool) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import select_com_uia_tab_item

        return select_com_uia_tab_item(
            hwnd,
            target=spec.target,
            match_mode=spec.match_mode,
            compiled_regex=spec.compiled_regex,
            index=spec.index,
            dry_run=dry_run,
        )
    except Exception:
        return None


async def execute_select_tab(
    spec: SelectTabSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_tab_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> SelectTabOutcome:
    """Switches to a matching TabItem losslessly via COM UIA SelectionItemPattern (with click fallback)."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return SelectTabOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked select_tab: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=140)
    fg = uia.foreground if uia is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0

    tabs_in_snap = [e for e in (uia.elements if uia is not None else []) if e.control_type == "TabItem"]
    matched_snap: UiaElementInfo | None = None
    matched_idx = spec.index
    if tabs_in_snap:
        if spec.target:
            matched_snap, _ = select_best_uia_match(
                tabs_in_snap,
                ClickTextSpec(
                    text=spec.target,
                    source="uia",
                    match_mode=spec.match_mode,
                    index=spec.index,
                    compiled_regex=spec.compiled_regex,
                ),
            )
            if matched_snap is not None:
                matched_idx = tabs_in_snap.index(matched_snap)
        elif spec.index < len(tabs_in_snap):
            matched_snap = tabs_in_snap[spec.index]

    cx, cy = (500, 500)
    if matched_snap is not None:
        x1, y1, x2, y2 = matched_snap.bbox_norm
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2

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
        return SelectTabOutcome(
            ok=False,
            status=st,
            tab_name=(matched_snap.name if matched_snap else spec.target),
            error_code=dec.rule_id or st,
            tier=dec.tier.value,
            rule_id=dec.rule_id,
            countdown_ms=dec.countdown_ms,
            reason=f"select_tab blocked by gatekeeper: {dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    # 1. Fast-path: pure-ctypes COM UIA SelectionItemPattern
    fn = native_tab_fn if native_tab_fn is not None else _default_native_tab_fn
    if fg_hwnd > 0:
        native_res = await asyncio.to_thread(fn, fg_hwnd, spec, dry_run=(not is_live))
        if native_res is not None:
            st_n = str(native_res.get("status", "selected"))
            ok_n = bool(native_res.get("ok", False))
            elapsed = _ms()
            return SelectTabOutcome(
                ok=ok_n,
                status=st_n,
                method=str(native_res.get("method", "com_uia_selection_item")),
                tab_name=str(native_res.get("tab_name", spec.target)),
                automation_id=str(native_res.get("automation_id", "")),
                tab_index=int(native_res.get("tab_index", matched_idx)),
                tab_count=int(native_res.get("tab_count", len(tabs_in_snap))),
                before_selected=native_res.get("before_selected"),
                after_selected=native_res.get("after_selected"),
                changed=bool(native_res.get("changed", False)),
                tabs=list(native_res.get("tabs") or []),
                error_code="" if ok_n else f"select_tab_{st_n}",
                reason=(
                    f"select_tab({native_res.get('tab_name') or spec.target!r}): {st_n} "
                    f"(tab {native_res.get('tab_index', 0) + 1}/{native_res.get('tab_count', 0)}) in {elapsed:.1f} ms"
                ),
                elapsed_ms=elapsed,
                last_uia=uia,
            )

    # 2. Fallback: click grounded TabItem center coordinate when SelectionItemPattern is unavailable
    if matched_snap is not None:
        tab_names = [t.name or t.automation_id for t in tabs_in_snap[:20]]
        if not is_live:
            elapsed = _ms()
            return SelectTabOutcome(
                ok=True,
                status="dry_run",
                method="tab_click_fallback",
                tab_name=matched_snap.name or spec.target,
                automation_id=matched_snap.automation_id,
                tab_index=matched_idx,
                tab_count=len(tabs_in_snap),
                changed=False,
                tabs=tab_names,
                reason=f"[dry-run] select_tab({matched_snap.name or spec.target!r}) via click at ({cx},{cy})",
                elapsed_ms=elapsed,
                last_uia=uia,
            )
        exec_res = await ipc.execute_action(ClickAction(x=cx, y=cy, button="left", clicks=1))
        elapsed = _ms()
        if exec_res.blocked_by_emergency_stop or not exec_res.ok:
            return SelectTabOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if exec_res.blocked_by_emergency_stop else "denied",
                method="tab_click_fallback",
                tab_name=matched_snap.name or spec.target,
                error_code="emergency_stop_active" if exec_res.blocked_by_emergency_stop else "select_tab_click_failed",
                reason=exec_res.message or "Tab click fallback failed",
                elapsed_ms=elapsed,
                blocked_by_emergency_stop=bool(exec_res.blocked_by_emergency_stop),
                last_uia=uia,
            )
        return SelectTabOutcome(
            ok=True,
            status="selected",
            method="tab_click_fallback",
            tab_name=matched_snap.name or spec.target,
            automation_id=matched_snap.automation_id,
            tab_index=matched_idx,
            tab_count=len(tabs_in_snap),
            after_selected=True,
            changed=True,
            tabs=tab_names,
            reason=f"select_tab({matched_snap.name or spec.target!r}) via click fallback at ({cx},{cy}) in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
            last_uia=uia,
        )

    elapsed = _ms()
    return SelectTabOutcome(
        ok=False,
        status="tab_not_found",
        tab_name=spec.target,
        tab_count=len(tabs_in_snap),
        tabs=[t.name or t.automation_id for t in tabs_in_snap[:20]],
        error_code="select_tab_not_found",
        reason=f"select_tab({spec.target or f'index={spec.index}'!r}) found no matching TabItem ({elapsed:.1f} ms)",
        elapsed_ms=elapsed,
        last_uia=uia,
    )

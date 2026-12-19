"""21st Zero-Coordinate Semantic Primitive: `expand_tree` (Hierarchical Tree Navigation).

Expands, collapses, or selects single nodes or multi-level paths (`path: ["硬件资源", "内存"]`)
inside Windows TreeViews (File Explorer navigation pane, System Information `msinfo32.exe`,
Device Manager, MMC/Services, IDE project trees) with ZERO coordinates:

- Pure-`ctypes` Microsoft-signed `UIAutomationCore.dll` `IUIAutomationExpandCollapsePattern` (`10005`)
  + `IUIAutomationSelectionItemPattern` (`10010`) — ~30 ms, zero clicks, idempotent `already_in_state`.
- Full safety enforcement: Tier-3 foreground hard-deny, `PreActionGatekeeper` audit on target path,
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
from veripane_brain.protocol import ClickAction
from veripane_brain.text_grounding import VALID_MATCH_MODES

_VALID_TREE_STATES = frozenset({"expand", "collapse", "select"})


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class ExpandTreeSpec:
    path: tuple[str, ...]
    state: str = "expand"  # "expand" | "collapse" | "select"
    select_target: bool = False
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    step_delay_ms: int = 80
    compiled_regexes: tuple[re.Pattern[str] | None, ...] = field(default=(), repr=False, compare=False)


_ET_S0 = ExpandTreeSpec.path.__set__
_ET_S1 = ExpandTreeSpec.state.__set__
_ET_S2 = ExpandTreeSpec.select_target.__set__
_ET_S3 = ExpandTreeSpec.match_mode.__set__
_ET_S4 = ExpandTreeSpec.index.__set__
_ET_S5 = ExpandTreeSpec.step_delay_ms.__set__
_ET_S6 = ExpandTreeSpec.compiled_regexes.__set__


def _new_expand_tree_spec(
    path: tuple[str, ...],
    state: str,
    select_target: bool,
    match_mode: str,
    index: int,
    step_delay_ms: int,
    compiled_regexes: tuple[re.Pattern[str] | None, ...],
    _new: Any = _OBJ_NEW,
    _cls: Any = ExpandTreeSpec,
    _s0: Any = _ET_S0,
    _s1: Any = _ET_S1,
    _s2: Any = _ET_S2,
    _s3: Any = _ET_S3,
    _s4: Any = _ET_S4,
    _s5: Any = _ET_S5,
    _s6: Any = _ET_S6,
) -> ExpandTreeSpec:
    obj = _new(_cls)
    _s0(obj, path)
    _s1(obj, state)
    _s2(obj, select_target)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, step_delay_ms)
    _s6(obj, compiled_regexes)
    return obj


@dataclass(slots=True)
class ExpandTreeOutcome:
    ok: bool
    status: str  # "expanded" | "collapsed" | "selected" | "already_in_state" | "leaf_node" | "dry_run" | "node_not_found" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    method: str = "com_uia_tree"
    traversed_path: list[str] = field(default_factory=list)
    target_name: str = ""
    before_state: str = ""
    after_state: str = ""
    selected: bool | None = None
    changed: bool = False
    visible_node_count: int = 0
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
            "traversed_path": self.traversed_path,
            "target_name": self.target_name,
            "before_state": self.before_state,
            "after_state": self.after_state,
            "selected": self.selected,
            "changed": self.changed,
            "visible_node_count": self.visible_node_count,
            "elapsed_ms": self.elapsed_ms,
        }


_EXPAND_TREE_ALLOWED = frozenset(
    ("kind", "target", "path", "state", "select_target", "match_mode", "index", "step_delay_ms")
)
_TREE_NONE_TUPLES: tuple[tuple[None, ...], ...] = tuple((None,) * k for k in range(7))


def parse_expand_tree_spec(raw: dict[str, Any], *, index: int = 0) -> ExpandTreeSpec:
    """Strictly validates an `expand_tree` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _EXPAND_TREE_ALLOWED):
        extra = sorted(raw.keys() - _EXPAND_TREE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target_raw = raw.get("target")
    path_raw = raw.get("path")
    if target_raw is not None and path_raw is not None:
        raise ValueError(f"Validation failed at 'actions[{index}]': specify either 'target' or 'path', not both")

    nodes: list[str]
    if path_raw is not None:
        if (type(path_raw) is not list and not isinstance(path_raw, list)) or not path_raw or len(path_raw) > 6:
            raise ValueError(f"Validation failed at 'actions[{index}].path': non-empty list of 1..6 strings required")
        nodes = []
        for j, seg in enumerate(path_raw):
            if (type(seg) is not str and not isinstance(seg, str)) or not (seg_s := seg.strip()):
                raise ValueError(f"Validation failed at 'actions[{index}].path[{j}]': non-empty string required")
            nodes.append(seg_s)
    elif target_raw is not None:
        if (type(target_raw) is not str and not isinstance(target_raw, str)) or not (tgt_s := target_raw.strip()):
            raise ValueError(f"Validation failed at 'actions[{index}].target': non-empty string required")
        nodes = [tgt_s]
    else:
        raise ValueError(f"Validation failed at 'actions[{index}]': either 'target' or 'path' is required")

    n_nodes = len(nodes)
    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_expand_tree_spec(tuple(nodes), "expand", False, "contains", 0, 80, _TREE_NONE_TUPLES[n_nodes])

    state = "expand"
    if "state" in raw:
        state = raw["state"]
        if (type(state) is not str and not isinstance(state, str)) or state not in _VALID_TREE_STATES:
            raise ValueError(f"Validation failed at 'actions[{index}].state': must be one of {sorted(_VALID_TREE_STATES)}")

    sel_target = False
    if "select_target" in raw:
        sel_target = raw["select_target"]
        if type(sel_target) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].select_target': boolean required")

    match_mode = "contains"
    compiled_t: tuple[re.Pattern[str] | None, ...] = _TREE_NONE_TUPLES[n_nodes]
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if (type(match_mode) is not str and not isinstance(match_mode, str)) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if match_mode == "regex":
            compiled: list[re.Pattern[str] | None] = []
            for j, seg in enumerate(nodes):
                try:
                    compiled.append(re.compile(seg, re.IGNORECASE))
                except re.error as exc:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].path[{j}]': invalid regex ({exc})"
                    ) from exc
            compiled_t = tuple(compiled)

    idx_v = 0
    if "index" in raw:
        iv = raw["index"]
        if (type(iv) is not int and (isinstance(iv, bool) or not isinstance(iv, int))) or iv < 0 or iv > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_v = iv if type(iv) is int else int(iv)

    delay_v = 80
    if "step_delay_ms" in raw:
        dv = raw["step_delay_ms"]
        if (type(dv) is not int and (isinstance(dv, bool) or not isinstance(dv, int))) or dv < 0 or dv > 1000:
            raise ValueError(f"Validation failed at 'actions[{index}].step_delay_ms': integer in [0, 1000] required")
        delay_v = dv if type(dv) is int else int(dv)

    return _new_expand_tree_spec(tuple(nodes), state, sel_target, match_mode, idx_v, delay_v, compiled_t)


def _default_native_tree_fn(hwnd: int, spec: ExpandTreeSpec, *, dry_run: bool) -> dict[str, Any] | None:
    try:
        from veripane_core_py.uia import navigate_com_uia_tree

        return navigate_com_uia_tree(
            hwnd,
            path=spec.path,
            state=spec.state,
            select_target=spec.select_target,
            match_mode=spec.match_mode,
            compiled_regexes=spec.compiled_regexes,
            index=spec.index,
            step_delay_ms=spec.step_delay_ms,
            dry_run=dry_run,
        )
    except Exception:
        return None


async def execute_expand_tree(
    spec: ExpandTreeSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    native_tree_fn: Callable[..., dict[str, Any] | None] | None = None,
) -> ExpandTreeOutcome:
    """Expands, collapses, or selects Windows TreeItems via pure-ctypes COM UIA patterns."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return ExpandTreeOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked expand_tree: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=100)
    fg = uia.foreground if uia is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0

    dec = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500, button="left", clicks=1),
        foreground=fg,
        target_text=" > ".join(spec.path),
        session_id=session_id,
        screen_uia=uia.elements if uia is not None else None,
    )
    if dec.verdict != GateVerdict.ALLOW:
        st = "confirmation_required" if dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
        return ExpandTreeOutcome(
            ok=False,
            status=st,
            target_name=spec.path[-1],
            error_code=dec.rule_id or st,
            tier=dec.tier.value,
            rule_id=dec.rule_id,
            countdown_ms=dec.countdown_ms,
            reason=f"expand_tree blocked by gatekeeper: {dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia,
        )

    fn = native_tree_fn if native_tree_fn is not None else _default_native_tree_fn
    if fg_hwnd > 0:
        native_res = await asyncio.to_thread(fn, fg_hwnd, spec, dry_run=(not is_live))
        if native_res is not None:
            st_n = str(native_res.get("status", "expanded"))
            ok_n = bool(native_res.get("ok", False))
            elapsed = _ms()
            trav = list(native_res.get("traversed_path") or [])
            return ExpandTreeOutcome(
                ok=ok_n,
                status=st_n,
                method=str(native_res.get("method", "com_uia_tree")),
                traversed_path=trav,
                target_name=str(native_res.get("target_name", spec.path[-1])),
                before_state=str(native_res.get("before_state", "")),
                after_state=str(native_res.get("after_state", "")),
                selected=native_res.get("selected"),
                changed=bool(native_res.get("changed", False)),
                visible_node_count=int(native_res.get("visible_node_count", 0)),
                error_code="" if ok_n else f"expand_tree_{st_n}",
                reason=(
                    f"expand_tree({' > '.join(trav or list(spec.path))!r}, state={spec.state!r}): "
                    f"{st_n} ({native_res.get('before_state', '')} -> {native_res.get('after_state', '')}) in {elapsed:.1f} ms"
                ),
                elapsed_ms=elapsed,
                last_uia=uia,
            )

    elapsed = _ms()
    return ExpandTreeOutcome(
        ok=False,
        status="node_not_found",
        target_name=spec.path[-1],
        error_code="expand_tree_node_not_found",
        reason=f"expand_tree({' > '.join(spec.path)!r}) found no matching TreeItem on foreground window ({elapsed:.1f} ms)",
        elapsed_ms=elapsed,
        last_uia=uia,
    )

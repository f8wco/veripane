"""18th Zero-Coordinate Semantic Primitive: `context_menu` (Right-Click + Popup / Submenu Selection).

Opens a Windows context menu on any visible control/label (or focused element via `Shift+F10`) and
deterministically selects a single item or nested submenu chain (`menu_path`) with ZERO coordinates:

- Detects classic Win32 `#32768` context menus (including Z-ordered cascaded submenus), modern
  WinUI 3 / XAML `PopupHost` / `MenuFlyout` popups, owned Chromium/Electron menus, and falls back
  to offline `Windows.Media.Ocr` for custom-drawn menus.
- Captures pre-existing menu-bar signatures before opening the popup so top-bar menus (e.g., File/Edit)
  are never confused with newly opened context-menu items.
- Enforces full safety invariants: Tier-3 hard-deny before opening, `PreActionGatekeeper` audit on
  BOTH the right-click target and the matched `MenuItem` label (blocking dangerous items like
  "Delete / 删除 / Format / 格式化" unless locally confirmed), disabled-item detection
  (`menu_item_disabled`), automatic `Esc` dismissal on miss/deny (`dismiss_on_miss=True`), and
  immediate `EMERGENCY_STOP` abort at every step.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, HotkeyAction, MoveAction, UiaElementInfo
from veripane_brain.text_grounding import (
    ClickTextSpec,
    VALID_CLICK_TEXT_SOURCES,
    VALID_MATCH_MODES,
    resolve_click_text_target,
    select_best_ocr_match,
    select_best_uia_match,
)


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class ContextMenuSpec:
    menu_path: tuple[str, ...]
    target: str = ""
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    index: int = 0
    timeout_ms: int = 2000
    submenu_delay_ms: int = 220
    dismiss_on_miss: bool = True
    target_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)
    menu_regexes: tuple[re.Pattern[str] | None, ...] = field(default=(), repr=False, compare=False)


_CM_S0 = ContextMenuSpec.menu_path.__set__
_CM_S1 = ContextMenuSpec.target.__set__
_CM_S2 = ContextMenuSpec.source.__set__
_CM_S3 = ContextMenuSpec.match_mode.__set__
_CM_S4 = ContextMenuSpec.index.__set__
_CM_S5 = ContextMenuSpec.timeout_ms.__set__
_CM_S6 = ContextMenuSpec.submenu_delay_ms.__set__
_CM_S7 = ContextMenuSpec.dismiss_on_miss.__set__
_CM_S8 = ContextMenuSpec.target_regex.__set__
_CM_S9 = ContextMenuSpec.menu_regexes.__set__


def _new_context_menu_spec(
    menu_path: tuple[str, ...],
    target: str,
    source: str,
    match_mode: str,
    index: int,
    timeout_ms: int,
    submenu_delay_ms: int,
    dismiss_on_miss: bool,
    target_regex: re.Pattern[str] | None,
    menu_regexes: tuple[re.Pattern[str] | None, ...],
    _new: Any = _OBJ_NEW,
    _cls: Any = ContextMenuSpec,
    _s0: Any = _CM_S0,
    _s1: Any = _CM_S1,
    _s2: Any = _CM_S2,
    _s3: Any = _CM_S3,
    _s4: Any = _CM_S4,
    _s5: Any = _CM_S5,
    _s6: Any = _CM_S6,
    _s7: Any = _CM_S7,
    _s8: Any = _CM_S8,
    _s9: Any = _CM_S9,
) -> ContextMenuSpec:
    obj = _new(_cls)
    _s0(obj, menu_path)
    _s1(obj, target)
    _s2(obj, source)
    _s3(obj, match_mode)
    _s4(obj, index)
    _s5(obj, timeout_ms)
    _s6(obj, submenu_delay_ms)
    _s7(obj, dismiss_on_miss)
    _s8(obj, target_regex)
    _s9(obj, menu_regexes)
    return obj


@dataclass(slots=True)
class ContextMenuOutcome:
    ok: bool
    status: str  # "selected" | "dry_run" | "target_not_found" | "menu_item_not_found" | "menu_item_disabled" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    target_name: str = ""
    target_source: str = ""
    target_center_norm: tuple[int, int] = (0, 0)
    selected_path: list[str] = field(default_factory=list)
    menu_source_used: str = ""
    final_center_norm: tuple[int, int] = (0, 0)
    dismissed: bool = False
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
            "target_name": self.target_name,
            "target_source": self.target_source,
            "target_center_norm": list(self.target_center_norm),
            "selected_path": self.selected_path,
            "menu_source_used": self.menu_source_used,
            "final_center_norm": list(self.final_center_norm),
            "dismissed": self.dismissed,
            "elapsed_ms": self.elapsed_ms,
        }


_CONTEXT_MENU_ALLOWED = frozenset(
    (
        "kind",
        "target",
        "item",
        "menu_path",
        "source",
        "match_mode",
        "index",
        "timeout_ms",
        "submenu_delay_ms",
        "dismiss_on_miss",
    )
)
_CTX_NONE_TUPLES: tuple[tuple[None, ...], ...] = tuple((None,) * k for k in range(6))


def parse_context_menu_spec(raw: dict[str, Any], *, index: int = 0) -> ContextMenuSpec:
    """Strictly validates a `context_menu` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _CONTEXT_MENU_ALLOWED):
        extra = sorted(raw.keys() - _CONTEXT_MENU_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    target = ""
    if "target" in raw:
        t_raw = raw["target"]
        if t_raw is not None:
            if type(t_raw) is str or isinstance(t_raw, str):
                target = t_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].target': string required")

    item_raw = raw.get("item")
    path_raw = raw.get("menu_path")
    if item_raw is not None and path_raw is not None:
        raise ValueError(f"Validation failed at 'actions[{index}]': specify either 'item' or 'menu_path', not both")

    menu_path_t: tuple[str, ...]
    if path_raw is not None:
        if (type(path_raw) is not list and not isinstance(path_raw, list)) or not path_raw or len(path_raw) > 5:
            raise ValueError(
                f"Validation failed at 'actions[{index}].menu_path': non-empty list of 1..5 strings required"
            )
        mp_list: list[str] = []
        for j, seg in enumerate(path_raw):
            if (type(seg) is not str and not isinstance(seg, str)) or not (seg_s := seg.strip()):
                raise ValueError(f"Validation failed at 'actions[{index}].menu_path[{j}]': non-empty string required")
            mp_list.append(seg_s)
        menu_path_t = tuple(mp_list)
    elif item_raw is not None:
        if (type(item_raw) is not str and not isinstance(item_raw, str)) or not (item_s := item_raw.strip()):
            raise ValueError(f"Validation failed at 'actions[{index}].item': non-empty string required")
        menu_path_t = (item_s,)
    else:
        raise ValueError(f"Validation failed at 'actions[{index}]': either 'item' or 'menu_path' is required")

    n_mp = len(menu_path_t)
    if (len(raw) == 2 and not target and "kind" in raw) or (len(raw) == 3 and "target" in raw and "kind" in raw):
        return _new_context_menu_spec(
            menu_path_t, target, "auto", "contains", 0, 2000, 220, True, None, _CTX_NONE_TUPLES[n_mp]
        )

    source = "auto"
    if "source" in raw:
        source = raw["source"]
        if (type(source) is not str and not isinstance(source, str)) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}"
            )

    match_mode = "contains"
    target_re: re.Pattern[str] | None = None
    menu_res_t: tuple[re.Pattern[str] | None, ...] = _CTX_NONE_TUPLES[n_mp]
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if (type(match_mode) is not str and not isinstance(match_mode, str)) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if match_mode == "regex":
            if target:
                try:
                    target_re = re.compile(target, re.IGNORECASE)
                except re.error as exc:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].target': invalid regex ({exc})"
                    ) from exc
            m_list: list[re.Pattern[str] | None] = []
            for j, seg in enumerate(menu_path_t):
                try:
                    m_list.append(re.compile(seg, re.IGNORECASE))
                except re.error as exc:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].menu_path[{j}]': invalid regex ({exc})"
                    ) from exc
            menu_res_t = tuple(m_list)

    idx_v = 0
    if "index" in raw:
        v = raw["index"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].index': integer in [0, 50] required")
        idx_v = v if type(v) is int else int(v)

    tmo_v = 2000
    if "timeout_ms" in raw:
        v = raw["timeout_ms"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 100 or v > 10000:
            raise ValueError(f"Validation failed at 'actions[{index}].timeout_ms': integer in [100, 10000] required")
        tmo_v = v if type(v) is int else int(v)

    sub_v = 220
    if "submenu_delay_ms" in raw:
        v = raw["submenu_delay_ms"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 1500:
            raise ValueError(
                f"Validation failed at 'actions[{index}].submenu_delay_ms': integer in [50, 1500] required"
            )
        sub_v = v if type(v) is int else int(v)

    dismiss_on_miss = True
    if "dismiss_on_miss" in raw:
        dismiss_on_miss = raw["dismiss_on_miss"]
        if type(dismiss_on_miss) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].dismiss_on_miss': boolean required")

    return _new_context_menu_spec(
        menu_path_t,
        target,
        source,
        match_mode,
        idx_v,
        tmo_v,
        sub_v,
        dismiss_on_miss,
        target_re,
        menu_res_t,
    )


def _default_popup_menu_query(monitor: Any, fg_hwnd: int) -> list[UiaElementInfo]:
    if monitor is None:
        return []
    try:
        from veripane_core_py.uia import query_popup_menu_elements

        return query_popup_menu_elements(monitor, fg_hwnd=fg_hwnd, max_elements=80)
    except Exception:
        return []


def _select_menu_item_from_elements(
    elements: list[UiaElementInfo],
    label: str,
    match_mode: str,
    compiled_regex: re.Pattern[str] | None,
) -> UiaElementInfo | None:
    """Matches a menu item (including disabled ones so callers can report `menu_item_disabled`)."""
    spec = ClickTextSpec(text=label, source="uia", match_mode=match_mode, compiled_regex=compiled_regex)
    # First try standard matcher (prefers enabled interactive items)
    el, _ = select_best_uia_match(elements, spec)
    if el is not None:
        return el
    return None


async def _dismiss_menu_cleanly(ipc: Any, depth: int = 1) -> bool:
    try:
        for _ in range(max(1, min(depth, 3))):
            await ipc.execute_action(HotkeyAction(keys=["esc"]))
            await asyncio.sleep(0.04)
        return True
    except Exception:
        return False


async def execute_context_menu(
    spec: ContextMenuSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    popup_menu_fn: Callable[[Any, int], list[UiaElementInfo]] | None = None,
) -> ContextMenuOutcome:
    """Right-clicks `spec.target` (or presses `Shift+F10`) and selects `spec.menu_path` safely."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return ContextMenuOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked context_menu: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=80)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # Record pre-existing menu-bar signatures so we never misclick app top-bar items as popup items
    pre_menu_sigs: set[tuple[str, tuple[int, int, int, int]]] = {
        (e.name, e.bbox_norm)
        for e in (uia0.elements if uia0 is not None else [])
        if e.control_type == "MenuItem"
    }

    # 1. Ground right-click target (or focused Shift+F10)
    target_name = ""
    target_source = "focused_shift_f10"
    target_center = (500, 500)
    open_action: ClickAction | HotkeyAction
    target_el: UiaElementInfo | None = None

    if spec.target:
        click_spec = ClickTextSpec(
            text=spec.target,
            source=spec.source,
            match_mode=spec.match_mode,
            index=spec.index,
            button="right",
            clicks=1,
            timeout_ms=spec.timeout_ms,
            compiled_regex=spec.target_regex,
        )
        gt = await resolve_click_text_target(
            click_spec,
            ipc=ipc,
            is_emergency_stopped=is_emergency_stopped,
            ocr_fn=ocr_fn,
            max_uia=80,
        )
        if gt.blocked_by_emergency_stop:
            return ContextMenuOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                reason=gt.reason,
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=True,
                last_uia=gt.last_uia or uia0,
            )
        if not gt.matched:
            return ContextMenuOutcome(
                ok=False,
                status="target_not_found",
                error_code="context_menu_target_not_found",
                reason=f"context_menu target {spec.target!r} not found: {gt.reason}",
                elapsed_ms=_ms(),
                last_uia=gt.last_uia or uia0,
            )
        if gt.last_uia is not None:
            uia0 = gt.last_uia
            fg = uia0.foreground
            fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0
        target_name = gt.name
        target_source = gt.source
        target_center = gt.center_norm
        open_action = ClickAction(x=target_center[0], y=target_center[1], button="right", clicks=1)
        target_el = UiaElementInfo(
            name=gt.name,
            control_type=gt.control_type or "Custom",
            automation_id="",
            bbox_norm=gt.bbox_norm,
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
    else:
        open_action = HotkeyAction(keys=["shift", "f10"])

    # 2. Gatekeeper check BEFORE opening the context menu (enforces Tier-3 & session/One-Time Auth)
    open_dec = gatekeeper.evaluate(
        action=open_action,
        foreground=fg,
        matched_uia=target_el,
        target_text=target_name,
        session_id=session_id,
        screen_uia=uia0.elements if uia0 is not None else None,
    )
    if open_dec.verdict != GateVerdict.ALLOW:
        st = "confirmation_required" if open_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
        return ContextMenuOutcome(
            ok=False,
            status=st,
            target_name=target_name,
            target_source=target_source,
            target_center_norm=target_center,
            error_code=open_dec.rule_id or st,
            tier=open_dec.tier.value,
            rule_id=open_dec.rule_id,
            countdown_ms=open_dec.countdown_ms,
            reason=f"context_menu open blocked by gatekeeper: {open_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    # 3. Pre-audit final menu item label (catches obvious dangerous items like "删除"/"Delete"/"Format"
    #    even before popping a menu — and enforces full safety in Dry-Run!)
    final_label = spec.menu_path[-1]
    pre_item_dec = gatekeeper.evaluate(
        action=ClickAction(x=target_center[0], y=target_center[1], button="left", clicks=1),
        foreground=fg,
        matched_uia=UiaElementInfo(
            name=final_label,
            control_type="MenuItem",
            automation_id="",
            bbox_norm=(target_center[0], target_center[1], min(1000, target_center[0] + 40), min(1000, target_center[1] + 20)),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        ),
        target_text=final_label,
        session_id=session_id,
        screen_uia=uia0.elements if uia0 is not None else None,
    )
    if pre_item_dec.verdict != GateVerdict.ALLOW:
        st = "confirmation_required" if pre_item_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
        return ContextMenuOutcome(
            ok=False,
            status=st,
            target_name=target_name,
            target_source=target_source,
            target_center_norm=target_center,
            error_code=pre_item_dec.rule_id or st,
            tier=pre_item_dec.tier.value,
            rule_id=pre_item_dec.rule_id,
            countdown_ms=pre_item_dec.countdown_ms,
            reason=f"context_menu item {final_label!r} blocked by gatekeeper: {pre_item_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    if not is_live:
        return ContextMenuOutcome(
            ok=True,
            status="dry_run",
            target_name=target_name or "<focused>",
            target_source=target_source,
            target_center_norm=target_center,
            selected_path=list(spec.menu_path),
            menu_source_used="dry_run",
            final_center_norm=target_center,
            reason=(
                f"[dry-run] context_menu on {target_name or '<focused>'!r} -> "
                f"{' > '.join(spec.menu_path)}"
            ),
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    # 4. Open the live context menu!
    open_res = await ipc.execute_action(open_action)
    if open_res.blocked_by_emergency_stop or not open_res.ok:
        return ContextMenuOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if open_res.blocked_by_emergency_stop else "denied",
            target_name=target_name,
            target_source=target_source,
            target_center_norm=target_center,
            error_code="emergency_stop_active" if open_res.blocked_by_emergency_stop else "context_menu_open_failed",
            reason=open_res.message or "Failed to open context menu",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=bool(open_res.blocked_by_emergency_stop),
            last_uia=uia0,
        )

    await asyncio.sleep(0.14)
    pop_fn = popup_menu_fn if popup_menu_fn is not None else _default_popup_menu_query
    selected_path: list[str] = []
    menu_source_used = "popup_uia"
    final_center = target_center

    # 5. Walk each level of `spec.menu_path` (hover intermediate submenus, click final leaf)
    for level_idx, seg_label in enumerate(spec.menu_path):
        seg_rx = spec.menu_regexes[level_idx] if level_idx < len(spec.menu_regexes) else None
        is_leaf = level_idx == len(spec.menu_path) - 1
        deadline = time.perf_counter() + (spec.timeout_ms / 1000.0)

        matched_el: UiaElementInfo | None = None
        matched_ocr: Any = None
        level_src = ""

        while True:
            if is_emergency_stopped():
                return ContextMenuOutcome(
                    ok=False,
                    status="blocked_by_emergency_stop",
                    target_name=target_name,
                    target_source=target_source,
                    target_center_norm=target_center,
                    selected_path=selected_path,
                    error_code="emergency_stop_active",
                    reason="Aborted context_menu: EMERGENCY_STOP triggered while selecting menu item",
                    elapsed_ms=_ms(),
                    blocked_by_emergency_stop=True,
                    last_uia=uia0,
                )

            if spec.source in ("auto", "uia"):
                pop_els = await asyncio.to_thread(pop_fn, mon_info, fg_hwnd)
                if pop_els:
                    cand = _select_menu_item_from_elements(pop_els, seg_label, spec.match_mode, seg_rx)
                    if cand is not None:
                        matched_el = cand
                        level_src = "popup_uia"
                        break

                # Secondary UIA check: in-window XAML MenuFlyout items inside foreground HWND
                fg_uia = await ipc.request_uia(max_elements=120)
                new_fg_menu = [
                    e
                    for e in (fg_uia.elements if fg_uia is not None else [])
                    if e.control_type in ("MenuItem", "ListItem") and (e.name, e.bbox_norm) not in pre_menu_sigs
                ]
                if new_fg_menu:
                    cand2 = _select_menu_item_from_elements(new_fg_menu, seg_label, spec.match_mode, seg_rx)
                    if cand2 is not None:
                        matched_el = cand2
                        level_src = "fg_uia"
                        break

            if spec.source in ("auto", "ocr") and ocr_fn is not None:
                prev_f = ipc.frames.peek()
                prev_fid = prev_f.frame_id if prev_f is not None else 0
                await ipc.request_frame()
                fr = await ipc.frames.wait_next(timeout=0.6, min_frame_id=prev_fid)
                if fr is None:
                    fr = ipc.frames.peek()
                b64 = fr.image_base64 if fr is not None else ""
                if b64:
                    ocr_res = await asyncio.to_thread(ocr_fn, b64, 0, mon_info)
                    boxes = getattr(ocr_res, "boxes", None) or []
                    proxy_spec = ClickTextSpec(
                        text=seg_label, source="ocr", match_mode=spec.match_mode, compiled_regex=seg_rx
                    )
                    box, _ = select_best_ocr_match(boxes, proxy_spec)
                    if box is not None:
                        matched_ocr = box
                        level_src = "win_ocr"
                        break

            if time.perf_counter() >= deadline:
                break
            await asyncio.sleep(0.06)

        if matched_el is None and matched_ocr is None:
            dismissed = await _dismiss_menu_cleanly(ipc, depth=level_idx + 1) if spec.dismiss_on_miss else False
            return ContextMenuOutcome(
                ok=False,
                status="menu_item_not_found",
                target_name=target_name,
                target_source=target_source,
                target_center_norm=target_center,
                selected_path=selected_path,
                dismissed=dismissed,
                error_code="context_menu_item_not_found",
                reason=f"context_menu item {seg_label!r} (level {level_idx + 1}/{len(spec.menu_path)}) not found within {spec.timeout_ms} ms",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        if matched_el is not None and not matched_el.is_enabled:
            dismissed = await _dismiss_menu_cleanly(ipc, depth=level_idx + 1) if spec.dismiss_on_miss else False
            return ContextMenuOutcome(
                ok=False,
                status="menu_item_disabled",
                target_name=target_name,
                target_source=target_source,
                target_center_norm=target_center,
                selected_path=selected_path,
                menu_source_used=level_src,
                dismissed=dismissed,
                error_code="context_menu_item_disabled",
                reason=f"context_menu item '{matched_el.name}' is disabled (grayed out); dismissed cleanly",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        if matched_el is not None:
            x1, y1, x2, y2 = matched_el.bbox_norm
            mx = max(0, min(1000, (int(x1) + int(x2)) // 2))
            my = max(0, min(1000, (int(y1) + int(y2)) // 2))
            item_name = matched_el.name or seg_label
            audit_el = matched_el
        else:
            x1, y1, x2, y2 = (int(v) for v in matched_ocr.bbox_norm)
            mx = max(0, min(1000, (x1 + x2) // 2))
            my = max(0, min(1000, (y1 + y2) // 2))
            item_name = str(matched_ocr.text or seg_label)
            audit_el = UiaElementInfo(
                name=item_name,
                control_type="MenuItem",
                automation_id="",
                bbox_norm=(x1, y1, x2, y2),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            )

        # Gatekeeper audit on the ACTUAL matched menu item label before clicking/hovering!
        step_act: ClickAction | MoveAction = (
            ClickAction(x=mx, y=my, button="left", clicks=1) if is_leaf else MoveAction(x=mx, y=my)
        )
        step_dec = gatekeeper.evaluate(
            action=step_act,
            foreground=fg,
            matched_uia=audit_el,
            target_text=item_name,
            session_id=session_id,
            screen_uia=uia0.elements if uia0 is not None else None,
        )
        if step_dec.verdict != GateVerdict.ALLOW:
            dismissed = await _dismiss_menu_cleanly(ipc, depth=level_idx + 1) if spec.dismiss_on_miss else False
            st = "confirmation_required" if step_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
            return ContextMenuOutcome(
                ok=False,
                status=st,
                target_name=target_name,
                target_source=target_source,
                target_center_norm=target_center,
                selected_path=selected_path,
                menu_source_used=level_src,
                dismissed=dismissed,
                error_code=step_dec.rule_id or st,
                tier=step_dec.tier.value,
                rule_id=step_dec.rule_id,
                countdown_ms=step_dec.countdown_ms,
                reason=f"context_menu item {item_name!r} blocked by gatekeeper: {step_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        exec_res = await ipc.execute_action(step_act)
        if exec_res.blocked_by_emergency_stop or not exec_res.ok:
            return ContextMenuOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if exec_res.blocked_by_emergency_stop else "denied",
                target_name=target_name,
                target_source=target_source,
                target_center_norm=target_center,
                selected_path=selected_path,
                menu_source_used=level_src,
                error_code="emergency_stop_active" if exec_res.blocked_by_emergency_stop else "context_menu_exec_failed",
                reason=exec_res.message or "Failed executing context menu action",
                elapsed_ms=_ms(),
                blocked_by_emergency_stop=bool(exec_res.blocked_by_emergency_stop),
                last_uia=uia0,
            )

        selected_path.append(item_name)
        menu_source_used = level_src
        final_center = (mx, my)
        if not is_leaf:
            await asyncio.sleep(spec.submenu_delay_ms / 1000.0)

    elapsed = _ms()
    return ContextMenuOutcome(
        ok=True,
        status="selected",
        target_name=target_name or "<focused>",
        target_source=target_source,
        target_center_norm=target_center,
        selected_path=selected_path,
        menu_source_used=menu_source_used,
        final_center_norm=final_center,
        reason=(
            f"context_menu on {target_name or '<focused>'!r} selected "
            f"{' > '.join(selected_path)!r} via {menu_source_used} in {elapsed:.1f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )

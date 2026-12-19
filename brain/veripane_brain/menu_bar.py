"""22nd Zero-Coordinate Semantic Primitive: `invoke_menu_bar` (Application MenuBar + Submenu Chain).

Opens a Windows desktop application's top MenuBar (e.g., `["文件", "导出"]`, `["编辑", "查找"]`,
`["View", "Word Wrap"]`, `["Help", "About"]`) and deterministically walks cascaded dropdown menus
with ZERO coordinates:

- Pure-`ctypes` COM UIA `MenuBar` (`50010`) discovery (`query_com_uia_menu_bar_items`), skipping
  the title-bar `SystemMenuBar` by default so app menus are never confused with system window menus.
- Built-in Win32 / CJK / WPF / WinUI 3 mnemonic normalization (`normalize_menu_label`):
  `"文件(F)"` -> `"文件"`, `"查找(F)...\tCtrl+F"` -> `"查找"`, `"&File"` -> `"File"`,
  `"Save &As..."` -> `"Save As"`, `"Search && Replace"` -> `"Search & Replace"`, so AI agents
  never need to guess localized accelerator keys or shortcut suffixes!
- Walks cascaded `#32768` Win32 popup menus, WinUI 3 / XAML `MenuFlyout` popups, foreground UIA
  menu items, and offline `Windows.Media.Ocr` fallback.
- Enforces full safety invariants: immediate `EMERGENCY_STOP` abort, Tier-3 hard-deny,
  `PreActionGatekeeper` pre-audit on every requested segment AND post-match audit on the actual
  matched UIA label (blocking dangerous commands like `"删除"` / `"Delete"` / `"格式化"` / `"Format"`
  with zero clicks dispatched), disabled-item detection (`menu_item_disabled`), `open_only` mode,
  and automatic `Esc` dismissal on miss/disabled/deny.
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
    select_best_ocr_match,
)

# Precompiled Win32 / CJK menu mnemonic & ellipsis normalizers
_MNEMONIC_PAREN_RE = re.compile(r"\s*\(&?[A-Za-z0-9]\)\s*$")
_ELLIPSIS_SUFFIX_RE = re.compile(r"(?:\.{3}|…)\s*$")
_SINGLE_AMP_RE = re.compile(r"(?<!&)&(?!&)")


def normalize_menu_label(label: str) -> str:
    """Normalizes Win32/CJK/WPF menu item text by stripping shortcuts, mnemonics, and ellipses.

    Examples:
      - `"文件(F)"` -> `"文件"`
      - `"查找(F)...\\tCtrl+F"` -> `"查找"`
      - `"属性(&P)"` -> `"属性"`
      - `"&File"` -> `"File"`
      - `"Save &As..."` -> `"Save As"`
      - `"Search && Replace"` -> `"Search & Replace"`
    """
    if not label:
        return ""
    s = label.strip()
    if not s:
        return ""
    tab_idx = s.find("\t")
    if tab_idx >= 0:
        s = s[:tab_idx].rstrip()
        if not s:
            return ""

    # Strip trailing ellipsis ("..." or "…") with pure C endswith/slice (zero regex)
    last = s[-1]
    if last == "…":
        s = s[:-1].rstrip()
    elif last == "." and s.endswith("..."):
        s = s[:-3].rstrip()

    # Strip trailing Win32/CJK mnemonic "(F)" or "(&P)" with pure ASCII char checks (zero regex)
    if s and s[-1] == ")":
        n = len(s)
        if n >= 3 and s[-3] == "(" and s[-2].isascii() and s[-2].isalnum():
            s = s[:-3].rstrip()
            if s:
                last2 = s[-1]
                if last2 == "…":
                    s = s[:-1].rstrip()
                elif last2 == "." and s.endswith("..."):
                    s = s[:-3].rstrip()
        elif n >= 4 and s[-4] == "(" and s[-3] == "&" and s[-2].isascii() and s[-2].isalnum():
            s = s[:-4].rstrip()
            if s:
                last2 = s[-1]
                if last2 == "…":
                    s = s[:-1].rstrip()
                elif last2 == "." and s.endswith("..."):
                    s = s[:-3].rstrip()

    if "&" in s:
        if "&&" not in s:
            s = s.replace("&", "").strip()
        else:
            s = _SINGLE_AMP_RE.sub("", s).replace("&&", "&").strip()
    return s


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class MenuBarSpec:
    menu_path: tuple[str, ...]
    source: str = "auto"  # "auto" | "uia" | "ocr"
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    open_only: bool = False
    include_system_menu: bool = False
    timeout_ms: int = 2000
    submenu_delay_ms: int = 220
    dismiss_on_miss: bool = True
    menu_regexes: tuple[re.Pattern[str] | None, ...] = field(default=(), repr=False, compare=False)


_MB_S0 = MenuBarSpec.menu_path.__set__
_MB_S1 = MenuBarSpec.source.__set__
_MB_S2 = MenuBarSpec.match_mode.__set__
_MB_S3 = MenuBarSpec.open_only.__set__
_MB_S4 = MenuBarSpec.include_system_menu.__set__
_MB_S5 = MenuBarSpec.timeout_ms.__set__
_MB_S6 = MenuBarSpec.submenu_delay_ms.__set__
_MB_S7 = MenuBarSpec.dismiss_on_miss.__set__
_MB_S8 = MenuBarSpec.menu_regexes.__set__


def _new_menu_bar_spec(
    menu_path: tuple[str, ...],
    source: str,
    match_mode: str,
    open_only: bool,
    include_system_menu: bool,
    timeout_ms: int,
    submenu_delay_ms: int,
    dismiss_on_miss: bool,
    menu_regexes: tuple[re.Pattern[str] | None, ...],
    _new: Any = _OBJ_NEW,
    _cls: Any = MenuBarSpec,
    _s0: Any = _MB_S0,
    _s1: Any = _MB_S1,
    _s2: Any = _MB_S2,
    _s3: Any = _MB_S3,
    _s4: Any = _MB_S4,
    _s5: Any = _MB_S5,
    _s6: Any = _MB_S6,
    _s7: Any = _MB_S7,
    _s8: Any = _MB_S8,
) -> MenuBarSpec:
    obj = _new(_cls)
    _s0(obj, menu_path)
    _s1(obj, source)
    _s2(obj, match_mode)
    _s3(obj, open_only)
    _s4(obj, include_system_menu)
    _s5(obj, timeout_ms)
    _s6(obj, submenu_delay_ms)
    _s7(obj, dismiss_on_miss)
    _s8(obj, menu_regexes)
    return obj


@dataclass(slots=True)
class MenuBarOutcome:
    ok: bool
    status: str  # "invoked" | "opened" | "dry_run" | "menu_bar_not_found" | "menu_item_not_found" | "menu_item_disabled" | "denied" | "confirmation_required" | "blocked_by_emergency_stop"
    selected_path: list[str] = field(default_factory=list)
    available_top_menus: list[str] = field(default_factory=list)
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
            "selected_path": self.selected_path,
            "available_top_menus": self.available_top_menus,
            "menu_source_used": self.menu_source_used,
            "final_center_norm": list(self.final_center_norm),
            "dismissed": self.dismissed,
            "elapsed_ms": self.elapsed_ms,
        }


_MENU_BAR_ALLOWED = frozenset(
    (
        "kind",
        "menu_path",
        "path",
        "source",
        "match_mode",
        "open_only",
        "include_system_menu",
        "timeout_ms",
        "submenu_delay_ms",
        "dismiss_on_miss",
    )
)
_MENU_NONE_TUPLES: tuple[tuple[None, ...], ...] = tuple((None,) * k for k in range(6))


def parse_menu_bar_spec(raw: dict[str, Any], *, index: int = 0) -> MenuBarSpec:
    """Strictly validates an `invoke_menu_bar` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _MENU_BAR_ALLOWED):
        extra = sorted(raw.keys() - _MENU_BAR_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    mp_raw = raw.get("menu_path")
    p_raw = raw.get("path")
    if mp_raw is not None:
        if p_raw is not None:
            raise ValueError(f"Validation failed at 'actions[{index}]': specify either 'menu_path' or 'path', not both")
        raw_seq = mp_raw
        field_name = "menu_path"
    else:
        raw_seq = p_raw
        field_name = "path"

    if (type(raw_seq) is not list and not isinstance(raw_seq, list)) or not raw_seq or len(raw_seq) > 5:
        raise ValueError(
            f"Validation failed at 'actions[{index}].{field_name}': non-empty list of 1..5 strings required"
        )

    menu_path: list[str] = []
    for j, seg in enumerate(raw_seq):
        if (type(seg) is not str and not isinstance(seg, str)) or not (seg_s := seg.strip()):
            raise ValueError(f"Validation failed at 'actions[{index}].{field_name}[{j}]': non-empty string required")
        menu_path.append(seg_s)

    n_seg = len(menu_path)
    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_menu_bar_spec(
            tuple(menu_path), "auto", "contains", False, False, 2000, 220, True, _MENU_NONE_TUPLES[n_seg]
        )

    source = "auto"
    if "source" in raw:
        source = raw["source"]
        if (type(source) is not str and not isinstance(source, str)) or source not in VALID_CLICK_TEXT_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(VALID_CLICK_TEXT_SOURCES)}"
            )

    match_mode = "contains"
    menu_res_t: tuple[re.Pattern[str] | None, ...] = _MENU_NONE_TUPLES[n_seg]
    if "match_mode" in raw:
        match_mode = raw["match_mode"]
        if (type(match_mode) is not str and not isinstance(match_mode, str)) or match_mode not in VALID_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(VALID_MATCH_MODES)}"
            )
        if match_mode == "regex":
            compiled_list: list[re.Pattern[str] | None] = []
            for j, seg in enumerate(menu_path):
                try:
                    compiled_list.append(re.compile(seg, re.IGNORECASE))
                except re.error as exc:
                    raise ValueError(
                        f"Validation failed at 'actions[{index}].{field_name}[{j}]': invalid regex ({exc})"
                    ) from exc
            menu_res_t = tuple(compiled_list)

    open_only = False
    if "open_only" in raw:
        open_only = raw["open_only"]
        if type(open_only) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].open_only': boolean required")

    inc_sys = False
    if "include_system_menu" in raw:
        inc_sys = raw["include_system_menu"]
        if type(inc_sys) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_system_menu': boolean required")

    timeout_ms = 2000
    if "timeout_ms" in raw:
        v = raw["timeout_ms"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 100 or v > 10000:
            raise ValueError(f"Validation failed at 'actions[{index}].timeout_ms': integer in [100, 10000] required")
        timeout_ms = v if type(v) is int else int(v)

    sub_delay = 220
    if "submenu_delay_ms" in raw:
        v = raw["submenu_delay_ms"]
        if (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 50 or v > 1500:
            raise ValueError(
                f"Validation failed at 'actions[{index}].submenu_delay_ms': integer in [50, 1500] required"
            )
        sub_delay = v if type(v) is int else int(v)

    dismiss = True
    if "dismiss_on_miss" in raw:
        dismiss = raw["dismiss_on_miss"]
        if type(dismiss) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].dismiss_on_miss': boolean required")

    return _new_menu_bar_spec(
        tuple(menu_path),
        source,
        match_mode,
        open_only,
        inc_sys,
        timeout_ms,
        sub_delay,
        dismiss,
        menu_res_t,
    )


def _match_menu_element(
    elements: list[UiaElementInfo],
    target: str,
    match_mode: str,
    compiled_regex: re.Pattern[str] | None,
) -> UiaElementInfo | None:
    """Matches a MenuBar or popup menu item using mnemonic-normalized text scoring."""
    needle_raw = target.strip().lower()
    if not needle_raw:
        return None
    needle_norm = normalize_menu_label(target).lower()
    needle_norm_len = len(needle_norm)
    same_needle = needle_norm == needle_raw
    norm_fn = normalize_menu_label

    best_score = -1
    best_el: UiaElementInfo | None = None

    for el in elements:
        raw_name = el.name
        if not raw_name:
            continue
        raw_name = raw_name.strip()
        if not raw_name:
            continue
        raw_low = raw_name.lower()
        norm_low = norm_fn(raw_name).lower()

        score = -1
        if match_mode == "regex":
            if compiled_regex is not None and (
                compiled_regex.search(raw_name) is not None
                or (norm_low != raw_low and compiled_regex.search(norm_low) is not None)
            ):
                score = 100
        elif match_mode == "exact":
            if norm_low == needle_norm or raw_low == needle_raw:
                score = 120
        else:
            if norm_low == needle_norm or (not same_needle and raw_low == needle_raw) or raw_low == needle_raw:
                score = 120
            elif norm_low.startswith(needle_norm) or raw_low.startswith(needle_raw):
                score = 95
            elif needle_norm and needle_norm in norm_low:
                score = 75
            elif needle_raw in raw_low:
                score = 70

        if score < 0:
            continue

        # Prefer MenuItem over generic Button/Text, and prefer enabled over disabled
        if el.control_type == "MenuItem":
            score += 20
        if el.is_enabled:
            score += 10
        # Slight tie-breaker for shorter/tighter exact label match
        diff = abs(len(norm_low) - needle_norm_len)
        score -= 15 if diff > 15 else diff

        if score > best_score:
            best_score = score
            best_el = el
            if best_score == 150:
                return best_el

    return best_el


def _default_menu_bar_query(hwnd: int, monitor: Any, include_system_menu: bool) -> list[UiaElementInfo]:
    if hwnd <= 0 or monitor is None:
        return []
    try:
        from veripane_core_py.uia import query_com_uia_menu_bar_items

        return query_com_uia_menu_bar_items(hwnd, monitor, include_system_menu=include_system_menu, max_items=40)
    except Exception:
        return []


def _default_popup_menu_query(monitor: Any, fg_hwnd: int) -> list[UiaElementInfo]:
    if monitor is None:
        return []
    try:
        from veripane_core_py.uia import query_popup_menu_elements

        return query_popup_menu_elements(monitor, fg_hwnd=fg_hwnd, max_elements=80)
    except Exception:
        return []


async def _dismiss_menu_cleanly(ipc: Any, depth: int = 2) -> bool:
    try:
        for _ in range(max(1, min(depth, 3))):
            await ipc.execute_action(HotkeyAction(keys=["esc"]))
            await asyncio.sleep(0.04)
        return True
    except Exception:
        return False


async def execute_invoke_menu_bar(
    spec: MenuBarSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    menu_bar_fn: Callable[[int, Any, bool], list[UiaElementInfo]] | None = None,
    popup_menu_fn: Callable[[Any, int], list[UiaElementInfo]] | None = None,
) -> MenuBarOutcome:
    """Opens an application's top MenuBar item and walks `spec.menu_path` safely."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return MenuBarOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked invoke_menu_bar: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    uia0 = await ipc.request_uia(max_elements=100)
    fg = uia0.foreground if uia0 is not None else None
    fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0
    mon_info = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None

    # 1. Pre-audit EVERY requested path segment via Gatekeeper BEFORE opening any menu!
    #    Catches Tier-3 blacklisted processes/titles AND dangerous leaf commands (e.g. Delete/Format/Send)
    #    with zero clicks dispatched — in BOTH Dry-Run and Live modes!
    for seg in spec.menu_path:
        pre_dec = gatekeeper.evaluate(
            action=ClickAction(x=50, y=50, button="left", clicks=1),
            foreground=fg,
            matched_uia=UiaElementInfo(
                name=seg,
                control_type="MenuItem",
                automation_id="",
                bbox_norm=(40, 40, 80, 60),
                bbox_px=(0, 0, 0, 0),
                is_enabled=True,
            ),
            target_text=seg,
            session_id=session_id,
            screen_uia=uia0.elements if uia0 is not None else None,
        )
        if pre_dec.verdict != GateVerdict.ALLOW:
            st = "confirmation_required" if pre_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
            return MenuBarOutcome(
                ok=False,
                status=st,
                error_code=pre_dec.rule_id or st,
                tier=pre_dec.tier.value,
                rule_id=pre_dec.rule_id,
                countdown_ms=pre_dec.countdown_ms,
                reason=f"invoke_menu_bar item {seg!r} blocked by gatekeeper: {pre_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

    # 2. Discover top-level MenuBar items (COM UIA MenuBar first, then foreground snapshot fallback)
    mb_fn = menu_bar_fn if menu_bar_fn is not None else _default_menu_bar_query
    top_items: list[UiaElementInfo] = []
    top_source = "com_uia_menu_bar"

    if spec.source in ("auto", "uia"):
        if fg_hwnd > 0 or menu_bar_fn is not None:
            top_items = await asyncio.to_thread(mb_fn, fg_hwnd, mon_info, spec.include_system_menu)
        if not top_items and uia0 is not None and uia0.elements:
            top_items = [
                e
                for e in uia0.elements
                if e.control_type == "MenuItem"
                and (e.name or "").strip()
                and (
                    spec.include_system_menu
                    or (e.name.strip().lower() not in ("system", "系统") and (e.automation_id or "").lower() != "systemmenubar")
                )
            ]
            if top_items:
                top_source = "fg_uia"

    available_top = [normalize_menu_label(e.name) or e.name for e in top_items[:20]]
    top_seg = spec.menu_path[0]
    top_rx = spec.menu_regexes[0] if spec.menu_regexes else None

    top_el: UiaElementInfo | None = _match_menu_element(top_items, top_seg, spec.match_mode, top_rx) if top_items else None
    top_ocr: Any = None

    if top_el is None and spec.source in ("auto", "ocr") and ocr_fn is not None:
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
            # Top menu bars live in the upper 22% of the screen
            upper_boxes = [b for b in boxes if getattr(b, "bbox_norm", (0, 999, 0, 999))[1] <= 220] or boxes
            proxy_spec = ClickTextSpec(text=top_seg, source="ocr", match_mode=spec.match_mode, compiled_regex=top_rx)
            box, _ = select_best_ocr_match(upper_boxes, proxy_spec)
            if box is not None:
                top_ocr = box
                top_source = "win_ocr"

    if not is_live:
        matched_top_name = (
            top_el.name
            if top_el is not None
            else (str(top_ocr.text) if top_ocr is not None else top_seg)
        )
        return MenuBarOutcome(
            ok=True,
            status="dry_run",
            selected_path=[matched_top_name, *spec.menu_path[1:]],
            available_top_menus=available_top,
            menu_source_used="dry_run" if (top_el is None and top_ocr is None) else top_source,
            final_center_norm=(
                ((top_el.bbox_norm[0] + top_el.bbox_norm[2]) // 2, (top_el.bbox_norm[1] + top_el.bbox_norm[3]) // 2)
                if top_el is not None
                else (50, 50)
            ),
            reason=f"[dry-run] invoke_menu_bar {' > '.join(spec.menu_path)}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    if top_el is None and top_ocr is None:
        return MenuBarOutcome(
            ok=False,
            status="menu_bar_not_found" if not top_items else "menu_item_not_found",
            available_top_menus=available_top,
            error_code="menu_bar_not_found" if not top_items else "menu_bar_item_not_found",
            reason=(
                f"invoke_menu_bar: no MenuBar items found on foreground window"
                if not top_items
                else f"invoke_menu_bar top menu {top_seg!r} not found (available: {available_top})"
            ),
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    if top_el is not None and not top_el.is_enabled:
        return MenuBarOutcome(
            ok=False,
            status="menu_item_disabled",
            available_top_menus=available_top,
            menu_source_used=top_source,
            error_code="menu_bar_item_disabled",
            reason=f"invoke_menu_bar top menu '{top_el.name}' is disabled",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    # Record ALL pre-existing foreground element signatures so in-window MenuFlyout detection
    # never mistakes pre-existing window buttons/controls for newly opened dropdown items
    pre_menu_sigs: set[tuple[str, str, tuple[int, int, int, int]]] = {
        (e.control_type, e.name, e.bbox_norm)
        for e in (*(uia0.elements if uia0 is not None else []), *top_items)
    }

    if top_el is not None:
        x1, y1, x2, y2 = top_el.bbox_norm
        tx = max(0, min(1000, (int(x1) + int(x2)) // 2))
        ty = max(0, min(1000, (int(y1) + int(y2)) // 2))
        top_name = top_el.name or top_seg
        top_audit_el = top_el
    else:
        x1, y1, x2, y2 = (int(v) for v in top_ocr.bbox_norm)
        tx = max(0, min(1000, (x1 + x2) // 2))
        ty = max(0, min(1000, (y1 + y2) // 2))
        top_name = str(top_ocr.text or top_seg)
        top_audit_el = UiaElementInfo(
            name=top_name,
            control_type="MenuItem",
            automation_id="",
            bbox_norm=(x1, y1, x2, y2),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )

    # Post-match Gatekeeper audit on the real matched top-level MenuItem label
    top_act = ClickAction(x=tx, y=ty, button="left", clicks=1)
    top_dec = gatekeeper.evaluate(
        action=top_act,
        foreground=fg,
        matched_uia=top_audit_el,
        target_text=top_name,
        session_id=session_id,
        screen_uia=uia0.elements if uia0 is not None else None,
    )
    if top_dec.verdict != GateVerdict.ALLOW:
        st = "confirmation_required" if top_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION else "denied"
        return MenuBarOutcome(
            ok=False,
            status=st,
            available_top_menus=available_top,
            menu_source_used=top_source,
            error_code=top_dec.rule_id or st,
            tier=top_dec.tier.value,
            rule_id=top_dec.rule_id,
            countdown_ms=top_dec.countdown_ms,
            reason=f"invoke_menu_bar top menu {top_name!r} blocked by gatekeeper: {top_dec.reason}",
            elapsed_ms=_ms(),
            last_uia=uia0,
        )

    # 3. Click the top MenuBar item to open its dropdown (or execute 1-segment command)!
    open_res = await ipc.execute_action(top_act)
    if open_res.blocked_by_emergency_stop or not open_res.ok:
        return MenuBarOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if open_res.blocked_by_emergency_stop else "denied",
            available_top_menus=available_top,
            menu_source_used=top_source,
            error_code="emergency_stop_active" if open_res.blocked_by_emergency_stop else "menu_bar_open_failed",
            reason=open_res.message or "Failed clicking top MenuBar item",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=bool(open_res.blocked_by_emergency_stop),
            last_uia=uia0,
        )

    selected_path: list[str] = [top_name]
    final_center = (tx, ty)
    menu_source_used = top_source

    if len(spec.menu_path) == 1:
        elapsed = _ms()
        return MenuBarOutcome(
            ok=True,
            status="opened" if spec.open_only else "invoked",
            selected_path=selected_path,
            available_top_menus=available_top,
            menu_source_used=menu_source_used,
            final_center_norm=final_center,
            reason=f"invoke_menu_bar {'opened' if spec.open_only else 'invoked'} {top_name!r} via {menu_source_used} in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
            last_uia=uia0,
        )

    await asyncio.sleep(0.14)
    pop_fn = popup_menu_fn if popup_menu_fn is not None else _default_popup_menu_query

    # 4. Walk cascaded dropdown / submenu levels `menu_path[1:]`
    for level_idx in range(1, len(spec.menu_path)):
        seg_label = spec.menu_path[level_idx]
        seg_rx = spec.menu_regexes[level_idx] if level_idx < len(spec.menu_regexes) else None
        is_leaf = level_idx == len(spec.menu_path) - 1
        deadline = time.perf_counter() + (spec.timeout_ms / 1000.0)

        matched_el: UiaElementInfo | None = None
        matched_ocr: Any = None
        level_src = ""

        while True:
            if is_emergency_stopped():
                return MenuBarOutcome(
                    ok=False,
                    status="blocked_by_emergency_stop",
                    selected_path=selected_path,
                    available_top_menus=available_top,
                    menu_source_used=menu_source_used,
                    error_code="emergency_stop_active",
                    reason="Aborted invoke_menu_bar: EMERGENCY_STOP triggered while walking menu",
                    elapsed_ms=_ms(),
                    blocked_by_emergency_stop=True,
                    last_uia=uia0,
                )

            if spec.source in ("auto", "uia"):
                pop_els = await asyncio.to_thread(pop_fn, mon_info, fg_hwnd)
                if pop_els:
                    cand = _match_menu_element(pop_els, seg_label, spec.match_mode, seg_rx)
                    if cand is not None:
                        matched_el = cand
                        level_src = "popup_uia"
                        break

                fg_uia = await ipc.request_uia(max_elements=140)
                new_fg_menu = [
                    e
                    for e in (fg_uia.elements if fg_uia is not None else [])
                    if e.control_type in ("MenuItem", "ListItem")
                    and (e.control_type, e.name, e.bbox_norm) not in pre_menu_sigs
                ]
                if new_fg_menu:
                    cand2 = _match_menu_element(new_fg_menu, seg_label, spec.match_mode, seg_rx)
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
            return MenuBarOutcome(
                ok=False,
                status="menu_item_not_found",
                selected_path=selected_path,
                available_top_menus=available_top,
                menu_source_used=menu_source_used,
                dismissed=dismissed,
                error_code="menu_bar_item_not_found",
                reason=(
                    f"invoke_menu_bar item {seg_label!r} (level {level_idx + 1}/{len(spec.menu_path)}) "
                    f"not found within {spec.timeout_ms} ms"
                ),
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        if matched_el is not None and not matched_el.is_enabled:
            dismissed = await _dismiss_menu_cleanly(ipc, depth=level_idx + 1) if spec.dismiss_on_miss else False
            return MenuBarOutcome(
                ok=False,
                status="menu_item_disabled",
                selected_path=selected_path,
                available_top_menus=available_top,
                menu_source_used=level_src,
                dismissed=dismissed,
                error_code="menu_bar_item_disabled",
                reason=f"invoke_menu_bar item '{matched_el.name}' is disabled (grayed out); dismissed cleanly",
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

        should_click = is_leaf and not spec.open_only
        step_act: ClickAction | MoveAction = (
            ClickAction(x=mx, y=my, button="left", clicks=1) if should_click else MoveAction(x=mx, y=my)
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
            return MenuBarOutcome(
                ok=False,
                status=st,
                selected_path=selected_path,
                available_top_menus=available_top,
                menu_source_used=level_src,
                dismissed=dismissed,
                error_code=step_dec.rule_id or st,
                tier=step_dec.tier.value,
                rule_id=step_dec.rule_id,
                countdown_ms=step_dec.countdown_ms,
                reason=f"invoke_menu_bar item {item_name!r} blocked by gatekeeper: {step_dec.reason}",
                elapsed_ms=_ms(),
                last_uia=uia0,
            )

        exec_res = await ipc.execute_action(step_act)
        if exec_res.blocked_by_emergency_stop or not exec_res.ok:
            return MenuBarOutcome(
                ok=False,
                status="blocked_by_emergency_stop" if exec_res.blocked_by_emergency_stop else "denied",
                selected_path=selected_path,
                available_top_menus=available_top,
                menu_source_used=level_src,
                error_code="emergency_stop_active" if exec_res.blocked_by_emergency_stop else "menu_bar_exec_failed",
                reason=exec_res.message or "Failed executing menu bar action",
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
    final_status = "opened" if spec.open_only else "invoked"
    return MenuBarOutcome(
        ok=True,
        status=final_status,
        selected_path=selected_path,
        available_top_menus=available_top,
        menu_source_used=menu_source_used,
        final_center_norm=final_center,
        reason=(
            f"invoke_menu_bar {final_status} {' > '.join(selected_path)!r} "
            f"via {menu_source_used} in {elapsed:.1f} ms"
        ),
        elapsed_ms=elapsed,
        last_uia=uia0,
    )

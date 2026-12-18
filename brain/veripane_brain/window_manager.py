"""Desktop window inventory & gatekeeper-protected window switching (`kind: "focus_window"`).

Lets external AI agents inspect all visible/minimized top-level Windows (with multi-monitor
awareness and automatic Tier-3 title redaction) via `screen_observe(include_windows=True)` and
deterministically switch foreground focus inside `desktop_perform_actions` without blind
Alt+Tab guessing — while enforcing full 4-tier safety gating (Tier-3 hard deny, Tier-1 session
requirement for guarded apps, and real-time `EMERGENCY_STOP` checks).
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import sys
import time
from dataclasses import asdict, dataclass
from typing import Any, Callable

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, MonitorInfo

IS_WINDOWS = sys.platform == "win32"

_GWL_EXSTYLE = -20
_WS_EX_TOOLWINDOW = 0x00000080
_WS_EX_APPWINDOW = 0x00040000

_INTERNAL_VERIPANE_TITLES = (
    "veripane overlay",
    "veripane 本地急停控制条",
    "veripane 本地安全授权确认",
)

_FRIENDLY_PROCESS_ALIASES: dict[str, set[str]] = {
    "calculator": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calculatorapp": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calculatorapp.exe": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calc": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "计算器": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "notepad": {"notepad.exe"},
    "记事本": {"notepad.exe"},
    "edge": {"msedge.exe"},
    "msedge": {"msedge.exe"},
    "paint": {"mspaint.exe"},
    "画图": {"mspaint.exe"},
    "charmap": {"charmap.exe"},
    "字符映射表": {"charmap.exe"},
    "msinfo32": {"msinfo32.exe"},
    "系统信息": {"msinfo32.exe"},
}


@dataclass(frozen=True)
class WindowEntry:
    hwnd: int
    pid: int
    process_name: str
    window_title: str
    bbox_norm: tuple[int, int, int, int]
    is_minimized: bool
    is_foreground: bool
    monitor_index: int = 0
    blocked_tier3: bool = False
    requires_session_tier1: bool = False
    raw_title: str = ""  # Internal unredacted title for gatekeeper checks (omitted from public dict!)

    def to_public_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("raw_title", None)
        return d


@dataclass(frozen=True)
class FocusWindowSpec:
    hwnd: int | None = None
    process_name: str = ""
    title_contains: str = ""
    restore_minimized: bool = True
    timeout_ms: int = 1500


@dataclass
class FocusWindowOutcome:
    ok: bool
    status: str  # "focused" | "window_not_found" | "denied" | "blocked_by_emergency_stop" | "focus_timeout"
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    target: dict[str, Any] | None = None


def parse_focus_window_spec(raw: dict[str, Any], *, index: int = 0) -> FocusWindowSpec:
    """Strictly validates a `focus_window` action item before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {"kind", "hwnd", "process_name", "title_contains", "restore_minimized", "timeout_ms"}
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    hwnd_raw = raw.get("hwnd")
    hwnd: int | None = None
    if hwnd_raw is not None:
        if not isinstance(hwnd_raw, int) or isinstance(hwnd_raw, bool) or hwnd_raw <= 0:
            raise ValueError(f"Validation failed at '{prefix}.hwnd': must be a positive integer")
        hwnd = int(hwnd_raw)

    proc_raw = raw.get("process_name", "")
    if proc_raw is None:
        proc_raw = ""
    if not isinstance(proc_raw, str):
        raise ValueError(f"Validation failed at '{prefix}.process_name': must be a string")
    proc_name = proc_raw.strip()

    title_raw = raw.get("title_contains", "")
    if title_raw is None:
        title_raw = ""
    if not isinstance(title_raw, str):
        raise ValueError(f"Validation failed at '{prefix}.title_contains': must be a string")
    title_contains = title_raw.strip()

    if hwnd is None and not proc_name and not title_contains:
        raise ValueError(
            f"Validation failed at '{prefix}': provide at least one of 'hwnd', 'process_name', or 'title_contains'"
        )

    restore = raw.get("restore_minimized", True)
    if not isinstance(restore, bool):
        raise ValueError(f"Validation failed at '{prefix}.restore_minimized': must be boolean")

    timeout_ms = raw.get("timeout_ms", 1500)
    if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) or timeout_ms < 100 or timeout_ms > 10000:
        raise ValueError(
            f"Validation failed at '{prefix}.timeout_ms': must be integer in [100, 10000], got {timeout_ms!r}"
        )

    return FocusWindowSpec(
        hwnd=hwnd,
        process_name=proc_name,
        title_contains=title_contains,
        restore_minimized=restore,
        timeout_ms=int(timeout_ms),
    )


def _is_tier3_window(
    fg: ForegroundWindowInfo, gatekeeper: PreActionGatekeeper | None
) -> bool:
    if gatekeeper is None:
        return False
    dec = gatekeeper.evaluate(action=ClickAction(x=500, y=500), foreground=fg, session_id="")
    return dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH


def _match_process_filter(want_proc: str, entry: WindowEntry) -> bool:
    want = want_proc.strip().lower()
    if not want:
        return True
    have = (entry.process_name or "").strip().lower()
    have_stem = have[:-4] if have.endswith(".exe") else have
    want_stem = want[:-4] if want.endswith(".exe") else want
    title_low = (entry.raw_title or entry.window_title or "").lower()

    if want in _FRIENDLY_PROCESS_ALIASES:
        allowed = _FRIENDLY_PROCESS_ALIASES[want]
        if have in allowed:
            if have == "applicationframehost.exe":
                if want in ("calculator", "calculatorapp", "calculatorapp.exe", "calc", "计算器"):
                    return "calculator" in title_low or "计算器" in title_low
                return want_stem in title_low
            return True
        return False

    if have == want or have_stem == want_stem:
        return True
    if have == "applicationframehost.exe" and want_stem and want_stem in title_low:
        return True
    return False


def match_window_entry(spec: FocusWindowSpec, windows: list[WindowEntry]) -> WindowEntry | None:
    """Finds the best matching desktop window (prefers visible non-minimized windows)."""
    candidates: list[WindowEntry] = []
    title_want = spec.title_contains.lower()
    for w in windows:
        if spec.hwnd is not None and int(w.hwnd) != int(spec.hwnd):
            continue
        if spec.process_name and not _match_process_filter(spec.process_name, w):
            continue
        if title_want:
            cand_title = (w.raw_title or w.window_title or "").lower()
            if title_want not in cand_title:
                continue
        candidates.append(w)

    if not candidates:
        return None
    # Prefer foreground -> visible non-minimized -> minimized
    candidates.sort(key=lambda c: (not c.is_foreground, c.is_minimized))
    return candidates[0]


def list_desktop_windows(
    monitor: MonitorInfo | None,
    *,
    monitors: list[MonitorInfo] | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    auth_manager: AuthorizationManager | None = None,
    max_windows: int = 30,
) -> list[WindowEntry]:
    """Enumerates visible & minimized user top-level Windows with Tier-3 title redaction."""
    if not IS_WINDOWS:
        return []
    try:
        from veripane_core_py.dpi import query_monitors
        from veripane_core_py.uia import get_window_info, get_window_rect
    except Exception:
        return []

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL
    user32.IsIconic.argtypes = [wintypes.HWND]
    user32.IsIconic.restype = wintypes.BOOL
    user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetWindowLongW.restype = ctypes.c_long
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL

    all_mons = list(monitors) if monitors else []
    if not all_mons:
        try:
            all_mons = [MonitorInfo(**m.model_dump()) for m in query_monitors()]
        except Exception:
            all_mons = [monitor] if monitor is not None else []
    primary = monitor or (all_mons[0] if all_mons else None)
    fg_hwnd = int(user32.GetForegroundWindow() or 0)

    entries: list[WindowEntry] = []

    @WNDENUMPROC
    def _cb(hwnd_val: int, _lp: int) -> bool:
        h = int(hwnd_val)
        if not user32.IsWindowVisible(h):
            return True
        ex_style = int(user32.GetWindowLongW(h, _GWL_EXSTYLE))
        if (ex_style & _WS_EX_TOOLWINDOW) and not (ex_style & _WS_EX_APPWINDOW):
            return True
        info = get_window_info(h)
        if info is None or not (info.window_title or "").strip():
            return True
        t_low = info.window_title.strip().lower()
        if any(it in t_low for it in _INTERNAL_VERIPANE_TITLES):
            return True
        if info.process_name.lower() in ("textinputhost.exe", "shellexperiencehost.exe"):
            return True

        minimized = bool(user32.IsIconic(h))
        rc = get_window_rect(h)
        if not minimized:
            if rc is None or (rc[2] - rc[0]) < 80 or (rc[3] - rc[1]) < 60:
                return True

        # Determine which monitor contains the window center
        mon_idx = 0
        bbox_norm = (0, 0, 0, 0)
        if rc is not None and not minimized and primary is not None:
            cx = (rc[0] + rc[2]) // 2
            cy = (rc[1] + rc[3]) // 2
            ref_mon = primary
            for m in all_mons:
                if m.left <= cx < (m.left + m.width) and m.top <= cy < (m.top + m.height):
                    mon_idx = int(m.index)
                    ref_mon = m
                    break
            nx1 = max(0, min(1000, int(round((rc[0] - ref_mon.left) * 1000.0 / max(1, ref_mon.width)))))
            ny1 = max(0, min(1000, int(round((rc[1] - ref_mon.top) * 1000.0 / max(1, ref_mon.height)))))
            nx2 = max(nx1, min(1000, int(round((rc[2] - ref_mon.left) * 1000.0 / max(1, ref_mon.width)))))
            ny2 = max(ny1, min(1000, int(round((rc[3] - ref_mon.top) * 1000.0 / max(1, ref_mon.height)))))
            bbox_norm = (nx1, ny1, nx2, ny2)

        fg_model = ForegroundWindowInfo(
            hwnd=h, pid=int(info.pid), process_name=info.process_name, window_title=info.window_title
        )
        t3 = _is_tier3_window(fg_model, gatekeeper)
        t1 = bool(auth_manager and auth_manager.is_guarded_app(info.process_name))
        public_title = "[REDACTED Tier-3 Window]" if t3 else info.window_title
        entries.append(
            WindowEntry(
                hwnd=h,
                pid=int(info.pid),
                process_name=info.process_name,
                window_title=public_title,
                bbox_norm=bbox_norm,
                is_minimized=minimized,
                is_foreground=(h == fg_hwnd),
                monitor_index=mon_idx,
                blocked_tier3=t3,
                requires_session_tier1=t1,
                raw_title=info.window_title,
            )
        )
        return True

    user32.EnumWindows(_cb, 0)
    entries.sort(key=lambda e: (not e.is_foreground, e.is_minimized, e.process_name.lower()))
    return entries[: max(1, min(100, int(max_windows)))]


def _default_win32_focus(hwnd: int) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        from veripane_core_py.uia import focus_window

        return bool(focus_window(int(hwnd)))
    except Exception:
        return False


def _default_win32_get_fg_hwnd() -> int:
    if not IS_WINDOWS:
        return 0
    try:
        u32 = ctypes.WinDLL("user32", use_last_error=True)
        u32.GetForegroundWindow.argtypes = []
        u32.GetForegroundWindow.restype = wintypes.HWND
        return int(u32.GetForegroundWindow() or 0)
    except Exception:
        return 0


async def execute_focus_window(
    spec: FocusWindowSpec,
    *,
    windows: list[WindowEntry],
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    focus_fn: Callable[[int], bool] | None = None,
    get_fg_hwnd_fn: Callable[[], int] | None = None,
) -> FocusWindowOutcome:
    """Focuses the target desktop window after strict E-Stop + 4-tier Gatekeeper verification."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return FocusWindowOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked focus_window: EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    target = match_window_entry(spec, windows)
    if target is None:
        return FocusWindowOutcome(
            ok=False,
            status="window_not_found",
            error_code="window_not_found",
            reason=(
                f"No open window matched selector (hwnd={spec.hwnd}, "
                f"process_name={spec.process_name!r}, title_contains={spec.title_contains!r})"
            ),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    # Safety Gate: ALWAYS evaluate target window against full 4-tier Gatekeeper BEFORE focusing!
    cand_fg = ForegroundWindowInfo(
        hwnd=target.hwnd,
        pid=target.pid,
        process_name=target.process_name,
        window_title=target.raw_title or target.window_title,
    )
    decision = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=cand_fg,
        session_id=session_id,
    )
    if decision.verdict != GateVerdict.ALLOW:
        return FocusWindowOutcome(
            ok=False,
            status="denied",
            error_code=decision.rule_id or "gatekeeper_denied",
            tier=decision.tier.value,
            rule_id=decision.rule_id,
            reason=decision.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    if target.is_minimized and not spec.restore_minimized:
        return FocusWindowOutcome(
            ok=False,
            status="window_minimized",
            error_code="window_minimized",
            tier=decision.tier.value,
            reason=f"Target window '{target.process_name}' is minimized and restore_minimized=False",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    if not is_live:
        return FocusWindowOutcome(
            ok=True,
            status="focused",
            tier=decision.tier.value,
            reason=f"[dry-run] Would focus window '{target.process_name}' (hwnd={target.hwnd})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    do_focus = focus_fn or _default_win32_focus
    read_fg = get_fg_hwnd_fn or _default_win32_get_fg_hwnd
    deadline = t0 + (spec.timeout_ms / 1000.0)
    focused = False
    while time.perf_counter() < deadline:
        if is_emergency_stopped():
            return FocusWindowOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=decision.tier.value,
                reason="Aborted focus_window mid-retry: EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                target=target.to_public_dict(),
            )
        if await asyncio.to_thread(do_focus, target.hwnd) or read_fg() == int(target.hwnd):
            focused = True
            break
        await asyncio.sleep(0.03)

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    if not focused:
        return FocusWindowOutcome(
            ok=False,
            status="focus_timeout",
            error_code="focus_window_timeout",
            tier=decision.tier.value,
            reason=f"Failed to bring '{target.process_name}' (hwnd={target.hwnd}) to foreground within {spec.timeout_ms}ms",
            elapsed_ms=elapsed,
            target=target.to_public_dict(),
        )
    return FocusWindowOutcome(
        ok=True,
        status="focused",
        tier=decision.tier.value,
        reason=f"Focused '{target.process_name}' ({target.window_title}) in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
        target=target.to_public_dict(),
    )

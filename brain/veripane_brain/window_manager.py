"""Desktop window inventory & gatekeeper-protected window lifecycle (`launch_app`, `focus_window`, `close_window`).

Lets external AI agents inspect all visible/minimized top-level Windows (with multi-monitor
awareness and automatic Tier-3 title redaction) via `screen_observe(include_windows=True)` and
deterministically launch, focus, or gracefully close target windows inside `desktop_perform_actions`
without blind Alt+Tab / Alt+F4 guessing — while enforcing full 4-tier safety gating (Tier-3 hard
deny, Tier-2 confirmation on high-risk binaries/args, Tier-1 session requirement for guarded apps,
and real-time `EMERGENCY_STOP` checks).
"""

from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import ClickAction, ForegroundWindowInfo, MonitorInfo, TypeTextAction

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

# Installer / uninstaller binaries requiring local confirmation under danger class 5 (`install_uninstall`)
_INSTALLER_LAUNCH_BINARIES = frozenset(
    {
        "msiexec",
        "msiexec.exe",
        "setup",
        "setup.exe",
        "uninstall",
        "uninstall.exe",
        "unins000",
        "unins000.exe",
        "winget",
        "winget.exe",
    }
)

# High-risk shell / script-host / destructive admin binaries that ALWAYS require Tier-2 confirmation!
_HIGH_RISK_LAUNCH_BINARIES = frozenset(
    {
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "cmd",
        "cmd.exe",
        "wscript",
        "wscript.exe",
        "cscript",
        "cscript.exe",
        "mshta",
        "mshta.exe",
        "rundll32",
        "rundll32.exe",
        "regsvr32",
        "regsvr32.exe",
        "diskpart",
        "diskpart.exe",
        "bcdedit",
        "bcdedit.exe",
        "format",
        "format.com",
        "shutdown",
        "shutdown.exe",
        "wt",
        "wt.exe",
        "bash",
        "bash.exe",
        "wsl",
        "wsl.exe",
    }
)

# Friendly app registry: alias -> (executable_to_spawn, process_filter_for_window_match, canonical_proc_for_gatekeeper)
_LAUNCH_APP_ALIASES: dict[str, tuple[str, str, str]] = {
    "notepad": ("notepad.exe", "notepad.exe", "notepad.exe"),
    "notepad.exe": ("notepad.exe", "notepad.exe", "notepad.exe"),
    "记事本": ("notepad.exe", "notepad.exe", "notepad.exe"),
    "calculator": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "calc": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "calc.exe": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "calculatorapp": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "calculatorapp.exe": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "计算器": ("calc.exe", "calculator", "CalculatorApp.exe"),
    "paint": ("mspaint.exe", "mspaint.exe", "mspaint.exe"),
    "mspaint": ("mspaint.exe", "mspaint.exe", "mspaint.exe"),
    "mspaint.exe": ("mspaint.exe", "mspaint.exe", "mspaint.exe"),
    "画图": ("mspaint.exe", "mspaint.exe", "mspaint.exe"),
    "charmap": ("charmap.exe", "charmap.exe", "charmap.exe"),
    "charmap.exe": ("charmap.exe", "charmap.exe", "charmap.exe"),
    "字符映射表": ("charmap.exe", "charmap.exe", "charmap.exe"),
    "msinfo32": ("msinfo32.exe", "msinfo32.exe", "msinfo32.exe"),
    "msinfo32.exe": ("msinfo32.exe", "msinfo32.exe", "msinfo32.exe"),
    "系统信息": ("msinfo32.exe", "msinfo32.exe", "msinfo32.exe"),
    "edge": ("msedge.exe", "msedge.exe", "msedge.exe"),
    "msedge": ("msedge.exe", "msedge.exe", "msedge.exe"),
    "msedge.exe": ("msedge.exe", "msedge.exe", "msedge.exe"),
    "explorer": ("explorer.exe", "explorer.exe", "explorer.exe"),
    "explorer.exe": ("explorer.exe", "explorer.exe", "explorer.exe"),
    "资源管理器": ("explorer.exe", "explorer.exe", "explorer.exe"),
}


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class LaunchAppSpec:
    app: str
    args: tuple[str, ...] = ()
    reuse_existing: bool = True
    wait_ms: int = 5000
    focus: bool = True


_LA_S0 = LaunchAppSpec.app.__set__
_LA_S1 = LaunchAppSpec.args.__set__
_LA_S2 = LaunchAppSpec.reuse_existing.__set__
_LA_S3 = LaunchAppSpec.wait_ms.__set__
_LA_S4 = LaunchAppSpec.focus.__set__


def _new_launch_app_spec(
    app: str,
    args: tuple[str, ...],
    reuse_existing: bool,
    wait_ms: int,
    focus: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = LaunchAppSpec,
    _s0: Any = _LA_S0,
    _s1: Any = _LA_S1,
    _s2: Any = _LA_S2,
    _s3: Any = _LA_S3,
    _s4: Any = _LA_S4,
) -> LaunchAppSpec:
    obj = _new(_cls)
    _s0(obj, app)
    _s1(obj, args)
    _s2(obj, reuse_existing)
    _s3(obj, wait_ms)
    _s4(obj, focus)
    return obj


@dataclass(slots=True)
class LaunchAppOutcome:
    ok: bool
    status: str  # "launched" | "reused_existing" | "dry_run" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "launch_failed" | "launch_timeout"
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    pid: int | None = None
    executable: str = ""
    target: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "executable": self.executable,
            "pid": self.pid,
            "elapsed_ms": self.elapsed_ms,
            "target": self.target,
        }


@dataclass(frozen=True, slots=True)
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
        return {
            "hwnd": self.hwnd,
            "pid": self.pid,
            "process_name": self.process_name,
            "window_title": self.window_title,
            "bbox_norm": self.bbox_norm,
            "is_minimized": self.is_minimized,
            "is_foreground": self.is_foreground,
            "monitor_index": self.monitor_index,
            "blocked_tier3": self.blocked_tier3,
            "requires_session_tier1": self.requires_session_tier1,
        }


@dataclass(frozen=True, slots=True)
class FocusWindowSpec:
    hwnd: int | None = None
    process_name: str = ""
    title_contains: str = ""
    restore_minimized: bool = True
    timeout_ms: int = 1500


_FW_S0 = FocusWindowSpec.hwnd.__set__
_FW_S1 = FocusWindowSpec.process_name.__set__
_FW_S2 = FocusWindowSpec.title_contains.__set__
_FW_S3 = FocusWindowSpec.restore_minimized.__set__
_FW_S4 = FocusWindowSpec.timeout_ms.__set__


def _new_focus_window_spec(
    hwnd: int | None,
    process_name: str,
    title_contains: str,
    restore_minimized: bool,
    timeout_ms: int,
    _new: Any = _OBJ_NEW,
    _cls: Any = FocusWindowSpec,
    _s0: Any = _FW_S0,
    _s1: Any = _FW_S1,
    _s2: Any = _FW_S2,
    _s3: Any = _FW_S3,
    _s4: Any = _FW_S4,
) -> FocusWindowSpec:
    obj = _new(_cls)
    _s0(obj, hwnd)
    _s1(obj, process_name)
    _s2(obj, title_contains)
    _s3(obj, restore_minimized)
    _s4(obj, timeout_ms)
    return obj


@dataclass(slots=True)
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


_FOCUS_WINDOW_ALLOWED = frozenset(
    ("kind", "hwnd", "process_name", "title_contains", "restore_minimized", "timeout_ms")
)


def parse_focus_window_spec(raw: dict[str, Any], *, index: int = 0) -> FocusWindowSpec:
    """Strictly validates a `focus_window` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _FOCUS_WINDOW_ALLOWED):
        extra = sorted(raw.keys() - _FOCUS_WINDOW_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    hwnd: int | None = None
    if "hwnd" in raw:
        hwnd_raw = raw["hwnd"]
        if hwnd_raw is not None:
            if (type(hwnd_raw) is int or (isinstance(hwnd_raw, int) and not isinstance(hwnd_raw, bool))) and hwnd_raw > 0:
                hwnd = hwnd_raw if type(hwnd_raw) is int else int(hwnd_raw)
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].hwnd': must be a positive integer")

    proc_name = ""
    if "process_name" in raw:
        proc_raw = raw["process_name"]
        if proc_raw is not None:
            if type(proc_raw) is str or isinstance(proc_raw, str):
                proc_name = proc_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].process_name': must be a string")

    title_contains = ""
    if "title_contains" in raw:
        title_raw = raw["title_contains"]
        if title_raw is not None:
            if type(title_raw) is str or isinstance(title_raw, str):
                title_contains = title_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].title_contains': must be a string")

    if hwnd is None and not proc_name and not title_contains:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': provide at least one of 'hwnd', 'process_name', or 'title_contains'"
        )

    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_focus_window_spec(hwnd, proc_name, title_contains, True, 1500)

    restore = True
    if "restore_minimized" in raw:
        restore = raw["restore_minimized"]
        if type(restore) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].restore_minimized': must be boolean")

    timeout_ms = 1500
    if "timeout_ms" in raw:
        t_raw = raw["timeout_ms"]
        if (
            (type(t_raw) is not int and (isinstance(t_raw, bool) or not isinstance(t_raw, int)))
            or t_raw < 100
            or t_raw > 10000
        ):
            raise ValueError(
                f"Validation failed at 'actions[{index}].timeout_ms': must be integer in [100, 10000], got {t_raw!r}"
            )
        timeout_ms = t_raw if type(t_raw) is int else int(t_raw)

    return _new_focus_window_spec(hwnd, proc_name, title_contains, restore, timeout_ms)


_DUMMY_CLICK_WM = ClickAction(x=500, y=500)
_CALC_ALIAS_NAMES = frozenset({"calculator", "calculatorapp", "calculatorapp.exe", "calc", "计算器"})
_IGNORED_SHELL_PROCS = frozenset({"textinputhost.exe", "shellexperiencehost.exe"})


class _FgShim:
    __slots__ = ("hwnd", "pid", "process_name", "window_title")

    def __init__(self, hwnd: int, pid: int, process_name: str, window_title: str) -> None:
        self.hwnd = hwnd
        self.pid = pid
        self.process_name = process_name
        self.window_title = window_title


def _is_tier3_window(
    fg: Any, gatekeeper: PreActionGatekeeper | None
) -> bool:
    if gatekeeper is None:
        return False
    if type(gatekeeper) is PreActionGatekeeper:
        dec = gatekeeper._check_never_touch(
            action=_DUMMY_CLICK_WM,
            foreground=fg,
            matched_uia=None,
            target_text="",
            screen_uia=None,
        )
        return dec is not None and dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH
    dec = gatekeeper.evaluate(action=_DUMMY_CLICK_WM, foreground=fg, session_id="")
    return dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH


def _match_process_filter(want_proc: str, entry: WindowEntry) -> bool:
    want = want_proc.strip().lower()
    if not want:
        return True
    have = (entry.process_name or "").strip().lower()
    allowed = _FRIENDLY_PROCESS_ALIASES.get(want)
    if allowed is not None:
        if have in allowed:
            if have == "applicationframehost.exe":
                title_low = (entry.raw_title or entry.window_title or "").lower()
                if want in _CALC_ALIAS_NAMES:
                    return "calculator" in title_low or "计算器" in title_low
                want_stem = want[:-4] if want.endswith(".exe") else want
                return want_stem in title_low
            return True
        return False

    if have == want:
        return True
    have_stem = have[:-4] if have.endswith(".exe") else have
    want_stem = want[:-4] if want.endswith(".exe") else want
    if have_stem == want_stem:
        return True
    if have == "applicationframehost.exe" and want_stem:
        title_low = (entry.raw_title or entry.window_title or "").lower()
        return want_stem in title_low
    return False


def match_window_entry(spec: FocusWindowSpec, windows: list[WindowEntry]) -> WindowEntry | None:
    """Finds the best matching desktop window (prefers foreground -> visible non-minimized -> minimized)."""
    if not windows:
        return None
    want_hwnd = int(spec.hwnd) if spec.hwnd is not None else None
    want_proc = spec.process_name.strip().lower() if spec.process_name else ""
    allowed_procs = _FRIENDLY_PROCESS_ALIASES.get(want_proc) if want_proc else None
    want_stem = (want_proc[:-4] if want_proc.endswith(".exe") else want_proc) if want_proc else ""
    is_calc_alias = want_proc in _CALC_ALIAS_NAMES if allowed_procs is not None else False
    title_want = spec.title_contains.lower() if spec.title_contains else ""

    best: WindowEntry | None = None
    best_prio = 4  # 0=(fg,not min), 1=(fg,min), 2=(not fg,not min), 3=(not fg,min)

    for w in windows:
        if want_hwnd is not None and w.hwnd != want_hwnd:
            continue
        title_low: str | None = None
        if want_proc:
            pn = w.process_name
            have = pn.strip().lower() if pn else ""
            if allowed_procs is not None:
                if have not in allowed_procs:
                    continue
                if have == "applicationframehost.exe":
                    title_low = (w.raw_title or w.window_title or "").lower()
                    if is_calc_alias:
                        if "calculator" not in title_low and "计算器" not in title_low:
                            continue
                    elif want_stem not in title_low:
                        continue
            elif have != want_proc:
                have_stem = have[:-4] if have.endswith(".exe") else have
                if have_stem != want_stem:
                    if have == "applicationframehost.exe" and want_stem:
                        title_low = (w.raw_title or w.window_title or "").lower()
                        if want_stem not in title_low:
                            continue
                    else:
                        continue
        if title_want:
            if title_low is None:
                title_low = (w.raw_title or w.window_title or "").lower()
            if title_want not in title_low:
                continue

        prio = (0 if w.is_foreground else 2) + (1 if w.is_minimized else 0)
        if prio == 0:
            return w
        if prio < best_prio:
            best_prio = prio
            best = w

    return best


# Cached Win32 DLL bindings (avoid per-call ctypes WinDLL + argtypes setup overhead)
_WM_WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM) if IS_WINDOWS else None
_WM_USER32: Any = None
_WM_KERNEL32: Any = None
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

if IS_WINDOWS:
    try:
        _WM_USER32 = ctypes.WinDLL("user32", use_last_error=True)
        _WM_USER32.GetForegroundWindow.argtypes = []
        _WM_USER32.GetForegroundWindow.restype = wintypes.HWND
        _WM_USER32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        _WM_USER32.GetCursorPos.restype = wintypes.BOOL
        _WM_USER32.IsWindowVisible.argtypes = [wintypes.HWND]
        _WM_USER32.IsWindowVisible.restype = wintypes.BOOL
        _WM_USER32.IsIconic.argtypes = [wintypes.HWND]
        _WM_USER32.IsIconic.restype = wintypes.BOOL
        _WM_USER32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
        _WM_USER32.GetWindowLongW.restype = ctypes.c_long
        _WM_USER32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
        _WM_USER32.GetWindowTextLengthW.restype = ctypes.c_int
        _WM_USER32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
        _WM_USER32.GetWindowTextW.restype = ctypes.c_int
        _WM_USER32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
        _WM_USER32.GetWindowRect.restype = wintypes.BOOL
        _WM_USER32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        _WM_USER32.GetWindowThreadProcessId.restype = wintypes.DWORD
        _WM_USER32.EnumWindows.argtypes = [_WM_WNDENUMPROC, wintypes.LPARAM]
        _WM_USER32.EnumWindows.restype = wintypes.BOOL

        _WM_KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
        _WM_KERNEL32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        _WM_KERNEL32.OpenProcess.restype = wintypes.HANDLE
        _WM_KERNEL32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD),
        ]
        _WM_KERNEL32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        _WM_KERNEL32.CloseHandle.argtypes = [wintypes.HANDLE]
        _WM_KERNEL32.CloseHandle.restype = wintypes.BOOL
    except Exception:
        _WM_USER32 = None
        _WM_KERNEL32 = None


_GLOBAL_PID_CACHE: dict[int, tuple[float, str]] = {}
_GLOBAL_PID_TTL_SEC = 2.0
_GLOBAL_PID_MAX = 256
_PID_QUERY_BUF = ctypes.create_unicode_buffer(512) if IS_WINDOWS else None


def _query_process_name_cached(pid_val: int, cache: dict[int, str], now_mono: float = 0.0) -> str:
    cached = cache.get(pid_val)
    if cached is not None:
        return cached
    now = now_mono or time.monotonic()
    g_hit = _GLOBAL_PID_CACHE.get(pid_val)
    if g_hit is not None and (now - g_hit[0]) <= _GLOBAL_PID_TTL_SEC:
        cache[pid_val] = g_hit[1]
        return g_hit[1]
    proc_name = ""
    if pid_val and _WM_KERNEL32 is not None:
        hproc = _WM_KERNEL32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, pid_val)
        if hproc:
            try:
                buf = _PID_QUERY_BUF if _PID_QUERY_BUF is not None else ctypes.create_unicode_buffer(512)
                sz = wintypes.DWORD(512)
                if _WM_KERNEL32.QueryFullProcessImageNameW(hproc, 0, buf, ctypes.byref(sz)):
                    full = buf.value[: sz.value]
                    proc_name = full.replace("/", "\\").rsplit("\\", 1)[-1]
            finally:
                _WM_KERNEL32.CloseHandle(hproc)
    cache[pid_val] = proc_name
    if proc_name:
        if len(_GLOBAL_PID_CACHE) >= _GLOBAL_PID_MAX:
            _GLOBAL_PID_CACHE.clear()
        _GLOBAL_PID_CACHE[pid_val] = (now, proc_name)
    return proc_name


def list_desktop_windows(
    monitor: MonitorInfo | None,
    *,
    monitors: list[MonitorInfo] | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    auth_manager: AuthorizationManager | None = None,
    max_windows: int = 30,
) -> list[WindowEntry]:
    """Enumerates visible & minimized user top-level Windows with Tier-3 title redaction."""
    if not IS_WINDOWS or _WM_USER32 is None or _WM_WNDENUMPROC is None:
        return []

    u32 = _WM_USER32
    all_mons = list(monitors) if monitors else []
    if not all_mons:
        if monitor is not None:
            all_mons = [monitor]
        else:
            try:
                from veripane_core_py.dpi import query_monitors

                all_mons = [MonitorInfo(**m.model_dump()) for m in query_monitors()]
            except Exception:
                all_mons = []
    primary = monitor or (all_mons[0] if all_mons else None)
    fg_hwnd = int(u32.GetForegroundWindow() or 0)

    entries: list[WindowEntry] = []
    pid_cache: dict[int, str] = {}
    wm_sc = getattr(_WM_TLS, "sc", None)
    if wm_sc is None:
        _pid_out = wintypes.DWORD(0)
        _rc_buf = wintypes.RECT()
        _tbuf_sh = ctypes.create_unicode_buffer(256)
        wm_sc = (
            _pid_out,
            ctypes.byref(_pid_out),
            _rc_buf,
            ctypes.byref(_rc_buf),
            _tbuf_sh,
        )
        _WM_TLS.sc = wm_sc
    pid_out, p_pid_out, rc_buf, p_rc_buf, tbuf_shared = wm_sc
    now_mono = time.monotonic()
    is_vis = u32.IsWindowVisible
    get_wl = u32.GetWindowLongW
    get_wtl = u32.GetWindowTextLengthW
    is_ic = u32.IsIconic
    get_wr = u32.GetWindowRect
    get_wt = u32.GetWindowTextW
    get_tid = u32.GetWindowThreadProcessId
    fast_gk = type(gatekeeper) is PreActionGatekeeper if gatekeeper is not None else False
    has_gk = gatekeeper is not None
    ignored_procs = _IGNORED_SHELL_PROCS
    internal_titles = _INTERNAL_VERIPANE_TITLES
    round_fn = round
    fg_shim = _FgShim(0, 0, "", "") if fast_gk else None
    mon_count = len(all_mons)
    entries_append = entries.append
    win_cls = WindowEntry

    @_WM_WNDENUMPROC
    def _cb(hwnd_val: int, _lp: int) -> bool:
        if not is_vis(hwnd_val):
            return True
        ex_style = get_wl(hwnd_val, _GWL_EXSTYLE)
        if (ex_style & _WS_EX_TOOLWINDOW) and not (ex_style & _WS_EX_APPWINDOW):
            return True
        # Fast-reject empty-title windows BEFORE calling OpenProcess or GetWindowRect!
        tlen = get_wtl(hwnd_val)
        if tlen <= 0:
            return True

        minimized = bool(is_ic(hwnd_val))
        has_rc = bool(get_wr(hwnd_val, p_rc_buf))
        if has_rc:
            rl = rc_buf.left
            rt = rc_buf.top
            rr = rc_buf.right
            rb = rc_buf.bottom
        else:
            rl = rt = rr = rb = 0
        if not minimized:
            if not has_rc or (rr - rl) < 80 or (rb - rt) < 60:
                return True

        if tlen < 255:
            get_wt(hwnd_val, tbuf_shared, tlen + 1)
            title = tbuf_shared.value[:tlen].strip()
        else:
            tbuf = ctypes.create_unicode_buffer(tlen + 1)
            get_wt(hwnd_val, tbuf, tlen + 1)
            title = tbuf.value.strip()
        if not title:
            return True
        if "veripane" in title.lower():
            t_low = title.lower()
            if any(it in t_low for it in internal_titles):
                return True

        pid_out.value = 0
        get_tid(hwnd_val, p_pid_out)
        pid_i = pid_out.value
        proc_name = _query_process_name_cached(pid_i, pid_cache, now_mono)
        if proc_name and proc_name.lower() in ignored_procs:
            return True

        # Determine which monitor contains the window center
        mon_idx = 0
        bbox_norm = (0, 0, 0, 0)
        if has_rc and not minimized and primary is not None:
            ref_mon = primary
            if mon_count > 1:
                cx = (rl + rr) >> 1
                cy = (rt + rb) >> 1
                for m in all_mons:
                    if m.left <= cx < (m.left + m.width) and m.top <= cy < (m.top + m.height):
                        mon_idx = int(m.index)
                        ref_mon = m
                        break
            else:
                mon_idx = int(primary.index)
            ml = ref_mon.left
            mt = ref_mon.top
            inv_w = 1000.0 / (ref_mon.width if ref_mon.width > 1 else 1)
            inv_h = 1000.0 / (ref_mon.height if ref_mon.height > 1 else 1)
            nx1 = round_fn((rl - ml) * inv_w)
            if nx1 < 0:
                nx1 = 0
            elif nx1 > 1000:
                nx1 = 1000
            ny1 = round_fn((rt - mt) * inv_h)
            if ny1 < 0:
                ny1 = 0
            elif ny1 > 1000:
                ny1 = 1000
            nx2 = round_fn((rr - ml) * inv_w)
            if nx2 < nx1:
                nx2 = nx1
            elif nx2 > 1000:
                nx2 = 1000
            ny2 = round_fn((rb - mt) * inv_h)
            if ny2 < ny1:
                ny2 = ny1
            elif ny2 > 1000:
                ny2 = 1000
            bbox_norm = (nx1, ny1, nx2, ny2)

        h_int = int(hwnd_val)
        if fast_gk:
            fg_shim.hwnd = h_int  # type: ignore[union-attr]
            fg_shim.pid = pid_i  # type: ignore[union-attr]
            fg_shim.process_name = proc_name  # type: ignore[union-attr]
            fg_shim.window_title = title  # type: ignore[union-attr]
            dec = gatekeeper._check_never_touch(  # type: ignore[union-attr]
                action=_DUMMY_CLICK_WM,
                foreground=fg_shim,  # type: ignore[arg-type]
                matched_uia=None,
                target_text="",
                screen_uia=None,
            )
            t3 = dec is not None and dec.verdict == GateVerdict.DENY and dec.tier == AuthTier.TIER_3_NEVER_TOUCH
        elif has_gk:
            fg_model = ForegroundWindowInfo(hwnd=h_int, pid=pid_i, process_name=proc_name, window_title=title)
            t3 = _is_tier3_window(fg_model, gatekeeper)
        else:
            t3 = False
        t1 = bool(auth_manager and auth_manager.is_guarded_app(proc_name))
        public_title = "[REDACTED Tier-3 Window]" if t3 else title
        entries_append(
            win_cls(
                hwnd=h_int,
                pid=pid_i,
                process_name=proc_name,
                window_title=public_title,
                bbox_norm=bbox_norm,
                is_minimized=minimized,
                is_foreground=(h_int == fg_hwnd),
                monitor_index=mon_idx,
                blocked_tier3=t3,
                requires_session_tier1=t1,
                raw_title=title,
            )
        )
        return True

    u32.EnumWindows(_cb, 0)
    entries.sort(key=lambda e: (not e.is_foreground, e.is_minimized, e.process_name.lower()))
    lim = max_windows if 1 <= max_windows <= 100 else (1 if max_windows < 1 else 100)
    return entries[:lim]


def _default_win32_focus(hwnd: int) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        from veripane_core_py.uia import focus_window

        return bool(focus_window(int(hwnd)))
    except Exception:
        return False


def _default_win32_get_fg_hwnd() -> int:
    if not IS_WINDOWS or _WM_USER32 is None:
        return 0
    try:
        return int(_WM_USER32.GetForegroundWindow() or 0)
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


_LAUNCH_APP_ALLOWED = frozenset(("kind", "app", "args", "reuse_existing", "wait_ms", "focus"))


def parse_launch_app_spec(raw: dict[str, Any], *, index: int = 0) -> LaunchAppSpec:
    """Strictly validates a `launch_app` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _LAUNCH_APP_ALLOWED):
        extra = sorted(raw.keys() - _LAUNCH_APP_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    app = raw.get("app")
    if (type(app) is not str and not isinstance(app, str)) or not (app_stripped := app.strip()):
        raise ValueError(f"Validation failed at 'actions[{index}].app': non-empty string required")

    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_launch_app_spec(app_stripped, (), True, 5000, True)

    args_tuple: tuple[str, ...] = ()
    if "args" in raw:
        args_raw = raw["args"]
        if args_raw is not None:
            if type(args_raw) is list or isinstance(args_raw, list):
                if args_raw:
                    for a in args_raw:
                        if type(a) is not str and not isinstance(a, str):
                            raise ValueError(f"Validation failed at 'actions[{index}].args': list of strings required")
                    if len(args_raw) > 20:
                        raise ValueError(f"Validation failed at 'actions[{index}].args': at most 20 arguments allowed")
                    args_tuple = tuple(args_raw)
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].args': list of strings required")

    reuse = True
    if "reuse_existing" in raw:
        reuse = raw["reuse_existing"]
        if type(reuse) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].reuse_existing': boolean required")

    focus = True
    if "focus" in raw:
        focus = raw["focus"]
        if type(focus) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].focus': boolean required")

    wait_ms = 5000
    if "wait_ms" in raw:
        w_raw = raw["wait_ms"]
        if (
            (type(w_raw) is not int and (isinstance(w_raw, bool) or not isinstance(w_raw, int)))
            or w_raw < 500
            or w_raw > 15000
        ):
            raise ValueError(
                f"Validation failed at 'actions[{index}].wait_ms': must be integer in [500, 15000], got {w_raw!r}"
            )
        wait_ms = w_raw if type(w_raw) is int else int(w_raw)

    return _new_launch_app_spec(app_stripped, args_tuple, reuse, wait_ms, focus)


def resolve_launch_target(app: str) -> tuple[str, str, str]:
    """Resolves `(executable, window_match_proc, gatekeeper_proc_name)` for `app`."""
    low = app.strip().lower()
    if low in _LAUNCH_APP_ALIASES:
        exe, match_proc, gk_proc = _LAUNCH_APP_ALIASES[low]
        if exe == "msedge.exe" and IS_WINDOWS:
            edge_std = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
            if edge_std.is_file():
                exe = str(edge_std)
        return (exe, match_proc, gk_proc)

    base = app.strip().replace("/", "\\").rsplit("\\", 1)[-1]
    gk_proc = base if "." in base else f"{base}.exe"
    return (app.strip(), gk_proc, gk_proc)


def _default_spawn_process(exe: str, args: tuple[str, ...]) -> int:
    proc = subprocess.Popen(
        [exe, *args],
        shell=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return int(proc.pid)


async def execute_launch_app(
    spec: LaunchAppSpec,
    *,
    list_windows_fn: Callable[[], Any],
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    spawn_fn: Callable[[str, tuple[str, ...]], int] | None = None,
    focus_fn: Callable[[int], bool] | None = None,
    get_fg_hwnd_fn: Callable[[], int] | None = None,
) -> LaunchAppOutcome:
    """Safely launches (or reuses) a Windows app with full 4-tier Gatekeeper + E-Stop protection."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return LaunchAppOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked launch_app: EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    exe, match_proc, gk_proc = resolve_launch_target(spec.app)
    base_low = exe.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    stem_low = base_low[:-4] if base_low.endswith(".exe") else base_low

    # 1. Full 4-Tier Gatekeeper check on target process (blocks Tier-3 blacklisted apps & unapproved Tier-1 guarded apps!)
    synthetic_fg = ForegroundWindowInfo(
        hwnd=0,
        pid=0,
        process_name=gk_proc,
        window_title=gk_proc,
    )
    proc_dec = gatekeeper.evaluate(
        action=ClickAction(x=500, y=500),
        foreground=synthetic_fg,
        session_id=session_id,
    )
    if proc_dec.verdict != GateVerdict.ALLOW:
        is_confirm = proc_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return LaunchAppOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            error_code="tier2_confirmation_required" if is_confirm else (proc_dec.rule_id or "gatekeeper_denied"),
            tier=proc_dec.tier.value,
            rule_id=proc_dec.rule_id,
            danger_category=proc_dec.danger_category,
            countdown_ms=proc_dec.countdown_ms,
            reason=proc_dec.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            executable=exe,
        )

    # 2a. Danger class 5 (`install_uninstall`): installer/uninstaller binaries require local confirmation!
    if base_low in _INSTALLER_LAUNCH_BINARIES or stem_low in _INSTALLER_LAUNCH_BINARIES:
        return LaunchAppOutcome(
            ok=False,
            status="confirmation_required",
            error_code="tier2_confirmation_required",
            tier=AuthTier.TIER_2_CONFIRM_EACH.value,
            rule_id="high_risk_launch_installer",
            danger_category="install_uninstall",
            countdown_ms=gatekeeper.config.confirmation_countdown_ms,
            reason=f"Confirmation required [安装 / 卸载软件]: launching installer/uninstaller binary '{base_low}' requires local host approval",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            executable=exe,
        )

    # 2b. Tier-2 hard guard: NEVER silently spawn shell/script-host/admin binaries (powershell/cmd/mshta/wsl/etc.)!
    if base_low in _HIGH_RISK_LAUNCH_BINARIES or stem_low in _HIGH_RISK_LAUNCH_BINARIES:
        dcat = "delete_format" if stem_low in ("diskpart", "format") else "system_security"
        return LaunchAppOutcome(
            ok=False,
            status="confirmation_required",
            error_code="tier2_confirmation_required",
            tier=AuthTier.TIER_2_CONFIRM_EACH.value,
            rule_id="high_risk_launch_shell",
            danger_category=dcat,
            countdown_ms=gatekeeper.config.confirmation_countdown_ms,
            reason=f"Tier-2 confirmation required: launching shell/script binary '{base_low}' requires explicit host approval",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            executable=exe,
        )

    # 3. Audit arguments against high-risk command & prompt-injection patterns!
    if spec.args:
        cmd_text = " ".join((base_low, *spec.args))
        arg_dec = gatekeeper.evaluate(
            action=TypeTextAction(text=cmd_text),
            foreground=synthetic_fg,
            session_id=session_id,
        )
        if arg_dec.verdict != GateVerdict.ALLOW:
            is_confirm = arg_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
            return LaunchAppOutcome(
                ok=False,
                status="confirmation_required" if is_confirm else "denied",
                error_code="tier2_confirmation_required" if is_confirm else (arg_dec.rule_id or "gatekeeper_denied"),
                tier=arg_dec.tier.value,
                rule_id=arg_dec.rule_id,
                danger_category=arg_dec.danger_category,
                countdown_ms=arg_dec.countdown_ms,
                reason=arg_dec.reason,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                executable=exe,
            )

    if not is_live:
        return LaunchAppOutcome(
            ok=True,
            status="dry_run",
            tier=proc_dec.tier.value,
            reason=f"[dry-run] Would launch '{exe}' (args={list(spec.args)})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            executable=exe,
        )

    focus_spec = FocusWindowSpec(
        process_name=match_proc,
        restore_minimized=True,
        timeout_ms=min(spec.wait_ms, 2000),
    )

    # 4. Reuse existing window immediately when reuse_existing=True (avoids duplicate windows!)
    before_wins = await list_windows_fn()
    before_hwnds = {int(w.hwnd) for w in before_wins}
    if spec.reuse_existing:
        existing = match_window_entry(focus_spec, before_wins)
        if existing is not None:
            if spec.focus:
                foc = await execute_focus_window(
                    focus_spec,
                    windows=before_wins,
                    gatekeeper=gatekeeper,
                    session_id=session_id,
                    is_live=True,
                    is_emergency_stopped=is_emergency_stopped,
                    focus_fn=focus_fn,
                    get_fg_hwnd_fn=get_fg_hwnd_fn,
                )
                if not foc.ok:
                    return LaunchAppOutcome(
                        ok=False,
                        status=foc.status,
                        error_code=foc.error_code,
                        tier=foc.tier,
                        rule_id=foc.rule_id,
                        reason=foc.reason,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        blocked_by_emergency_stop=foc.blocked_by_emergency_stop,
                        pid=existing.pid,
                        executable=exe,
                        target=existing.to_public_dict(),
                    )
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return LaunchAppOutcome(
                ok=True,
                status="reused_existing",
                tier=proc_dec.tier.value,
                reason=f"Reused open '{existing.process_name}' window (hwnd={existing.hwnd}) in {elapsed:.1f} ms",
                elapsed_ms=elapsed,
                pid=existing.pid,
                executable=exe,
                target=existing.to_public_dict(),
            )

    # 5. Spawn process cleanly (shell=False) and wait until its window surfaces!
    spawner = spawn_fn or _default_spawn_process
    try:
        spawned_pid = await asyncio.to_thread(spawner, exe, spec.args)
    except Exception as exc:
        return LaunchAppOutcome(
            ok=False,
            status="launch_failed",
            error_code="launch_app_spawn_failed",
            tier=proc_dec.tier.value,
            reason=f"Failed to launch '{exe}': {exc}",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            executable=exe,
        )

    deadline = t0 + (spec.wait_ms / 1000.0)
    matched_entry: WindowEntry | None = None
    latest_wins: list[WindowEntry] = []
    while time.perf_counter() < deadline:
        if is_emergency_stopped():
            return LaunchAppOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=proc_dec.tier.value,
                reason="Aborted launch_app wait: EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                pid=spawned_pid,
                executable=exe,
            )
        latest_wins = await list_windows_fn()
        new_wins = [w for w in latest_wins if int(w.hwnd) not in before_hwnds]
        cand = match_window_entry(focus_spec, new_wins) or match_window_entry(focus_spec, latest_wins)
        if cand is not None:
            matched_entry = cand
            break
        await asyncio.sleep(0.05)

    if matched_entry is None:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return LaunchAppOutcome(
            ok=False,
            status="launch_timeout",
            error_code="launch_app_window_timeout",
            tier=proc_dec.tier.value,
            reason=f"Launched '{exe}' (pid={spawned_pid}) but no matching window surfaced within {spec.wait_ms} ms",
            elapsed_ms=elapsed,
            pid=spawned_pid,
            executable=exe,
        )

    if spec.focus:
        foc_new = await execute_focus_window(
            FocusWindowSpec(hwnd=matched_entry.hwnd, restore_minimized=True, timeout_ms=1500),
            windows=latest_wins,
            gatekeeper=gatekeeper,
            session_id=session_id,
            is_live=True,
            is_emergency_stopped=is_emergency_stopped,
            focus_fn=focus_fn,
            get_fg_hwnd_fn=get_fg_hwnd_fn,
        )
        if not foc_new.ok:
            return LaunchAppOutcome(
                ok=False,
                status=foc_new.status,
                error_code=foc_new.error_code,
                tier=foc_new.tier,
                rule_id=foc_new.rule_id,
                reason=foc_new.reason,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=foc_new.blocked_by_emergency_stop,
                pid=spawned_pid,
                executable=exe,
                target=matched_entry.to_public_dict(),
            )

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    return LaunchAppOutcome(
        ok=True,
        status="launched",
        tier=proc_dec.tier.value,
        reason=f"Launched '{exe}' (pid={spawned_pid}, hwnd={matched_entry.hwnd}) in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
        pid=spawned_pid,
        executable=exe,
        target=matched_entry.to_public_dict(),
    )


@dataclass(frozen=True, slots=True)
class CloseWindowSpec:
    hwnd: int | None = None
    process_name: str = ""
    title_contains: str = ""
    wait_ms: int = 2000
    allow_missing: bool = False


_CW_S0 = CloseWindowSpec.hwnd.__set__
_CW_S1 = CloseWindowSpec.process_name.__set__
_CW_S2 = CloseWindowSpec.title_contains.__set__
_CW_S3 = CloseWindowSpec.wait_ms.__set__
_CW_S4 = CloseWindowSpec.allow_missing.__set__


def _new_close_window_spec(
    hwnd: int | None,
    process_name: str,
    title_contains: str,
    wait_ms: int,
    allow_missing: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = CloseWindowSpec,
    _s0: Any = _CW_S0,
    _s1: Any = _CW_S1,
    _s2: Any = _CW_S2,
    _s3: Any = _CW_S3,
    _s4: Any = _CW_S4,
) -> CloseWindowSpec:
    obj = _new(_cls)
    _s0(obj, hwnd)
    _s1(obj, process_name)
    _s2(obj, title_contains)
    _s3(obj, wait_ms)
    _s4(obj, allow_missing)
    return obj


@dataclass(slots=True)
class CloseWindowOutcome:
    ok: bool
    status: str  # "closed" | "already_closed" | "dry_run" | "window_not_found" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "close_failed" | "close_timeout"
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    target: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "target": self.target,
        }


_CLOSE_WINDOW_ALLOWED = frozenset(
    ("kind", "hwnd", "process_name", "title_contains", "wait_ms", "allow_missing")
)


def parse_close_window_spec(raw: dict[str, Any], *, index: int = 0) -> CloseWindowSpec:
    """Strictly validates a `close_window` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _CLOSE_WINDOW_ALLOWED):
        extra = sorted(raw.keys() - _CLOSE_WINDOW_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    hwnd: int | None = None
    if "hwnd" in raw:
        hwnd_raw = raw["hwnd"]
        if hwnd_raw is not None:
            if (type(hwnd_raw) is int or (isinstance(hwnd_raw, int) and not isinstance(hwnd_raw, bool))) and hwnd_raw > 0:
                hwnd = hwnd_raw if type(hwnd_raw) is int else int(hwnd_raw)
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].hwnd': must be a positive integer")

    proc_name = ""
    if "process_name" in raw:
        proc_raw = raw["process_name"]
        if proc_raw is not None:
            if type(proc_raw) is str or isinstance(proc_raw, str):
                proc_name = proc_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].process_name': must be a string")

    title_contains = ""
    if "title_contains" in raw:
        title_raw = raw["title_contains"]
        if title_raw is not None:
            if type(title_raw) is str or isinstance(title_raw, str):
                title_contains = title_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].title_contains': must be a string")

    if hwnd is None and not proc_name and not title_contains:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': provide at least one of 'hwnd', 'process_name', or 'title_contains'"
        )

    if len(raw) <= (2 if "kind" in raw else 1):
        return _new_close_window_spec(hwnd, proc_name, title_contains, 2000, False)

    wait_ms = 2000
    if "wait_ms" in raw:
        w_raw = raw["wait_ms"]
        if (
            (type(w_raw) is not int and (isinstance(w_raw, bool) or not isinstance(w_raw, int)))
            or w_raw < 100
            or w_raw > 10000
        ):
            raise ValueError(
                f"Validation failed at 'actions[{index}].wait_ms': must be integer in [100, 10000], got {w_raw!r}"
            )
        wait_ms = w_raw if type(w_raw) is int else int(w_raw)

    allow_missing = False
    if "allow_missing" in raw:
        allow_missing = raw["allow_missing"]
        if type(allow_missing) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].allow_missing': must be boolean")

    return _new_close_window_spec(hwnd, proc_name, title_contains, wait_ms, allow_missing)


def _default_win32_close(hwnd: int) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        from veripane_core_py.uia import post_close_window

        return bool(post_close_window(int(hwnd)))
    except Exception:
        return False


def _default_win32_is_window_alive(hwnd: int) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        from veripane_core_py.uia import is_window_alive

        return bool(is_window_alive(int(hwnd)))
    except Exception:
        return False


async def execute_close_window(
    spec: CloseWindowSpec,
    *,
    windows: list[WindowEntry],
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    close_fn: Callable[[int], bool] | None = None,
    is_alive_fn: Callable[[int], bool] | None = None,
) -> CloseWindowOutcome:
    """Gracefully closes a specific desktop window via targeted `WM_CLOSE` after 4-tier gating."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return CloseWindowOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked close_window: EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    selector = FocusWindowSpec(
        hwnd=spec.hwnd,
        process_name=spec.process_name,
        title_contains=spec.title_contains,
    )
    target = match_window_entry(selector, windows)
    if target is None:
        # Defense-in-depth: even when no matching window is open, still enforce Tier-3/Tier-1 gate on explicit process/title selectors!
        if spec.process_name or spec.title_contains:
            gk_proc = ""
            if spec.process_name:
                _, _, gk_proc = resolve_launch_target(spec.process_name)
            syn_fg = ForegroundWindowInfo(
                hwnd=0,
                pid=0,
                process_name=gk_proc,
                window_title=spec.title_contains or gk_proc,
            )
            syn_dec = gatekeeper.evaluate(
                action=ClickAction(x=500, y=500),
                foreground=syn_fg,
                session_id=session_id,
            )
            if syn_dec.verdict != GateVerdict.ALLOW and syn_dec.tier == AuthTier.TIER_3_NEVER_TOUCH:
                return CloseWindowOutcome(
                    ok=False,
                    status="denied",
                    error_code=syn_dec.rule_id or "gatekeeper_denied",
                    tier=syn_dec.tier.value,
                    rule_id=syn_dec.rule_id,
                    reason=syn_dec.reason,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                )
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        if spec.allow_missing:
            return CloseWindowOutcome(
                ok=True,
                status="already_closed",
                reason=(
                    f"No matching open window found (hwnd={spec.hwnd}, "
                    f"process_name={spec.process_name!r}, title_contains={spec.title_contains!r}); "
                    "treated as already closed (allow_missing=True)"
                ),
                elapsed_ms=elapsed,
            )
        return CloseWindowOutcome(
            ok=False,
            status="window_not_found",
            error_code="window_not_found",
            reason=(
                f"No open window matched close selector (hwnd={spec.hwnd}, "
                f"process_name={spec.process_name!r}, title_contains={spec.title_contains!r})"
            ),
            elapsed_ms=elapsed,
        )

    # Full 4-Tier Gatekeeper check on target window BEFORE posting WM_CLOSE!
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
        is_confirm = decision.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return CloseWindowOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            error_code="tier2_confirmation_required" if is_confirm else (decision.rule_id or "gatekeeper_denied"),
            tier=decision.tier.value,
            rule_id=decision.rule_id,
            danger_category=decision.danger_category,
            countdown_ms=decision.countdown_ms,
            reason=decision.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    if not is_live:
        return CloseWindowOutcome(
            ok=True,
            status="dry_run",
            tier=decision.tier.value,
            reason=f"[dry-run] Would send WM_CLOSE to '{target.process_name}' (hwnd={target.hwnd})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    do_close = close_fn or _default_win32_close
    check_alive = is_alive_fn or _default_win32_is_window_alive

    posted = await asyncio.to_thread(do_close, target.hwnd)
    if not posted:
        if not await asyncio.to_thread(check_alive, target.hwnd):
            elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
            return CloseWindowOutcome(
                ok=True,
                status="closed",
                tier=decision.tier.value,
                reason=f"Window '{target.process_name}' (hwnd={target.hwnd}) already gone",
                elapsed_ms=elapsed,
                target=target.to_public_dict(),
            )
        return CloseWindowOutcome(
            ok=False,
            status="close_failed",
            error_code="close_window_post_failed",
            tier=decision.tier.value,
            reason=f"PostMessageW(WM_CLOSE) failed for '{target.process_name}' (hwnd={target.hwnd})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    deadline = t0 + (spec.wait_ms / 1000.0)
    closed = False
    while time.perf_counter() < deadline:
        if is_emergency_stopped():
            return CloseWindowOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                error_code="emergency_stop_active",
                tier=decision.tier.value,
                reason="Aborted close_window wait: EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
                target=target.to_public_dict(),
            )
        if not await asyncio.to_thread(check_alive, target.hwnd):
            closed = True
            break
        await asyncio.sleep(0.04)

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    if not closed:
        return CloseWindowOutcome(
            ok=False,
            status="close_timeout",
            error_code="close_window_timeout",
            tier=decision.tier.value,
            reason=(
                f"Sent WM_CLOSE to '{target.process_name}' (hwnd={target.hwnd}) but window remained open "
                f"after {spec.wait_ms} ms (may be waiting on an unsaved-changes prompt)"
            ),
            elapsed_ms=elapsed,
            target=target.to_public_dict(),
        )
    return CloseWindowOutcome(
        ok=True,
        status="closed",
        tier=decision.tier.value,
        reason=f"Gracefully closed '{target.process_name}' (hwnd={target.hwnd}) in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
        target=target.to_public_dict(),
    )


# ---------------------------------------------------------------------------
# 14th Zero-Coordinate Primitive: Window Arrangement (`window_arrange`)
# ---------------------------------------------------------------------------

_VALID_ARRANGE_LAYOUTS = frozenset(
    {"minimize", "maximize", "restore", "snap_left", "snap_right", "snap_top", "snap_bottom", "move_resize"}
)


@dataclass(frozen=True, slots=True)
class WindowArrangeSpec:
    layout: str
    hwnd: int | None = None
    process_name: str = ""
    title_contains: str = ""
    monitor_index: int | None = None
    rect_norm: tuple[int, int, int, int] | None = None


_WA_S0 = WindowArrangeSpec.layout.__set__
_WA_S1 = WindowArrangeSpec.hwnd.__set__
_WA_S2 = WindowArrangeSpec.process_name.__set__
_WA_S3 = WindowArrangeSpec.title_contains.__set__
_WA_S4 = WindowArrangeSpec.monitor_index.__set__
_WA_S5 = WindowArrangeSpec.rect_norm.__set__


def _new_window_arrange_spec(
    layout: str,
    hwnd: int | None,
    process_name: str,
    title_contains: str,
    monitor_index: int | None,
    rect_norm: tuple[int, int, int, int] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = WindowArrangeSpec,
    _s0: Any = _WA_S0,
    _s1: Any = _WA_S1,
    _s2: Any = _WA_S2,
    _s3: Any = _WA_S3,
    _s4: Any = _WA_S4,
    _s5: Any = _WA_S5,
) -> WindowArrangeSpec:
    obj = _new(_cls)
    _s0(obj, layout)
    _s1(obj, hwnd)
    _s2(obj, process_name)
    _s3(obj, title_contains)
    _s4(obj, monitor_index)
    _s5(obj, rect_norm)
    return obj


@dataclass(slots=True)
class WindowArrangeOutcome:
    ok: bool
    status: str  # "arranged" | "dry_run" | "window_not_found" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "arrange_failed"
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    layout: str = ""
    monitor_index: int = 0
    after_rect_px: list[int] | None = None
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    target: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "layout": self.layout,
            "monitor_index": self.monitor_index,
            "after_rect_px": self.after_rect_px,
            "elapsed_ms": self.elapsed_ms,
            "target": self.target,
        }


_WINDOW_ARRANGE_ALLOWED = frozenset(
    ("kind", "layout", "hwnd", "process_name", "title_contains", "monitor_index", "rect_norm")
)


def parse_window_arrange_spec(raw: dict[str, Any], *, index: int = 0) -> WindowArrangeSpec:
    """Strictly validates a `window_arrange` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _WINDOW_ARRANGE_ALLOWED):
        extra = sorted(raw.keys() - _WINDOW_ARRANGE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    layout = raw.get("layout")
    if (type(layout) is not str and not isinstance(layout, str)) or layout not in _VALID_ARRANGE_LAYOUTS:
        raise ValueError(
            f"Validation failed at 'actions[{index}].layout': must be one of {sorted(_VALID_ARRANGE_LAYOUTS)}"
        )

    hwnd: int | None = None
    if "hwnd" in raw:
        hwnd_raw = raw["hwnd"]
        if hwnd_raw is not None:
            if (type(hwnd_raw) is int or (isinstance(hwnd_raw, int) and not isinstance(hwnd_raw, bool))) and hwnd_raw > 0:
                hwnd = hwnd_raw if type(hwnd_raw) is int else int(hwnd_raw)
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].hwnd': must be positive integer")

    proc_name = ""
    if "process_name" in raw:
        proc_raw = raw["process_name"]
        proc_name = proc_raw.strip() if type(proc_raw) is str else (str(proc_raw).strip() if proc_raw else "")

    title_contains = ""
    if "title_contains" in raw:
        title_raw = raw["title_contains"]
        title_contains = title_raw.strip() if type(title_raw) is str else (str(title_raw).strip() if title_raw else "")

    if hwnd is None and not proc_name and not title_contains:
        raise ValueError(
            f"Validation failed at 'actions[{index}]': provide at least one of 'hwnd', 'process_name', or 'title_contains'"
        )

    if layout != "move_resize" and len(raw) <= (3 if "kind" in raw else 2):
        return _new_window_arrange_spec(layout, hwnd, proc_name, title_contains, None, None)

    mon_idx: int | None = None
    if "monitor_index" in raw:
        mon_raw = raw["monitor_index"]
        if mon_raw is not None:
            if (
                (type(mon_raw) is int or (isinstance(mon_raw, int) and not isinstance(mon_raw, bool)))
                and 0 <= mon_raw <= 16
            ):
                mon_idx = mon_raw if type(mon_raw) is int else int(mon_raw)
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].monitor_index': must be integer in [0, 16]")

    rect_norm: tuple[int, int, int, int] | None = None
    if layout == "move_resize":
        rect_raw = raw.get("rect_norm")
        if (
            not isinstance(rect_raw, (list, tuple))
            or len(rect_raw) != 4
            or any(
                (type(v) is not int and (isinstance(v, bool) or not isinstance(v, int))) or v < 0 or v > 1000
                for v in rect_raw
            )
        ):
            raise ValueError(
                f"Validation failed at 'actions[{index}].rect_norm': move_resize requires [x1, y1, x2, y2] ints in [0, 1000]"
            )
        x1, y1, x2, y2 = int(rect_raw[0]), int(rect_raw[1]), int(rect_raw[2]), int(rect_raw[3])
        if x2 <= x1 + 20 or y2 <= y1 + 20:
            raise ValueError(
                f"Validation failed at 'actions[{index}].rect_norm': width and height must exceed 20 norm units"
            )
        rect_norm = (x1, y1, x2, y2)
    elif "rect_norm" in raw and raw["rect_norm"] is not None:
        raise ValueError(f"Validation failed at 'actions[{index}].rect_norm': only valid when layout='move_resize'")

    return _new_window_arrange_spec(layout, hwnd, proc_name, title_contains, mon_idx, rect_norm)


def _default_win32_arrange(
    hwnd: int,
    layout: str,
    monitor_index: int | None,
    rect_norm: tuple[int, int, int, int] | None,
) -> tuple[bool, tuple[int, int, int, int] | None, int]:
    if not IS_WINDOWS:
        return (False, None, 0)
    try:
        from veripane_core_py.uia import arrange_window_hwnd

        return arrange_window_hwnd(hwnd, layout, monitor_index=monitor_index, rect_norm=rect_norm)
    except Exception:
        return (False, None, 0)


async def execute_window_arrange(
    spec: WindowArrangeSpec,
    *,
    windows: list[WindowEntry],
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    arrange_fn: Callable[[int, str, int | None, tuple[int, int, int, int] | None], tuple[bool, tuple[int, int, int, int] | None, int]] | None = None,
) -> WindowArrangeOutcome:
    """Arranges a specific desktop window (snap/maximize/minimize/restore/move_resize) after Gatekeeper checks."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return WindowArrangeOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            layout=spec.layout,
            reason="Blocked window_arrange: EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    selector = FocusWindowSpec(
        hwnd=spec.hwnd,
        process_name=spec.process_name,
        title_contains=spec.title_contains,
    )
    target = match_window_entry(selector, windows)
    if target is None:
        return WindowArrangeOutcome(
            ok=False,
            status="window_not_found",
            error_code="window_not_found",
            layout=spec.layout,
            reason=(
                f"No open window matched window_arrange selector (hwnd={spec.hwnd}, "
                f"process_name={spec.process_name!r}, title_contains={spec.title_contains!r})"
            ),
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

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
        is_confirm = decision.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return WindowArrangeOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            error_code="tier2_confirmation_required" if is_confirm else (decision.rule_id or "gatekeeper_denied"),
            tier=decision.tier.value,
            rule_id=decision.rule_id,
            danger_category=getattr(decision, "danger_category", ""),
            countdown_ms=decision.countdown_ms,
            layout=spec.layout,
            reason=decision.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    if not is_live:
        return WindowArrangeOutcome(
            ok=True,
            status="dry_run",
            tier=decision.tier.value,
            layout=spec.layout,
            monitor_index=spec.monitor_index or 0,
            reason=f"[dry-run] Would arrange '{target.process_name}' (hwnd={target.hwnd}) -> {spec.layout}",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            target=target.to_public_dict(),
        )

    do_arrange = arrange_fn or _default_win32_arrange
    ok, rect_after, mon_idx = await asyncio.to_thread(
        do_arrange, target.hwnd, spec.layout, spec.monitor_index, spec.rect_norm
    )
    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    if not ok:
        return WindowArrangeOutcome(
            ok=False,
            status="arrange_failed",
            error_code="window_arrange_failed",
            tier=decision.tier.value,
            layout=spec.layout,
            monitor_index=mon_idx,
            reason=f"Win32 window_arrange({spec.layout}) failed for '{target.process_name}' (hwnd={target.hwnd})",
            elapsed_ms=elapsed,
            target=target.to_public_dict(),
        )

    return WindowArrangeOutcome(
        ok=True,
        status="arranged",
        tier=decision.tier.value,
        layout=spec.layout,
        monitor_index=mon_idx,
        after_rect_px=list(rect_after) if rect_after else None,
        reason=f"Arranged '{target.process_name}' (hwnd={target.hwnd}) -> {spec.layout} on monitor #{mon_idx} in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
        target=target.to_public_dict(),
    )


# ---- 25th Zero-Coordinate Semantic Primitive: `read_window_list` (Read-Only Safe!) ----


@dataclass(frozen=True, slots=True)
class ReadWindowListSpec:
    process_name: str = ""
    title_contains: str = ""
    include_minimized: bool = True
    monitor_index: int | None = None
    max_windows: int = 40
    require_match: bool = False


_RWL_S0 = ReadWindowListSpec.process_name.__set__
_RWL_S1 = ReadWindowListSpec.title_contains.__set__
_RWL_S2 = ReadWindowListSpec.include_minimized.__set__
_RWL_S3 = ReadWindowListSpec.monitor_index.__set__
_RWL_S4 = ReadWindowListSpec.max_windows.__set__
_RWL_S5 = ReadWindowListSpec.require_match.__set__


def _new_read_window_list_spec(
    process_name: str,
    title_contains: str,
    include_minimized: bool,
    monitor_index: int | None,
    max_windows: int,
    require_match: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadWindowListSpec,
    _s0: Any = _RWL_S0,
    _s1: Any = _RWL_S1,
    _s2: Any = _RWL_S2,
    _s3: Any = _RWL_S3,
    _s4: Any = _RWL_S4,
    _s5: Any = _RWL_S5,
) -> ReadWindowListSpec:
    obj = _new(_cls)
    _s0(obj, process_name)
    _s1(obj, title_contains)
    _s2(obj, include_minimized)
    _s3(obj, monitor_index)
    _s4(obj, max_windows)
    _s5(obj, require_match)
    return obj


@dataclass(slots=True)
class ReadWindowListOutcome:
    ok: bool
    status: str  # "ok" | "no_match" | "blocked_by_emergency_stop"
    windows: list[dict[str, Any]] = field(default_factory=list)
    window_count: int = 0
    redacted_count: int = 0
    foreground_hwnd: int = 0
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "window_count": self.window_count,
            "redacted_count": self.redacted_count,
            "foreground_hwnd": self.foreground_hwnd,
            "windows": self.windows,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_WINDOW_LIST_ALLOWED = frozenset(
    (
        "kind",
        "process_name",
        "title_contains",
        "include_minimized",
        "monitor_index",
        "max_windows",
        "require_match",
    )
)


def parse_read_window_list_spec(raw: dict[str, Any], *, index: int = 0) -> ReadWindowListSpec:
    """Strictly validates a `read_window_list` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_WINDOW_LIST_ALLOWED):
        extra = sorted(raw.keys() - _READ_WINDOW_LIST_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= (1 if "kind" in raw else 0):
        return _new_read_window_list_spec("", "", True, None, 40, False)

    if len(raw) == 2 and "kind" in raw and "max_windows" in raw:
        mw_raw = raw["max_windows"]
        if (
            (type(mw_raw) is not int and (isinstance(mw_raw, bool) or not isinstance(mw_raw, int)))
            or mw_raw < 1
            or mw_raw > 100
        ):
            raise ValueError(f"Validation failed at 'actions[{index}].max_windows': integer in [1, 100] required")
        return _new_read_window_list_spec(
            "", "", True, None, mw_raw if type(mw_raw) is int else int(mw_raw), False
        )

    proc_name = ""
    if "process_name" in raw:
        proc_raw = raw["process_name"]
        if proc_raw is not None:
            if type(proc_raw) is str or isinstance(proc_raw, str):
                proc_name = proc_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].process_name': string required")

    title_contains = ""
    if "title_contains" in raw:
        title_raw = raw["title_contains"]
        if title_raw is not None:
            if type(title_raw) is str or isinstance(title_raw, str):
                title_contains = title_raw.strip()
            else:
                raise ValueError(f"Validation failed at 'actions[{index}].title_contains': string required")

    inc_min = True
    if "include_minimized" in raw:
        inc_min = raw["include_minimized"]
        if type(inc_min) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_minimized': boolean required")

    mon_idx: int | None = None
    if "monitor_index" in raw:
        mon_raw = raw["monitor_index"]
        if mon_raw is not None:
            if (
                (type(mon_raw) is not int and (isinstance(mon_raw, bool) or not isinstance(mon_raw, int)))
                or mon_raw < 0
                or mon_raw > 15
            ):
                raise ValueError(f"Validation failed at 'actions[{index}].monitor_index': integer in [0, 15] required")
            mon_idx = mon_raw if type(mon_raw) is int else int(mon_raw)

    max_w = 40
    if "max_windows" in raw:
        mw_raw = raw["max_windows"]
        if (
            (type(mw_raw) is not int and (isinstance(mw_raw, bool) or not isinstance(mw_raw, int)))
            or mw_raw < 1
            or mw_raw > 100
        ):
            raise ValueError(f"Validation failed at 'actions[{index}].max_windows': integer in [1, 100] required")
        max_w = mw_raw if type(mw_raw) is int else int(mw_raw)

    req_m = False
    if "require_match" in raw:
        req_m = raw["require_match"]
        if type(req_m) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_match': boolean required")

    return _new_read_window_list_spec(proc_name, title_contains, inc_min, mon_idx, max_w, req_m)


def filter_window_entries(
    entries: list[WindowEntry],
    spec: ReadWindowListSpec,
) -> list[WindowEntry]:
    """Filters enumerated desktop windows safely without exposing redacted Tier-3 titles to `title_contains`."""
    proc_filter = spec.process_name.strip().lower()
    proc_aliases = _FRIENDLY_PROCESS_ALIASES.get(proc_filter) if proc_filter else None
    title_low = spec.title_contains.strip().lower()

    out: list[WindowEntry] = []
    for w in entries:
        if not spec.include_minimized and w.is_minimized:
            continue
        if spec.monitor_index is not None and int(w.monitor_index) != spec.monitor_index:
            continue
        if proc_filter:
            wp = (w.process_name or "").strip().lower()
            if proc_aliases is not None:
                if wp not in proc_aliases:
                    continue
            elif proc_filter not in wp:
                continue
        if title_low:
            # Never match `title_contains` against redacted Tier-3 `raw_title` (prevents title oracle leaks!)
            if w.blocked_tier3 or title_low not in (w.window_title or "").lower():
                continue
        out.append(w)
        if len(out) >= spec.max_windows:
            break
    return out


async def execute_read_window_list(
    spec: ReadWindowListSpec,
    *,
    monitor: MonitorInfo | None,
    monitors: list[MonitorInfo] | None = None,
    gatekeeper: PreActionGatekeeper | None = None,
    auth_manager: AuthorizationManager | None = None,
    is_emergency_stopped: Callable[[], bool],
    list_fn: Callable[[], list[WindowEntry]] | None = None,
) -> ReadWindowListOutcome:
    """Returns a structured, multi-monitor, Tier-3-redacted inventory of open Windows desktop windows."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 1)

    if is_emergency_stopped():
        return ReadWindowListOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_window_list: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    if list_fn is not None:
        raw_entries = list_fn()
    else:
        raw_entries = await asyncio.to_thread(
            list_desktop_windows,
            monitor,
            monitors=monitors,
            gatekeeper=gatekeeper,
            auth_manager=auth_manager,
            max_windows=max(spec.max_windows, 60),
        )

    matched = filter_window_entries(raw_entries, spec)
    pub_list = [w.to_public_dict() for w in matched]
    redacted_cnt = sum(1 for w in matched if w.blocked_tier3)
    fg_hwnd = next((int(w.hwnd) for w in raw_entries if w.is_foreground), 0)
    elapsed = _ms()

    if spec.require_match and not pub_list:
        return ReadWindowListOutcome(
            ok=False,
            status="no_match",
            windows=[],
            window_count=0,
            redacted_count=0,
            foreground_hwnd=fg_hwnd,
            error_code="window_list_no_match",
            reason=(
                f"read_window_list matched 0 windows (process_name={spec.process_name!r}, "
                f"title_contains={spec.title_contains!r})"
            ),
            elapsed_ms=elapsed,
        )

    return ReadWindowListOutcome(
        ok=True,
        status="ok",
        windows=pub_list,
        window_count=len(pub_list),
        redacted_count=redacted_cnt,
        foreground_hwnd=fg_hwnd,
        reason=f"read_window_list enumerated {len(pub_list)} windows ({redacted_cnt} Tier-3 redacted) in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
    )


@dataclass(frozen=True, slots=True)
class ReadMonitorsSpec:
    include_cursor: bool = True
    primary_only: bool = False


_RM_S0 = ReadMonitorsSpec.include_cursor.__set__
_RM_S1 = ReadMonitorsSpec.primary_only.__set__


def _new_read_monitors_spec(
    include_cursor: bool,
    primary_only: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadMonitorsSpec,
    _s0: Any = _RM_S0,
    _s1: Any = _RM_S1,
) -> ReadMonitorsSpec:
    obj = _new(_cls)
    _s0(obj, include_cursor)
    _s1(obj, primary_only)
    return obj


@dataclass(slots=True)
class ReadMonitorsOutcome:
    ok: bool
    status: str  # "ok" | "blocked_by_emergency_stop"
    monitors: list[dict[str, Any]] = field(default_factory=list)
    monitor_count: int = 0
    primary_index: int = 0
    virtual_screen: dict[str, int] = field(default_factory=dict)
    cursor_px: list[int] | None = None
    cursor_monitor_index: int | None = None
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "monitor_count": self.monitor_count,
            "primary_index": self.primary_index,
            "virtual_screen": self.virtual_screen,
            "cursor_px": self.cursor_px,
            "cursor_monitor_index": self.cursor_monitor_index,
            "monitors": self.monitors,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_MONITORS_ALLOWED = frozenset(("kind", "include_cursor", "primary_only"))


def parse_read_monitors_spec(raw: dict[str, Any], *, index: int = 0) -> ReadMonitorsSpec:
    """Strictly validates a `read_monitors` action dict before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_MONITORS_ALLOWED):
        extra = sorted(raw.keys() - _READ_MONITORS_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= (1 if "kind" in raw else 0):
        return _new_read_monitors_spec(True, False)

    inc_cur = True
    if "include_cursor" in raw:
        inc_cur = raw["include_cursor"]
        if type(inc_cur) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_cursor': boolean required")

    prim_only = False
    if "primary_only" in raw:
        prim_only = raw["primary_only"]
        if type(prim_only) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].primary_only': boolean required")

    return _new_read_monitors_spec(inc_cur, prim_only)


_WM_TLS = threading.local()


def _get_cursor_pos_px() -> tuple[int, int] | None:
    if not IS_WINDOWS or _WM_USER32 is None:
        return None
    try:
        pt_pair = getattr(_WM_TLS, "pt", None)
        if pt_pair is None:
            pt = wintypes.POINT()
            pt_pair = (pt, ctypes.byref(pt))
            _WM_TLS.pt = pt_pair
        pt, p_pt = pt_pair
        if _WM_USER32.GetCursorPos(p_pt):
            return (int(pt.x), int(pt.y))
    except Exception:
        return None
    return None


def _default_query_monitors_detailed() -> list[dict[str, Any]]:
    from veripane_core_py.dpi import query_monitors_detailed

    return query_monitors_detailed()


async def execute_read_monitors(
    spec: ReadMonitorsSpec,
    *,
    is_emergency_stopped: Callable[[], bool],
    query_fn: Callable[[], list[dict[str, Any]]] | None = None,
    cursor_fn: Callable[[], tuple[int, int] | None] | None = None,
) -> ReadMonitorsOutcome:
    """Returns multi-monitor physical geometry, DPI scale %, taskbar-free work_area, and cursor monitor."""
    t0 = time.perf_counter()

    def _ms() -> float:
        return round((time.perf_counter() - t0) * 1000.0, 2)

    if is_emergency_stopped():
        return ReadMonitorsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_monitors: EMERGENCY_STOP is active",
            elapsed_ms=_ms(),
            blocked_by_emergency_stop=True,
        )

    raw_mons = (
        query_fn()
        if query_fn is not None
        else await asyncio.to_thread(_default_query_monitors_detailed)
    )
    enriched: list[dict[str, Any]] = []
    min_l = 0
    min_t = 0
    max_r = 0
    max_b = 0
    primary_idx = 0
    for i, m in enumerate(raw_mons):
        left = int(m.get("left", 0))
        top = int(m.get("top", 0))
        width = max(1, int(m.get("width", 1920)))
        height = max(1, int(m.get("height", 1080)))
        dpi_x = max(72, int(m.get("dpi_x", 96)))
        dpi_y = max(72, int(m.get("dpi_y", dpi_x)))
        work = list(m.get("work_area") or [left, top, width, height])
        is_prim = bool(m.get("is_primary", i == 0))
        idx = int(m.get("index", i))
        if is_prim:
            primary_idx = idx
        if i == 0:
            min_l, min_t, max_r, max_b = left, top, left + width, top + height
        else:
            min_l = min(min_l, left)
            min_t = min(min_t, top)
            max_r = max(max_r, left + width)
            max_b = max(max_b, top + height)
        enriched.append(
            {
                "index": idx,
                "left": left,
                "top": top,
                "width": width,
                "height": height,
                "work_area": [int(x) for x in work[:4]],
                "dpi_x": dpi_x,
                "dpi_y": dpi_y,
                "scale_percent": int(round((dpi_x / 96.0) * 100.0)),
                "is_primary": is_prim,
            }
        )

    cursor_px: list[int] | None = None
    cursor_mon_idx: int | None = None
    if spec.include_cursor:
        pt = cursor_fn() if cursor_fn is not None else _get_cursor_pos_px()
        if pt is not None:
            cx, cy = int(pt[0]), int(pt[1])
            cursor_px = [cx, cy]
            for m in enriched:
                if m["left"] <= cx < m["left"] + m["width"] and m["top"] <= cy < m["top"] + m["height"]:
                    cursor_mon_idx = int(m["index"])
                    break

    out_mons = [m for m in enriched if m["is_primary"]] if spec.primary_only else enriched
    vscreen = {
        "left": min_l,
        "top": min_t,
        "width": max(0, max_r - min_l),
        "height": max(0, max_b - min_t),
    }
    elapsed = _ms()
    return ReadMonitorsOutcome(
        ok=True,
        status="ok",
        monitors=out_mons,
        monitor_count=len(out_mons),
        primary_index=primary_idx,
        virtual_screen=vscreen,
        cursor_px=cursor_px,
        cursor_monitor_index=cursor_mon_idx,
        reason=f"read_monitors enumerated {len(out_mons)} display(s) (primary=#{primary_idx}) in {elapsed:.2f} ms",
        elapsed_ms=elapsed,
    )

"""16th Zero-Coordinate Semantic Primitive: `file_dialog` (Windows Open / Save Common File Dialog).

Deterministically automates standard Windows `#32770` Open / Save As dialogs in a single MCP
action with zero coordinates:
- Enforces strict Tier-3 hard-blocking on system directories (`C:\\Windows`, `Program Files`)
  and credential/secret files (`.ssh`, `.secrets`, `*.pem`, `*.key`, browser profile stores,
  password vaults, `github_token`).
- Prevents silent overwrites: `mode="save"` refuses existing files when `overwrite=False`,
  and requires Tier-2 local confirmation (`delete_format`) when `overwrite=True`.
- Locates the filename Edit (`automation_id="1148"` or `文件名`/`File name`) via COM UIA,
  enters the absolute path via atomic clipboard paste-and-restore, clicks Open/Save, waits
  for the dialog to close, and verifies saved files on disk.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import (
    ClickAction,
    HotkeyAction,
    KeyPressAction,
    TypeTextAction,
    UiaElementInfo,
)

_VALID_FILE_DIALOG_MODES = frozenset({"open", "save"})

# Tier-3 hard-blocked path fragments & extensions (never read/write/overwrite via file_dialog!)
_SENSITIVE_PATH_PARTS = frozenset(
    {
        ".ssh",
        ".secrets",
        ".gnupg",
        ".aws",
        ".azure",
        ".kube",
        "1password",
        "bitwarden",
        "keepass",
        "lastpass",
        "credential",
        "credentials",
        "sam",
        "ntds.dit",
    }
)
_SENSITIVE_PATH_SUBSTRINGS = (
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\windows\\winsxs",
    "\\program files\\",
    "\\program files (x86)\\",
    "\\google\\chrome\\user data",
    "\\microsoft\\edge\\user data",
    "\\mozilla\\firefox\\profiles",
    "github_token",
    "id_rsa",
    "id_ed25519",
    "login data",
    "local state",
)
_SENSITIVE_FILE_EXTS = frozenset({".pem", ".key", ".pfx", ".p12", ".kdbx", ".ppk", ".jks", ".keystore"})
_SENSITIVE_EXACT_NAMES = frozenset({".env", "secrets.env", "github_token.txt"})
_SENSITIVE_SUB_RX = re.compile("|".join(re.escape(s) for s in _SENSITIVE_PATH_SUBSTRINGS))

_FILENAME_LABEL_HINTS = ("文件名", "file name", "filename")
_OPEN_BTN_HINTS = ("打开", "open", "选择文件夹", "select")
_SAVE_BTN_HINTS = ("保存", "save")
_EDIT_TYPES = frozenset({"Edit", "ComboBox"})
_BTN_TYPES = frozenset({"Button", "SplitButton"})


def is_sensitive_file_path(path: Path | str) -> str:
    """Returns matched security rule if `path` targets a protected OS or credential location, else ''."""
    raw = path if type(path) is str else str(path)
    if "/" in raw:
        raw = raw.replace("/", "\\")
    norm_str = raw.lower()
    # Exact C-level prefilter over all 13 `_SENSITIVE_PATH_SUBSTRINGS` avoids regex engine on clean paths
    if (
        ("\\windows\\" in norm_str)
        or (" " in norm_str and (
            "\\program files" in norm_str
            or "user data" in norm_str
            or "login data" in norm_str
            or "local state" in norm_str
        ))
        or ("_" in norm_str and (
            "github_token" in norm_str
            or "id_rsa" in norm_str
            or "id_ed25519" in norm_str
        ))
        or ("firefox\\profiles" in norm_str)
    ):
        m = _SENSITIVE_SUB_RX.search(norm_str)
        if m is not None:
            return f"sensitive_path:{m.group(0).strip('\\')}"

    segs = norm_str.split("\\")
    sensitive_parts = _SENSITIVE_PATH_PARTS
    for seg in segs:
        if seg and seg in sensitive_parts:
            return f"sensitive_dir:{seg}"

    name_low = segs[-1] if segs else ""
    if name_low:
        if name_low in _SENSITIVE_EXACT_NAMES or name_low.startswith(".env."):
            return f"sensitive_file:{name_low}"
        dot = name_low.rfind(".")
        if dot > 0:
            ext = name_low[dot:]
            if ext in _SENSITIVE_FILE_EXTS:
                return f"sensitive_ext:{ext}"
    return ""


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class FileDialogSpec:
    path: str
    mode: str  # "open" | "save"
    overwrite: bool = False
    timeout_ms: int = 4000
    verify_file: bool = True


_FD_S0 = FileDialogSpec.path.__set__
_FD_S1 = FileDialogSpec.mode.__set__
_FD_S2 = FileDialogSpec.overwrite.__set__
_FD_S3 = FileDialogSpec.timeout_ms.__set__
_FD_S4 = FileDialogSpec.verify_file.__set__


def _new_file_dialog_spec(
    path: str,
    mode: str,
    overwrite: bool,
    timeout_ms: int,
    verify_file: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = FileDialogSpec,
    _s0: Any = _FD_S0,
    _s1: Any = _FD_S1,
    _s2: Any = _FD_S2,
    _s3: Any = _FD_S3,
    _s4: Any = _FD_S4,
) -> FileDialogSpec:
    obj = _new(_cls)
    _s0(obj, path)
    _s1(obj, mode)
    _s2(obj, overwrite)
    _s3(obj, timeout_ms)
    _s4(obj, verify_file)
    return obj


@dataclass(slots=True)
class FileDialogOutcome:
    ok: bool
    status: str  # "saved" | "opened" | "dry_run" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "file_not_found" | "parent_dir_not_found" | "file_exists" | "dialog_not_found" | "verify_failed"
    mode: str
    resolved_path: str = ""
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    dialog_closed: bool = False
    file_exists_after: bool = False
    saved_size_bytes: int | None = None
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "resolved_path": self.resolved_path,
            "dialog_closed": self.dialog_closed,
            "file_exists_after": self.file_exists_after,
            "saved_size_bytes": self.saved_size_bytes,
            "elapsed_ms": self.elapsed_ms,
        }


_FILE_DIALOG_ALLOWED = frozenset(("kind", "path", "mode", "overwrite", "timeout_ms", "verify_file"))


def parse_file_dialog_spec(raw: dict[str, Any], *, index: int = 0) -> FileDialogSpec:
    """Strictly validates a `file_dialog` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _FILE_DIALOG_ALLOWED):
        extra = sorted(raw.keys() - _FILE_DIALOG_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    path_raw = raw.get("path")
    if (type(path_raw) is not str and not isinstance(path_raw, str)) or not (path_s := path_raw.strip()):
        raise ValueError(f"Validation failed at 'actions[{index}].path': non-empty file path string required")
    if "\x00" in path_raw or "\n" in path_raw or "\r" in path_raw:
        raise ValueError(f"Validation failed at 'actions[{index}].path': path contains illegal control characters")

    mode = raw.get("mode")
    if (type(mode) is not str and not isinstance(mode, str)) or mode not in _VALID_FILE_DIALOG_MODES:
        raise ValueError(
            f"Validation failed at 'actions[{index}].mode': must be one of {sorted(_VALID_FILE_DIALOG_MODES)}"
        )

    if len(raw) <= (3 if "kind" in raw else 2):
        return _new_file_dialog_spec(path_s, mode, False, 4000, True)

    overwrite = False
    if "overwrite" in raw:
        overwrite = raw["overwrite"]
        if type(overwrite) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].overwrite': boolean required")

    timeout_ms = 4000
    if "timeout_ms" in raw:
        t_raw = raw["timeout_ms"]
        if (type(t_raw) is not int and (isinstance(t_raw, bool) or not isinstance(t_raw, int))) or t_raw < 500 or t_raw > 15000:
            raise ValueError(f"Validation failed at 'actions[{index}].timeout_ms': integer in [500, 15000] required")
        timeout_ms = t_raw if type(t_raw) is int else int(t_raw)

    verify_file = True
    if "verify_file" in raw:
        verify_file = raw["verify_file"]
        if type(verify_file) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].verify_file': boolean required")

    return _new_file_dialog_spec(path_s, mode, overwrite, timeout_ms, verify_file)


def find_file_dialog_controls(
    elements: list[UiaElementInfo],
    mode: str,
) -> tuple[UiaElementInfo | None, UiaElementInfo | None]:
    """Finds `(filename_edit, confirm_button)` inside a Windows `#32770` Open/Save File Dialog."""
    edit_cand: UiaElementInfo | None = None
    edit_score = 99
    btn_cand: UiaElementInfo | None = None
    btn_score = 99
    is_open = mode == "open"

    for el in elements:
        ctype = el.control_type
        if ctype in _EDIT_TYPES:
            if not el.is_enabled or edit_score == 0:
                continue
            aid = el.automation_id.strip() if el.automation_id else ""
            if aid == "1148":
                sc = 0 if ctype == "Edit" else 2
            else:
                name_low = el.name.strip().lower() if el.name else ""
                if name_low and ("文件名" in name_low or "file name" in name_low or "filename" in name_low):
                    sc = 1 if ctype == "Edit" else 3
                else:
                    continue
            if sc < edit_score:
                edit_score = sc
                edit_cand = el
                if edit_score == 0 and btn_score == 0:
                    break
        elif ctype in _BTN_TYPES:
            if not el.is_enabled or btn_score == 0:
                continue
            name_low = el.name.strip().lower() if el.name else ""
            if name_low and ("取消" in name_low or "cancel" in name_low or "帮助" in name_low or "help" in name_low):
                continue
            aid = el.automation_id.strip() if el.automation_id else ""
            if aid == "1":
                sc_b = 0 if ctype == "Button" else 2
            elif name_low and (
                ("打开" in name_low or "open" in name_low or "选择文件夹" in name_low or "select" in name_low)
                if is_open
                else ("保存" in name_low or "save" in name_low)
            ):
                sc_b = 1 if ctype == "Button" else 3
            else:
                continue
            if sc_b < btn_score:
                btn_score = sc_b
                btn_cand = el
                if edit_score == 0 and btn_score == 0:
                    break

    return (edit_cand, btn_cand)


def _center_norm(el: UiaElementInfo) -> tuple[int, int]:
    x1, y1, x2, y2 = el.bbox_norm
    return (max(0, min(1000, (x1 + x2) // 2)), max(0, min(1000, (y1 + y2) // 2)))


async def execute_file_dialog(
    spec: FileDialogSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    overwrite_approved: bool = False,
) -> FileDialogOutcome:
    """Executes `file_dialog` against the active Windows Open/Save dialog with full safety checks."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return FileDialogOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            mode=spec.mode,
            error_code="emergency_stop_active",
            reason=f"Blocked file_dialog({spec.mode}): EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    try:
        resolved = Path(spec.path).expanduser().resolve()
    except Exception as exc:
        return FileDialogOutcome(
            ok=False,
            status="denied",
            mode=spec.mode,
            error_code="invalid_path",
            reason=f"Could not resolve path {spec.path!r}: {exc}",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )
    resolved_str = str(resolved)

    # 1. Strict Tier-3 sensitive path check (OS dirs, SSH/API keys, browser profiles, password vaults)
    sens_rule = is_sensitive_file_path(resolved)
    if sens_rule:
        return FileDialogOutcome(
            ok=False,
            status="denied",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="sensitive_path_blocked",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id=sens_rule,
            reason=f"Tier-3 hard deny: file_dialog refused protected/sensitive path ({sens_rule})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    # 2. Pre-action filesystem existence & overwrite protection
    if spec.mode == "open":
        if not resolved.is_file():
            return FileDialogOutcome(
                ok=False,
                status="file_not_found",
                mode=spec.mode,
                resolved_path=resolved_str,
                error_code="file_not_found",
                reason=f"Target file to open does not exist: {resolved_str}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )
    else:
        if not resolved.parent.is_dir():
            return FileDialogOutcome(
                ok=False,
                status="parent_dir_not_found",
                mode=spec.mode,
                resolved_path=resolved_str,
                error_code="parent_dir_not_found",
                reason=f"Parent directory does not exist for save target: {resolved.parent}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )
        if resolved.exists():
            if not spec.overwrite:
                return FileDialogOutcome(
                    ok=False,
                    status="file_exists",
                    mode=spec.mode,
                    resolved_path=resolved_str,
                    error_code="file_already_exists",
                    reason=f"Target file already exists and overwrite=False: {resolved_str}",
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                )
            if not overwrite_approved:
                return FileDialogOutcome(
                    ok=False,
                    status="confirmation_required",
                    mode=spec.mode,
                    resolved_path=resolved_str,
                    error_code="tier2_confirmation_required",
                    tier=AuthTier.TIER_2_CONFIRM_EACH.value,
                    rule_id="file_dialog_overwrite",
                    danger_category="delete_format",
                    countdown_ms=3000,
                    reason=f"Overwriting existing file requires explicit local confirmation: {resolved_str}",
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                )

    # 3. Foreground Gatekeeper check
    snap = await ipc.request_uia(max_elements=80)
    fg = snap.foreground if snap is not None else None
    fg_dec = gatekeeper.evaluate(action=ClickAction(x=500, y=500), foreground=fg, session_id=session_id)
    if fg_dec.verdict != GateVerdict.ALLOW:
        is_confirm = fg_dec.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return FileDialogOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="tier2_confirmation_required" if is_confirm else (fg_dec.rule_id or "gatekeeper_denied"),
            tier=fg_dec.tier.value,
            rule_id=fg_dec.rule_id,
            danger_category=getattr(fg_dec, "danger_category", ""),
            countdown_ms=fg_dec.countdown_ms,
            reason=fg_dec.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    if not is_live:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return FileDialogOutcome(
            ok=True,
            status="dry_run",
            mode=spec.mode,
            resolved_path=resolved_str,
            tier=fg_dec.tier.value,
            reason=f"[dry-run] Would {spec.mode} via Windows file dialog: {resolved_str}",
            elapsed_ms=elapsed,
        )

    # 4. Poll for active file dialog filename Edit control
    deadline = t0 + (spec.timeout_ms / 1000.0)
    find_deadline = min(deadline, t0 + 2.5)
    edit_el, btn_el = find_file_dialog_controls(list(snap.elements) if snap else [], spec.mode)
    while edit_el is None and time.perf_counter() < find_deadline:
        if is_emergency_stopped():
            return FileDialogOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                mode=spec.mode,
                resolved_path=resolved_str,
                error_code="emergency_stop_active",
                reason="Aborted file_dialog while polling: EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_by_emergency_stop=True,
            )
        await asyncio.sleep(0.06)
        snap = await ipc.request_uia(max_elements=80)
        edit_el, btn_el = find_file_dialog_controls(list(snap.elements) if snap else [], spec.mode)

    if edit_el is None:
        return FileDialogOutcome(
            ok=False,
            status="dialog_not_found",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="file_dialog_not_found",
            tier=fg_dec.tier.value,
            reason="No active Windows Open/Save file dialog filename input (automation_id=1148 / '文件名') found",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    dialog_hwnd = int(snap.foreground.hwnd) if (snap and snap.foreground) else 0

    # 5. Click filename box -> Ctrl+A -> atomic Unicode path paste -> click Open/Save (or Enter)
    ex, ey = _center_norm(edit_el)
    r_clk = await ipc.execute_action(ClickAction(x=ex, y=ey))
    if r_clk.blocked_by_emergency_stop or not r_clk.ok:
        return FileDialogOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if r_clk.blocked_by_emergency_stop else "dialog_failed",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="emergency_stop_active" if r_clk.blocked_by_emergency_stop else "click_failed",
            blocked_by_emergency_stop=bool(r_clk.blocked_by_emergency_stop),
            reason=r_clk.message or "Failed to focus file dialog filename box",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )
    await asyncio.sleep(0.04)
    await ipc.execute_action(HotkeyAction(keys=["ctrl", "a"]))
    await asyncio.sleep(0.03)
    r_type = await ipc.execute_action(TypeTextAction(text=resolved_str, submit=False))
    if r_type.blocked_by_emergency_stop or not r_type.ok:
        return FileDialogOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if r_type.blocked_by_emergency_stop else "dialog_failed",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="emergency_stop_active" if r_type.blocked_by_emergency_stop else "type_failed",
            blocked_by_emergency_stop=bool(r_type.blocked_by_emergency_stop),
            reason=r_type.message or "Failed to type path into file dialog",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )
    await asyncio.sleep(0.05)

    if btn_el is not None:
        bx, by = _center_norm(btn_el)
        await ipc.execute_action(ClickAction(x=bx, y=by))
    else:
        await ipc.execute_action(KeyPressAction(key="enter"))

    # 6. Wait for dialog to close (and verify file landed on disk when mode == "save")
    closed = False
    file_ok = resolved.is_file() if spec.mode == "open" else False
    while time.perf_counter() < deadline:
        if is_emergency_stopped():
            return FileDialogOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                mode=spec.mode,
                resolved_path=resolved_str,
                error_code="emergency_stop_active",
                blocked_by_emergency_stop=True,
                reason="Aborted file_dialog wait: EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )
        await asyncio.sleep(0.06)
        snap2 = await ipc.request_uia(max_elements=40)
        cur_hwnd = int(snap2.foreground.hwnd) if (snap2 and snap2.foreground) else 0
        ed2, _ = find_file_dialog_controls(list(snap2.elements) if snap2 else [], spec.mode)
        if (dialog_hwnd and cur_hwnd and cur_hwnd != dialog_hwnd) or ed2 is None:
            closed = True
        if spec.mode == "save":
            if resolved.is_file():
                file_ok = True
        if closed and (spec.mode == "open" or not spec.verify_file or file_ok):
            break

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    size_bytes = resolved.stat().st_size if resolved.is_file() else None
    if spec.mode == "save" and spec.verify_file and not file_ok:
        return FileDialogOutcome(
            ok=False,
            status="verify_failed",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="saved_file_not_found",
            tier=fg_dec.tier.value,
            dialog_closed=closed,
            file_exists_after=False,
            reason=f"Save dialog submitted but target file was not found on disk within {spec.timeout_ms} ms: {resolved_str}",
            elapsed_ms=elapsed,
        )
    if not closed:
        return FileDialogOutcome(
            ok=False,
            status="verify_failed",
            mode=spec.mode,
            resolved_path=resolved_str,
            error_code="dialog_still_open",
            tier=fg_dec.tier.value,
            dialog_closed=False,
            file_exists_after=resolved.is_file(),
            saved_size_bytes=size_bytes,
            reason=f"Windows file dialog did not close within {spec.timeout_ms} ms",
            elapsed_ms=elapsed,
        )
    return FileDialogOutcome(
        ok=True,
        status="saved" if spec.mode == "save" else "opened",
        mode=spec.mode,
        resolved_path=resolved_str,
        tier=fg_dec.tier.value,
        dialog_closed=True,
        file_exists_after=resolved.is_file(),
        saved_size_bytes=size_bytes,
        reason=f"{'Saved' if spec.mode == 'save' else 'Opened'} '{resolved.name}' via Windows file dialog in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
    )

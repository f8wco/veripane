"""15th Zero-Coordinate Semantic Primitive: `clipboard_ops` (`read` / `write` / `clear` / `copy_selection`).

Provides deterministic, zero-screenshot clipboard access and selection extraction with strict
Tier-3 privacy redaction (blocks password managers, UAC, banking, VeriPane consent/HUD windows,
and high-confidence API keys / private keys so secrets never leak to external AI callers).
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.protocol import (
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    TypeTextAction,
)

_VALID_CLIPBOARD_OPS = frozenset({"read", "write", "clear", "copy_selection"})

# High-confidence secret patterns redacted on clipboard read / copy_selection (zero secret leakage!)
_RX_GITHUB_TOKEN = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_RX_GITHUB_PAT = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")
_RX_OPENAI_KEY = re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")
_RX_GOOGLE_KEY = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
_RX_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_RX_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", _RX_GITHUB_TOKEN),
    ("github_pat", _RX_GITHUB_PAT),
    ("openai_like_key", _RX_OPENAI_KEY),
    ("google_api_key", _RX_GOOGLE_KEY),
    ("aws_access_key", _RX_AWS_KEY),
    ("private_key_block", _RX_PRIVATE_KEY),
)


def contains_sensitive_secret(text: str) -> str:
    """Returns matched secret rule name if `text` contains a high-confidence credential/key, else ''.

    Uses single-byte C `memchr` anchor gates (`'_'`, `'-'`, `'A'`) before prefix & exact regex checks,
    preserving exact priority order across all 6 secret families (~3x-7x faster on clean text).
    """
    # Minimum match length across all 6 patterns is 20 chars (AKIA + 16)
    if not text or len(text) < 20:
        return ""
    if "_" in text:
        if "gh" in text and (
            "ghp_" in text
            or "gho_" in text
            or "ghu_" in text
            or "ghs_" in text
            or "ghr_" in text
        ):
            if _RX_GITHUB_TOKEN.search(text) is not None:
                return "github_token"
        if "github_pat_" in text and _RX_GITHUB_PAT.search(text) is not None:
            return "github_pat"
    has_dash = "-" in text
    if has_dash and "sk-" in text and _RX_OPENAI_KEY.search(text) is not None:
        return "openai_like_key"
    if "A" in text:
        if "AIza" in text and _RX_GOOGLE_KEY.search(text) is not None:
            return "google_api_key"
        if "AKIA" in text and _RX_AWS_KEY.search(text) is not None:
            return "aws_access_key"
    if has_dash and "-----BEGIN " in text and _RX_PRIVATE_KEY.search(text) is not None:
        return "private_key_block"
    return ""


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class ClipboardOpsSpec:
    op: str  # "read" | "write" | "clear" | "copy_selection"
    text: str = ""
    max_chars: int = 8000
    timeout_ms: int = 600
    restore_clipboard: bool = False


_CO_S0 = ClipboardOpsSpec.op.__set__
_CO_S1 = ClipboardOpsSpec.text.__set__
_CO_S2 = ClipboardOpsSpec.max_chars.__set__
_CO_S3 = ClipboardOpsSpec.timeout_ms.__set__
_CO_S4 = ClipboardOpsSpec.restore_clipboard.__set__


def _new_clipboard_ops_spec(
    op: str,
    text: str,
    max_chars: int,
    timeout_ms: int,
    restore_clipboard: bool,
    _new: Any = _OBJ_NEW,
    _cls: Any = ClipboardOpsSpec,
    _s0: Any = _CO_S0,
    _s1: Any = _CO_S1,
    _s2: Any = _CO_S2,
    _s3: Any = _CO_S3,
    _s4: Any = _CO_S4,
) -> ClipboardOpsSpec:
    obj = _new(_cls)
    _s0(obj, op)
    _s1(obj, text)
    _s2(obj, max_chars)
    _s3(obj, timeout_ms)
    _s4(obj, restore_clipboard)
    return obj


@dataclass(slots=True)
class ClipboardOpsOutcome:
    ok: bool
    status: str  # "ok" | "dry_run" | "denied" | "confirmation_required" | "blocked_by_emergency_stop" | "copy_timeout" | "clipboard_failed"
    op: str
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    danger_category: str = ""
    countdown_ms: int = 0
    text: str = ""
    char_count: int = 0
    truncated: bool = False
    redacted: bool = False
    restored_previous: bool = False
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "op": self.op,
            "text": self.text,
            "char_count": self.char_count,
            "truncated": self.truncated,
            "redacted": self.redacted,
            "restored_previous": self.restored_previous,
            "elapsed_ms": self.elapsed_ms,
        }


_CLIPBOARD_OPS_ALLOWED = frozenset(("kind", "op", "text", "max_chars", "timeout_ms", "restore_clipboard"))


def parse_clipboard_ops_spec(raw: dict[str, Any], *, index: int = 0) -> ClipboardOpsSpec:
    """Strictly validates a `clipboard_ops` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _CLIPBOARD_OPS_ALLOWED):
        extra = sorted(raw.keys() - _CLIPBOARD_OPS_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    op = raw.get("op")
    if (type(op) is not str and not isinstance(op, str)) or op not in _VALID_CLIPBOARD_OPS:
        raise ValueError(
            f"Validation failed at 'actions[{index}].op': must be one of {sorted(_VALID_CLIPBOARD_OPS)}"
        )

    text = ""
    if op == "write":
        text_raw = raw.get("text")
        if type(text_raw) is not str and not isinstance(text_raw, str):
            raise ValueError(f"Validation failed at 'actions[{index}].text': string required when op='write'")
        if len(text_raw) > 200_000:
            raise ValueError(f"Validation failed at 'actions[{index}].text': exceeds max length 200000 chars")
        text = text_raw
        if len(raw) <= (3 if "kind" in raw else 2):
            return _new_clipboard_ops_spec(op, text, 8000, 600, False)
    elif "text" in raw and raw["text"] is not None:
        raise ValueError(f"Validation failed at 'actions[{index}].text': only valid when op='write'")
    elif len(raw) <= (2 if "kind" in raw else 1):
        return _new_clipboard_ops_spec(op, "", 8000, 600, False)

    max_chars = 8000
    if "max_chars" in raw:
        mc = raw["max_chars"]
        if (type(mc) is not int and (isinstance(mc, bool) or not isinstance(mc, int))) or mc < 1 or mc > 65536:
            raise ValueError(f"Validation failed at 'actions[{index}].max_chars': integer in [1, 65536] required")
        max_chars = mc if type(mc) is int else int(mc)

    timeout_ms = 600
    if "timeout_ms" in raw:
        tm = raw["timeout_ms"]
        if (type(tm) is not int and (isinstance(tm, bool) or not isinstance(tm, int))) or tm < 50 or tm > 5000:
            raise ValueError(f"Validation failed at 'actions[{index}].timeout_ms': integer in [50, 5000] required")
        timeout_ms = tm if type(tm) is int else int(tm)

    restore_clip = False
    if "restore_clipboard" in raw:
        restore_clip = raw["restore_clipboard"]
        if type(restore_clip) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].restore_clipboard': boolean required")

    return _new_clipboard_ops_spec(op, text, max_chars, timeout_ms, restore_clip)


def _default_read_clipboard() -> str:
    from veripane_core_py.uia import read_clipboard_text

    return read_clipboard_text()


def _default_write_clipboard(text: str) -> bool:
    from veripane_core_py.uia import write_clipboard_text

    return write_clipboard_text(text)


def _default_clear_clipboard() -> bool:
    from veripane_core_py.uia import clear_clipboard

    return clear_clipboard()


def _default_clipboard_seq() -> int:
    from veripane_core_py.uia import get_clipboard_sequence_number

    return get_clipboard_sequence_number()


async def execute_clipboard_ops(
    spec: ClipboardOpsSpec,
    *,
    ipc: Any,
    foreground: ForegroundWindowInfo | None,
    gatekeeper: PreActionGatekeeper,
    session_id: str,
    is_live: bool,
    is_emergency_stopped: Callable[[], bool],
    read_fn: Callable[[], str] | None = None,
    write_fn: Callable[[str], bool] | None = None,
    clear_fn: Callable[[], bool] | None = None,
    seq_fn: Callable[[], int] | None = None,
) -> ClipboardOpsOutcome:
    """Executes `clipboard_ops` with E-Stop, Gatekeeper Tier-3 privacy guard, and secret redaction."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return ClipboardOpsOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            op=spec.op,
            error_code="emergency_stop_active",
            reason=f"Blocked clipboard_ops({spec.op}): EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    # Always inspect foreground window against Gatekeeper so Tier-3 apps (password managers,
    # banking, UAC, VeriPane consent/HUD) are strictly protected from clipboard exfiltration or injection!
    fg = foreground
    if fg is None and ipc is not None:
        try:
            snap = await ipc.request_uia(max_elements=0)
            fg = snap.foreground if snap is not None else None
        except Exception:
            fg = None

    if spec.op == "read":
        # Tier-3 check even on read (matches read_text privacy guarantee!)
        dec_fg = gatekeeper.evaluate(
            action=ClickAction(x=500, y=500),
            foreground=fg,
            session_id=session_id,
        )
        if dec_fg.tier == AuthTier.TIER_3_NEVER_TOUCH:
            return ClipboardOpsOutcome(
                ok=False,
                status="denied",
                op=spec.op,
                error_code=dec_fg.rule_id or "tier3_clipboard_redacted",
                tier=AuthTier.TIER_3_NEVER_TOUCH.value,
                rule_id=dec_fg.rule_id,
                redacted=True,
                reason=f"Redacted clipboard_ops(read) while Tier-3 sensitive window is active: {dec_fg.reason}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )

        reader = read_fn or _default_read_clipboard
        raw_txt = await asyncio.to_thread(reader)
        secret_rule = contains_sensitive_secret(raw_txt)
        if secret_rule:
            return ClipboardOpsOutcome(
                ok=False,
                status="denied",
                op=spec.op,
                error_code="clipboard_secret_redacted",
                tier=AuthTier.TIER_3_NEVER_TOUCH.value,
                rule_id=f"secret_{secret_rule}",
                redacted=True,
                reason=f"Redacted clipboard content matching high-confidence secret pattern ({secret_rule})",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )
        truncated = len(raw_txt) > spec.max_chars
        out_txt = raw_txt[: spec.max_chars] if truncated else raw_txt
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return ClipboardOpsOutcome(
            ok=True,
            status="ok",
            op=spec.op,
            text=out_txt,
            char_count=len(raw_txt),
            truncated=truncated,
            reason=f"Read {len(raw_txt)} char(s) from clipboard in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
        )

    # Mutating / active-window operations: write, clear, copy_selection
    # - `copy_selection` injects Ctrl+C into the foreground window (in terminals Ctrl+C is SIGINT!),
    #   so it undergoes full foreground Gatekeeper checks (including Tier-2 terminal_input).
    # - `write` / `clear` only touch the Windows clipboard without sending keystrokes to the
    #   foreground window: always enforce Tier-3 foreground hard-deny (password managers / UAC /
    #   banking / VeriPane HUD) and Tier-1 session/One-Time Auth checks, without falsely tripping
    #   `terminal_input` merely because a terminal window happens to be focused.
    if spec.op == "copy_selection":
        decision = gatekeeper.evaluate(
            action=HotkeyAction(keys=["ctrl", "c"]), foreground=fg, session_id=session_id
        )
    else:
        fg_dec = gatekeeper.evaluate(action=ClickAction(x=500, y=500), foreground=fg, session_id=session_id)
        if fg_dec.tier == AuthTier.TIER_3_NEVER_TOUCH:
            decision = fg_dec
        elif spec.op == "write":
            decision = gatekeeper.evaluate(
                action=TypeTextAction(text=spec.text), foreground=None, session_id=session_id
            )
        else:
            decision = gatekeeper.evaluate(
                action=ClickAction(x=500, y=500), foreground=None, session_id=session_id
            )
    if decision.verdict != GateVerdict.ALLOW:
        is_confirm = decision.verdict == GateVerdict.REQUIRE_CONFIRMATION
        return ClipboardOpsOutcome(
            ok=False,
            status="confirmation_required" if is_confirm else "denied",
            op=spec.op,
            error_code="tier2_confirmation_required" if is_confirm else (decision.rule_id or "gatekeeper_denied"),
            tier=decision.tier.value,
            rule_id=decision.rule_id,
            danger_category=getattr(decision, "danger_category", ""),
            countdown_ms=decision.countdown_ms,
            redacted=(decision.tier == AuthTier.TIER_3_NEVER_TOUCH),
            reason=decision.reason,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    if not is_live:
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        return ClipboardOpsOutcome(
            ok=True,
            status="dry_run",
            op=spec.op,
            tier=decision.tier.value,
            char_count=len(spec.text) if spec.op == "write" else 0,
            reason=f"[dry-run] Would execute clipboard_ops({spec.op})",
            elapsed_ms=elapsed,
        )

    reader = read_fn or _default_read_clipboard
    writer = write_fn or _default_write_clipboard
    clearer = clear_fn or _default_clear_clipboard
    sequencer = seq_fn or _default_clipboard_seq

    if spec.op == "write":
        ok_w = await asyncio.to_thread(writer, spec.text)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        if not ok_w:
            return ClipboardOpsOutcome(
                ok=False,
                status="clipboard_failed",
                op=spec.op,
                error_code="clipboard_write_failed",
                tier=decision.tier.value,
                reason="Win32 write_clipboard_text failed",
                elapsed_ms=elapsed,
            )
        return ClipboardOpsOutcome(
            ok=True,
            status="ok",
            op=spec.op,
            tier=decision.tier.value,
            char_count=len(spec.text),
            reason=f"Wrote {len(spec.text)} char(s) to clipboard in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
        )

    if spec.op == "clear":
        ok_c = await asyncio.to_thread(clearer)
        elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
        if not ok_c:
            return ClipboardOpsOutcome(
                ok=False,
                status="clipboard_failed",
                op=spec.op,
                error_code="clipboard_clear_failed",
                tier=decision.tier.value,
                reason="Win32 clear_clipboard failed",
                elapsed_ms=elapsed,
            )
        return ClipboardOpsOutcome(
            ok=True,
            status="ok",
            op=spec.op,
            tier=decision.tier.value,
            reason=f"Cleared clipboard in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
        )

    # op == "copy_selection": Ctrl+C + GetClipboardSequenceNumber polling + privacy check + optional restore
    prev_seq = await asyncio.to_thread(sequencer)
    prev_text = await asyncio.to_thread(reader) if spec.restore_clipboard else ""
    res_copy = await ipc.execute_action(HotkeyAction(keys=["ctrl", "c"]))
    if res_copy.blocked_by_emergency_stop or not res_copy.ok:
        return ClipboardOpsOutcome(
            ok=False,
            status="blocked_by_emergency_stop" if res_copy.blocked_by_emergency_stop else "clipboard_failed",
            op=spec.op,
            error_code="emergency_stop_active" if res_copy.blocked_by_emergency_stop else "copy_hotkey_failed",
            tier=decision.tier.value,
            blocked_by_emergency_stop=bool(res_copy.blocked_by_emergency_stop),
            reason=res_copy.message or "Ctrl+C failed during copy_selection",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    deadline = time.perf_counter() + (spec.timeout_ms / 1000.0)
    changed = False
    while time.perf_counter() < deadline:
        if is_emergency_stopped():
            return ClipboardOpsOutcome(
                ok=False,
                status="blocked_by_emergency_stop",
                op=spec.op,
                error_code="emergency_stop_active",
                tier=decision.tier.value,
                blocked_by_emergency_stop=True,
                reason="Aborted clipboard_ops(copy_selection): EMERGENCY_STOP activated",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )
        cur_seq = await asyncio.to_thread(sequencer)
        if prev_seq != 0 and cur_seq != prev_seq:
            changed = True
            break
        await asyncio.sleep(0.025)

    copied = await asyncio.to_thread(reader)
    restored = False
    if spec.restore_clipboard:
        if prev_text:
            restored = bool(await asyncio.to_thread(writer, prev_text))
        else:
            restored = bool(await asyncio.to_thread(clearer))

    secret_rule = contains_sensitive_secret(copied)
    if secret_rule:
        return ClipboardOpsOutcome(
            ok=False,
            status="denied",
            op=spec.op,
            error_code="clipboard_secret_redacted",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id=f"secret_{secret_rule}",
            redacted=True,
            restored_previous=restored,
            reason=f"Redacted copied selection matching high-confidence secret pattern ({secret_rule})",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
        )

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    if not changed and not copied:
        return ClipboardOpsOutcome(
            ok=False,
            status="copy_timeout",
            op=spec.op,
            error_code="copy_selection_empty",
            tier=decision.tier.value,
            restored_previous=restored,
            reason=f"Clipboard did not receive text within {spec.timeout_ms} ms after Ctrl+C",
            elapsed_ms=elapsed,
        )

    truncated = len(copied) > spec.max_chars
    out_txt = copied[: spec.max_chars] if truncated else copied
    return ClipboardOpsOutcome(
        ok=True,
        status="ok",
        op=spec.op,
        tier=decision.tier.value,
        text=out_txt,
        char_count=len(copied),
        truncated=truncated,
        restored_previous=restored,
        reason=f"Copied {len(copied)} char(s) from active selection in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
    )

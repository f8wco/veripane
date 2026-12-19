from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterator

_REDACT_RX = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
)
_REDACT_SUB = _REDACT_RX.sub
_FAST_JSON_ENCODE = json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).encode


def iter_lines_reverse(path: Path, *, chunk_size: int = 16384) -> Iterator[bytes]:
    """Yields raw lines (stripped of trailing CR/LF) from EOF toward BOF in O(k) disk reads.

    UTF-8 safe: keeps partial line bytes in `carry` across chunk boundaries so multi-byte
    sequences are never split mid-character.
    """
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        pos = f.tell()
        if pos <= 0:
            return
        carry = b""
        while pos > 0:
            read_sz = min(chunk_size, pos)
            pos -= read_sz
            f.seek(pos)
            buf = f.read(read_sz) + carry
            parts = buf.split(b"\n")
            carry = parts[0]
            for raw_line in reversed(parts[1:]):
                stripped = raw_line.rstrip(b"\r")
                if stripped:
                    yield stripped
        if carry:
            stripped = carry.rstrip(b"\r")
            if stripped:
                yield stripped


def _sanitize_str(s: str) -> str:
    # Lossless C-level prefilter: every _REDACT_RX alternative is >= 19 chars and
    # starts with one of four literal prefixes ("sk-", "AIza", "ghp_", "github_pat_").
    if len(s) < 19 or (
        "sk-" not in s and "AIza" not in s and "ghp_" not in s and "github_pat_" not in s
    ):
        return s
    return _REDACT_SUB("[REDACTED]", s)


def _sanitize(obj: Any) -> Any:
    """Losslessly redacts API tokens in nested audit payloads using copy-on-write traversal.

    Zero dict/list allocations on clean payloads while preserving caller immutability
    whenever any nested string requires redaction.
    """
    t = type(obj)
    if t is str:
        if len(obj) < 19 or (
            "sk-" not in obj and "AIza" not in obj and "ghp_" not in obj and "github_pat_" not in obj
        ):
            return obj
        return _REDACT_SUB("[REDACTED]", obj)
    if t is dict:
        out_d: dict[Any, Any] | None = None
        for k, v in obj.items():
            vt = type(v)
            if vt is str:
                if len(v) < 19 or (
                    "sk-" not in v and "AIza" not in v and "ghp_" not in v and "github_pat_" not in v
                ):
                    continue
                nv: Any = _REDACT_SUB("[REDACTED]", v)
                if nv is v:
                    continue
            elif vt is dict or vt is list:
                nv = _sanitize(v)
                if nv is v:
                    continue
            elif vt is int or vt is bool or vt is float or v is None:
                continue
            else:
                nv = _sanitize(v)
                if nv is v:
                    continue
            if out_d is None:
                out_d = dict(obj)
            out_d[k] = nv
        return obj if out_d is None else out_d
    if t is list:
        out_l: list[Any] | None = None
        for i, v in enumerate(obj):
            vt = type(v)
            if vt is str:
                if len(v) < 19 or (
                    "sk-" not in v and "AIza" not in v and "ghp_" not in v and "github_pat_" not in v
                ):
                    continue
                nv = _REDACT_SUB("[REDACTED]", v)
                if nv is v:
                    continue
            elif vt is dict or vt is list:
                nv = _sanitize(v)
                if nv is v:
                    continue
            elif vt is int or vt is bool or vt is float or v is None:
                continue
            else:
                nv = _sanitize(v)
                if nv is v:
                    continue
            if out_l is None:
                out_l = list(obj)
            out_l[i] = nv
        return obj if out_l is None else out_l
    if isinstance(obj, str):
        return _sanitize_str(obj)
    if isinstance(obj, dict):
        return {k: _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize(v) for v in obj]
    return obj


class AuditLogger:
    """Append-only structured JSONL audit log for every MCP session & desktop action."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
        self._log_path_str = str(self.log_path)
        self._dir_ready = False
        self._lock = threading.Lock()

    def record(
        self,
        *,
        event_type: str,
        tool: str,
        client_name: str = "",
        session_id: str = "",
        auth_tier: str = "",
        verdict: str = "",
        ok: bool = True,
        duration_ms: float = 0.0,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        raw_details = details if details else {}
        entry = {
            "timestamp_ms": int(time.time() * 1000),
            "event_type": event_type,
            "tool": tool,
            "client_name": client_name,
            "session_id": session_id,
            "auth_tier": auth_tier,
            "verdict": verdict,
            "ok": ok,
            "duration_ms": round(duration_ms, 2),
            "details": raw_details,
        }
        encoded = _FAST_JSON_ENCODE(entry)
        # Lossless C-speed post-encode prefilter: all 4 _REDACT_RX prefixes are pure unescaped ASCII,
        # so clean audit payloads (99.99% of calls) skip recursive dict/list traversal completely!
        if raw_details and (
            "sk-" in encoded or "AIza" in encoded or "ghp_" in encoded or "github_pat_" in encoded
        ):
            sanitized = _sanitize(raw_details)
            if sanitized is not raw_details:
                entry["details"] = sanitized
                encoded = _FAST_JSON_ENCODE(entry)
        line = encoded + "\n"
        with self._lock:
            if not self._dir_ready:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._log_path_str = str(self.log_path)
                self._dir_ready = True
            try:
                with open(self._log_path_str, "a", encoding="utf-8") as f:
                    f.write(line)
            except FileNotFoundError:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                self._log_path_str = str(self.log_path)
                with open(self._log_path_str, "a", encoding="utf-8") as f:
                    f.write(line)
        return entry

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(200, limit))
        rev_entries: list[dict[str, Any]] = []
        with self._lock:
            if not self.log_path.exists():
                return []
            for raw_b in iter_lines_reverse(self.log_path):
                try:
                    obj = json.loads(raw_b.decode("utf-8", errors="replace"))
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict):
                    rev_entries.append(obj)
                    if len(rev_entries) >= limit:
                        break
        rev_entries.reverse()
        return rev_entries

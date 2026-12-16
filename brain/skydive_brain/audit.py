from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from typing import Any

_REDACT_RX = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{30,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"
)


def _sanitize(obj: Any) -> Any:
    if isinstance(obj, str):
        return _REDACT_RX.sub("[REDACTED]", obj)
    if isinstance(obj, dict):
        return {k: _sanitize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize(v) for v in obj]
    return obj


class AuditLogger:
    """Append-only structured JSONL audit log for every MCP session & desktop action."""

    def __init__(self, log_path: str | Path) -> None:
        self.log_path = Path(log_path)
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
            "details": _sanitize(details or {}),
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        return entry

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(200, limit))
        with self._lock:
            if not self.log_path.exists():
                return []
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        out: list[dict[str, Any]] = []
        for raw in lines[-limit:]:
            try:
                out.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return out

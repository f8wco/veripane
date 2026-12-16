from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path


def _normalize_pattern(text: str) -> str:
    low = text.strip().lower()
    low = re.sub(r"\s+", " ", low)
    return low


@dataclass
class MemoryEntry:
    skill_key: str
    app_name: str
    intent_kind: str  # e.g. "calc_expr", "notepad_write", "edge_search", "generic_macro"
    goal_pattern: str
    action_template: list[dict] = field(default_factory=list)
    hit_count: int = 0
    success_count: int = 0
    avg_latency_ms: float = 0.0
    last_used_epoch: float = 0.0


class ActionMemoryStore:
    """Persistent action-trajectory memory enabling sub-3s replay of learned desktop skills."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        self._entries: dict[str, MemoryEntry] = {}
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, dict):
                        self._entries[k] = MemoryEntry(**v)
        except Exception:
            self._entries = {}

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {k: asdict(v) for k, v in self._entries.items()}
        self.path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def record_success(
        self,
        *,
        skill_key: str,
        app_name: str,
        intent_kind: str,
        goal: str,
        action_template: list[dict],
        latency_ms: float,
    ) -> MemoryEntry:
        now = time.time()
        norm_goal = _normalize_pattern(goal)
        with self._lock:
            existing = self._entries.get(skill_key)
            if existing is None:
                entry = MemoryEntry(
                    skill_key=skill_key,
                    app_name=app_name,
                    intent_kind=intent_kind,
                    goal_pattern=norm_goal,
                    action_template=action_template,
                    hit_count=1,
                    success_count=1,
                    avg_latency_ms=round(latency_ms, 1),
                    last_used_epoch=now,
                )
            else:
                n = existing.success_count + 1
                new_avg = ((existing.avg_latency_ms * existing.success_count) + latency_ms) / n
                entry = MemoryEntry(
                    skill_key=skill_key,
                    app_name=app_name,
                    intent_kind=intent_kind,
                    goal_pattern=existing.goal_pattern or norm_goal,
                    action_template=action_template or existing.action_template,
                    hit_count=existing.hit_count + 1,
                    success_count=n,
                    avg_latency_ms=round(new_avg, 1),
                    last_used_epoch=now,
                )
            self._entries[skill_key] = entry
            self._save()
            return entry

    def lookup_by_key(self, skill_key: str) -> MemoryEntry | None:
        with self._lock:
            return self._entries.get(skill_key)

    def lookup_by_goal(self, goal: str) -> MemoryEntry | None:
        norm = _normalize_pattern(goal)
        with self._lock:
            for entry in self._entries.values():
                if entry.goal_pattern == norm:
                    return entry
            return None

    def stats(self) -> dict:
        with self._lock:
            return {
                "total_skills": len(self._entries),
                "total_replays": sum(e.hit_count for e in self._entries.values()),
                "skills": [
                    {
                        "skill_key": e.skill_key,
                        "app_name": e.app_name,
                        "intent_kind": e.intent_kind,
                        "success_count": e.success_count,
                        "avg_latency_ms": e.avg_latency_ms,
                    }
                    for e in self._entries.values()
                ],
            }

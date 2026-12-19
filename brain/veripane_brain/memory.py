from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def _normalize_pattern(text: str) -> str:
    return " ".join(text.lower().split())


@dataclass(slots=True)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_key": self.skill_key,
            "app_name": self.app_name,
            "intent_kind": self.intent_kind,
            "goal_pattern": self.goal_pattern,
            "action_template": self.action_template,
            "hit_count": self.hit_count,
            "success_count": self.success_count,
            "avg_latency_ms": self.avg_latency_ms,
            "last_used_epoch": self.last_used_epoch,
        }


class ActionMemoryStore:
    """Persistent action-trajectory memory enabling sub-3s replay of learned desktop skills.

    Maintains an O(1) `goal_pattern -> skill_key` index, flat zero-reflection serialization cache,
    compact JSON output, and crash-safe atomic temp-file replacement on persistence.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self._lock = threading.Lock()
        self._entries: dict[str, MemoryEntry] = {}
        self._goal_index: dict[str, str] = {}
        self._serialized: dict[str, dict[str, Any]] = {}
        if self.path is not None and self.path.exists():
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k, v in raw.items():
                    if isinstance(v, dict):
                        entry = MemoryEntry(**v)
                        self._entries[k] = entry
                        self._serialized[k] = entry.to_dict()
                        if entry.goal_pattern and entry.goal_pattern not in self._goal_index:
                            self._goal_index[entry.goal_pattern] = k
        except Exception:
            self._entries = {}
            self._goal_index = {}
            self._serialized = {}

    def _save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Keep serialized cache synchronized even if a caller mutated _entries directly
        if len(self._serialized) != len(self._entries):
            self._serialized = {k: v.to_dict() for k, v in self._entries.items()}
        payload = json.dumps(self._serialized, ensure_ascii=False, separators=(",", ":"))
        tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        try:
            tmp_path.write_text(payload, encoding="utf-8")
            os.replace(tmp_path, self.path)
        except Exception:
            # Clean fallback if atomic replace fails on locked FS
            self.path.write_text(payload, encoding="utf-8")
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass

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
            self._serialized[skill_key] = entry.to_dict()
            if entry.goal_pattern:
                self._goal_index[entry.goal_pattern] = skill_key
            self._save()
            return entry

    def lookup_by_key(self, skill_key: str) -> MemoryEntry | None:
        with self._lock:
            return self._entries.get(skill_key)

    def lookup_by_goal(self, goal: str) -> MemoryEntry | None:
        norm = _normalize_pattern(goal)
        with self._lock:
            key = self._goal_index.get(norm)
            if key is not None:
                hit = self._entries.get(key)
                if hit is not None and hit.goal_pattern == norm:
                    return hit
            # Fallback if _entries was populated externally
            if len(self._goal_index) < len(self._entries):
                for k, entry in self._entries.items():
                    if entry.goal_pattern and entry.goal_pattern not in self._goal_index:
                        self._goal_index[entry.goal_pattern] = k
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

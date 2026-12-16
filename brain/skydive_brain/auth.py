from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum


class AuthTier(str, Enum):
    """4-tier authorization model for external AI desktop control plugins."""

    TIER_0_DEFAULT_OPEN = "tier0_default_open"          # Observe screen & safe clicks/typing in normal apps
    TIER_1_SESSION_GRANT = "tier1_session_grant"        # Login screens & guarded/specified apps require active session
    TIER_2_CONFIRM_EACH = "tier2_confirm_each"          # Send / Delete / Pay / Publish require per-action confirmation
    TIER_3_NEVER_TOUCH = "tier3_never_touch"            # CAPTCHAs, payment passwords/PINs, password managers, UAC (HARD DENY)


DEFAULT_GUARDED_APPS: frozenset[str] = frozenset(
    {
        "msedge.exe",
        "chrome.exe",
        "firefox.exe",
        "brave.exe",
        "wechat.exe",
        "weixin.exe",
        "qq.exe",
        "dingtalk.exe",
        "feishu.exe",
        "lark.exe",
        "outlook.exe",
        "olk.exe",
        "slack.exe",
        "discord.exe",
        "telegram.exe",
        "teams.exe",
    }
)


@dataclass
class SessionGrant:
    session_id: str
    client_name: str
    allowed_apps: set[str]
    allow_login: bool
    created_at: float
    expires_at: float
    revoked: bool = False
    actions_executed: int = 0
    note: str = ""

    def is_active(self, now: float | None = None) -> bool:
        t = time.time() if now is None else now
        return (not self.revoked) and (t < self.expires_at)

    def covers_app(self, process_name: str) -> bool:
        norm = process_name.strip().lower()
        if "*" in self.allowed_apps:
            return True
        if norm in self.allowed_apps:
            return True
        # Allow matching without .exe suffix (e.g. "msedge" matches "msedge.exe")
        stem = norm[:-4] if norm.endswith(".exe") else norm
        return stem in self.allowed_apps or f"{stem}.exe" in self.allowed_apps

    def to_public_dict(self) -> dict:
        now = time.time()
        return {
            "session_id": self.session_id,
            "client_name": self.client_name,
            "allowed_apps": sorted(self.allowed_apps),
            "allow_login": self.allow_login,
            "active": self.is_active(now),
            "revoked": self.revoked,
            "remaining_sec": max(0, int(self.expires_at - now)),
            "actions_executed": self.actions_executed,
            "note": self.note,
        }

    def to_masked_history_dict(self) -> dict:
        """Minimal-disclosure summary for historical (revoked or expired) sessions."""
        now = time.time()
        sid = self.session_id
        masked_id = f"{sid[:5]}****{sid[-4:]}" if len(sid) > 9 else "****"
        return {
            "session_id_masked": masked_id,
            "client_name": self.client_name,
            "allowed_apps_count": len(self.allowed_apps),
            "active": False,
            "revoked": self.revoked,
            "expired": now >= self.expires_at,
            "actions_executed": self.actions_executed,
        }


class AuthorizationManager:
    """Manages user-opened Tier-1 session grants for external AI tools (MCP clients)."""

    def __init__(self, guarded_apps: set[str] | frozenset[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionGrant] = {}
        self.guarded_apps: set[str] = {
            a.strip().lower() for a in (guarded_apps if guarded_apps is not None else DEFAULT_GUARDED_APPS)
        }

    def is_guarded_app(self, process_name: str) -> bool:
        norm = process_name.strip().lower()
        if not norm:
            return False
        if norm in self.guarded_apps:
            return True
        stem = norm[:-4] if norm.endswith(".exe") else norm
        return stem in self.guarded_apps or f"{stem}.exe" in self.guarded_apps

    def open_session(
        self,
        *,
        client_name: str,
        allowed_apps: list[str],
        allow_login: bool = False,
        ttl_sec: int = 600,
        note: str = "",
    ) -> SessionGrant:
        now = time.time()
        ttl = max(30, min(3600, int(ttl_sec)))
        normalized_apps = {a.strip().lower() for a in allowed_apps if a.strip()}
        grant = SessionGrant(
            session_id=f"sess-{uuid.uuid4().hex[:12]}",
            client_name=client_name.strip() or "external-ai",
            allowed_apps=normalized_apps,
            allow_login=bool(allow_login),
            created_at=now,
            expires_at=now + ttl,
            note=note,
        )
        with self._lock:
            self._sessions[grant.session_id] = grant
        return grant

    def revoke_session(self, session_id: str) -> bool:
        with self._lock:
            grant = self._sessions.get(session_id)
            if grant is None:
                return False
            grant.revoked = True
            return True

    def revoke_all(self) -> int:
        with self._lock:
            count = 0
            for grant in self._sessions.values():
                if not grant.revoked:
                    grant.revoked = True
                    count += 1
            return count

    def get_session(self, session_id: str) -> SessionGrant | None:
        with self._lock:
            return self._sessions.get(session_id)

    def list_sessions(self) -> list[dict]:
        with self._lock:
            return [g.to_public_dict() for g in self._sessions.values()]

    def list_active_sessions(self) -> list[dict]:
        now = time.time()
        with self._lock:
            return [g.to_public_dict() for g in self._sessions.values() if g.is_active(now)]

    def list_historical_sessions(self, *, masked: bool = True, limit: int = 20) -> list[dict]:
        now = time.time()
        lim = max(0, min(200, int(limit)))
        with self._lock:
            hist = [g for g in self._sessions.values() if not g.is_active(now)]
            hist.sort(key=lambda g: g.created_at, reverse=True)
            sliced = hist[:lim] if lim > 0 else []
            return [
                g.to_masked_history_dict() if masked else g.to_public_dict()
                for g in sliced
            ]

    def check_tier1_access(
        self,
        *,
        session_id: str,
        process_name: str,
        requires_login: bool = False,
    ) -> tuple[bool, str]:
        """Checks whether `session_id` authorizes operating `process_name` / login flow."""
        if not session_id:
            need = "login flow" if requires_login else f"guarded app '{process_name}'"
            return (False, f"Tier-1 session authorization required for {need} (call session_open first)")

        with self._lock:
            grant = self._sessions.get(session_id)
            if grant is None:
                return (False, f"Unknown session_id '{session_id}'")
            if not grant.is_active():
                return (False, f"Session '{session_id}' has expired or been revoked")
            if requires_login and not grant.allow_login:
                return (False, f"Session '{session_id}' does not grant login authorization (allow_login=False)")
            if process_name and self.is_guarded_app(process_name) and not grant.covers_app(process_name):
                return (
                    False,
                    f"Session '{session_id}' does not authorize app '{process_name}' "
                    f"(allowed: {sorted(grant.allowed_apps)})",
                )
            grant.actions_executed += 1
            return (True, f"Authorized by session '{session_id}' ({grant.client_name})")

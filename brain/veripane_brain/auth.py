from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal


class AuthTier(str, Enum):
    """4-tier authorization model (used directly in strict mode and as audit classification in one-time mode)."""

    TIER_0_DEFAULT_OPEN = "tier0_default_open"          # Observe screen & normal authorized actions
    TIER_1_SESSION_GRANT = "tier1_session_grant"        # One-time auth / guarded app session grant
    TIER_2_CONFIRM_EACH = "tier2_confirm_each"          # 5 real danger classes require local confirmation
    TIER_3_NEVER_TOUCH = "tier3_never_touch"            # Passwords, CAPTCHAs, password managers, UAC (HARD DENY)


OneTimeScope = Literal["all", "allowlist", "read_only"]
OneTimeDuration = Literal["session", "24h"]

ONE_TIME_24H_SEC = 24 * 3600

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


def _expand_app_names(apps: set[str] | frozenset[str]) -> frozenset[str]:
    """Pre-expands normalized process names to include both bare stem and `.exe` forms for O(1) lookup."""
    out: set[str] = set()
    for a in apps:
        if not a:
            continue
        out.add(a)
        if a == "*":
            continue
        if a.endswith(".exe"):
            out.add(a[:-4])
        else:
            out.add(f"{a}.exe")
    return frozenset(out)


_DEFAULT_GUARDED_MATCH: frozenset[str] = _expand_app_names(DEFAULT_GUARDED_APPS)


def format_remaining_human(remaining_sec: int | None, duration_mode: str = "session") -> str:
    """Formats remaining authorization lifetime concisely for HUD & API responses."""
    if remaining_sec is None:
        return "本次会话" if duration_mode == "session" else "有效"
    if remaining_sec <= 0:
        return "0s"
    sec_i = int(remaining_sec)
    if sec_i < 60:
        return f"{sec_i}s"
    if sec_i < 3600:
        minutes, secs = divmod(sec_i, 60)
        return f"{minutes}m{secs:02d}s"
    hours, rem = divmod(sec_i, 3600)
    minutes = rem // 60
    return f"{hours}h{minutes:02d}m"


@dataclass(slots=True)
class OneTimeGrant:
    """User-confirmed One-Time Authorization grant (all / allowlist / read_only; session / 24h).

    Once granted by the local user on the host desktop:
    - Normal operations (click, type, scroll, drag, launch, close, focus, copy/paste, save) run
      with ZERO confirmation popups inside the authorized scope.
    - The 5 real danger classes still require local-only confirmation.
    - Passwords, CAPTCHAs, UAC, and password managers remain Tier-3 HARD DENIED.
    - Upon expiry or revocation, the runtime automatically reverts to read-only mode.
    """

    grant_id: str
    client_name: str
    scope: OneTimeScope
    allowed_apps: set[str]
    duration_mode: OneTimeDuration
    created_at: float
    expires_at: float | None
    idle_timeout_sec: int | None = 7200
    last_activity_at: float = field(default_factory=time.time)
    revoked: bool = False
    revoked_reason: str = ""
    actions_executed: int = 0
    granted_by: str = "local_user"
    note: str = ""
    _match_apps: frozenset[str] = field(init=False, repr=False)
    _has_wildcard: bool = field(init=False, repr=False)
    _allowed_sorted: tuple[str, ...] = field(init=False, repr=False)
    _all_reason_prefix: str = field(init=False, repr=False)
    _session_all_reason: str = field(init=False, repr=False)
    _allow_reason_prefix: str = field(init=False, repr=False)
    _not_in_allowlist_suffix: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._match_apps = _expand_app_names(self.allowed_apps)
        self._has_wildcard = "*" in self.allowed_apps
        self._allowed_sorted = tuple(sorted(self.allowed_apps))
        self._all_reason_prefix = f"Authorized by one-time grant '{self.grant_id}' (scope=all, remaining="
        eff_idle = self.idle_timeout_sec if (self.idle_timeout_sec is not None and self.idle_timeout_sec > 0) else None
        self._session_all_reason = f"{self._all_reason_prefix}{format_remaining_human(eff_idle, self.duration_mode)})"
        self._allow_reason_prefix = f"Authorized by one-time grant '{self.grant_id}' (allowlist includes '"
        self._not_in_allowlist_suffix = f"(allowed: {list(self._allowed_sorted)})"

    def remaining_sec(self, now: float | None = None) -> int | None:
        if self.revoked:
            return 0
        t = time.time() if now is None else now
        exp = self.expires_at
        idle = self.idle_timeout_sec
        if exp is None:
            if idle is None or idle <= 0:
                return None
            rem = (self.last_activity_at + idle) - t
            return 0 if rem <= 0.0 else int(rem)
        rem = exp - t
        if idle is not None and idle > 0:
            idle_rem = (self.last_activity_at + idle) - t
            if idle_rem < rem:
                rem = idle_rem
        return 0 if rem <= 0.0 else int(rem)

    def is_expired(self, now: float | None = None) -> bool:
        if self.revoked:
            return False
        t = time.time() if now is None else now
        exp = self.expires_at
        if exp is not None and t >= exp:
            return True
        idle = self.idle_timeout_sec
        if idle is not None and idle > 0 and (t - self.last_activity_at) >= idle:
            return True
        return False

    def is_active(self, now: float | None = None) -> bool:
        if self.revoked:
            return False
        t = time.time() if now is None else now
        exp = self.expires_at
        if exp is not None and t >= exp:
            return False
        idle = self.idle_timeout_sec
        if idle is not None and idle > 0 and (t - self.last_activity_at) >= idle:
            return False
        return True

    def covers_app(self, process_name: str) -> bool:
        scope = self.scope
        if scope == "read_only":
            return False
        if scope == "all" or self._has_wildcard:
            return True
        if not process_name:
            return False
        match_apps = self._match_apps
        if process_name in match_apps:
            return True
        norm = process_name.strip().lower()
        return bool(norm) and (norm in match_apps)

    def touch(self, now: float | None = None) -> None:
        self.last_activity_at = time.time() if now is None else now
        self.actions_executed += 1

    def to_public_dict(self, now: float | None = None) -> dict:
        t = time.time() if now is None else now
        revoked = self.revoked
        if revoked:
            expired = False
            active = False
            rem: int | None = 0
            state = "revoked"
            rem_human = "已撤销"
        else:
            exp = self.expires_at
            idle = self.idle_timeout_sec
            expired = False
            rem = None
            if exp is not None:
                rem_f = exp - t
                if rem_f <= 0.0:
                    expired = True
                    rem = 0
                else:
                    rem = int(rem_f)
            if idle is not None and idle > 0:
                idle_f = (self.last_activity_at + idle) - t
                if idle_f <= 0.0:
                    expired = True
                    rem = 0
                elif rem is None or int(idle_f) < rem:
                    rem = int(idle_f)
            active = not expired
            if expired:
                state = "expired"
                rem_human = "已过期"
            elif self.scope == "read_only":
                state = "read_only"
                rem_human = format_remaining_human(rem, self.duration_mode)
            else:
                state = "authorized"
                rem_human = format_remaining_human(rem, self.duration_mode)
        return {
            "grant_id": self.grant_id,
            "client_name": self.client_name,
            "granted_by": self.granted_by,
            "scope": self.scope,
            "allowed_apps": list(self._allowed_sorted),
            "duration_mode": self.duration_mode,
            "active": active,
            "state": state,
            "can_write": bool(active and self.scope != "read_only"),
            "revoked": revoked,
            "revoked_reason": self.revoked_reason,
            "expired": expired,
            "remaining_sec": rem,
            "remaining_human": rem_human,
            "actions_executed": self.actions_executed,
            "note": self.note,
        }


@dataclass(slots=True)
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
    _match_apps: frozenset[str] = field(init=False, repr=False)
    _has_wildcard: bool = field(init=False, repr=False)
    _allowed_sorted: tuple[str, ...] = field(init=False, repr=False)
    _ok_reason: str = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._match_apps = _expand_app_names(self.allowed_apps)
        self._has_wildcard = "*" in self.allowed_apps
        self._allowed_sorted = tuple(sorted(self.allowed_apps))
        self._ok_reason = f"Authorized by session '{self.session_id}' ({self.client_name})"

    def is_active(self, now: float | None = None) -> bool:
        if self.revoked:
            return False
        return (time.time() if now is None else now) < self.expires_at

    def covers_app(self, process_name: str) -> bool:
        if self._has_wildcard:
            return True
        if not process_name:
            return False
        match_apps = self._match_apps
        if process_name in match_apps:
            return True
        norm = process_name.strip().lower()
        return bool(norm) and (norm in match_apps)

    def to_public_dict(self) -> dict:
        now = time.time()
        rem = self.expires_at - now
        active = (not self.revoked) and (rem > 0.0)
        return {
            "session_id": self.session_id,
            "client_name": self.client_name,
            "allowed_apps": list(self._allowed_sorted),
            "allow_login": self.allow_login,
            "active": active,
            "revoked": self.revoked,
            "remaining_sec": 0 if rem <= 0.0 else int(rem),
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
    """Manages default One-Time Authorization grants and legacy Tier-1 per-app sessions."""

    def __init__(self, guarded_apps: set[str] | frozenset[str] | None = None) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionGrant] = {}
        self._one_time_grant: OneTimeGrant | None = None
        self._one_time_history: list[dict] = []
        if guarded_apps is None:
            self.guarded_apps: set[str] = set(DEFAULT_GUARDED_APPS)
            self._guarded_match: frozenset[str] = _DEFAULT_GUARDED_MATCH
        else:
            self.guarded_apps = {a.strip().lower() for a in guarded_apps}
            self._guarded_match = _expand_app_names(self.guarded_apps)

    def is_guarded_app(self, process_name: str) -> bool:
        if not process_name:
            return False
        gm = self._guarded_match
        if process_name in gm:
            return True
        norm = process_name.strip().lower()
        return bool(norm) and (norm in gm)

    # ---- One-Time Authorization (Default Mode) ----

    def grant_one_time(
        self,
        *,
        scope: OneTimeScope = "all",
        duration_mode: OneTimeDuration = "session",
        allowed_apps: list[str] | set[str] | None = None,
        ttl_sec: float | None = None,
        idle_timeout_sec: int | None = 7200,
        client_name: str = "local-user",
        granted_by: str = "local_user",
        note: str = "",
    ) -> OneTimeGrant:
        """Activates a locally approved One-Time Authorization grant."""
        if scope not in ("all", "allowlist", "read_only"):
            raise ValueError(f"Unsupported one-time auth scope: {scope!r}")
        if duration_mode not in ("session", "24h"):
            raise ValueError(f"Unsupported one-time auth duration_mode: {duration_mode!r}")

        now = time.time()
        expires_at: float | None
        eff_idle: int | None
        if ttl_sec is not None:
            bounded_ttl = max(0.05, min(float(ONE_TIME_24H_SEC), float(ttl_sec)))
            expires_at = now + bounded_ttl
            eff_idle = None if (idle_timeout_sec is None or idle_timeout_sec <= 0) else int(idle_timeout_sec)
        elif duration_mode == "24h":
            expires_at = now + ONE_TIME_24H_SEC
            eff_idle = None
        else:
            # Session grant: valid until process exit, explicit revocation, or idle cap (default 2h)
            expires_at = None
            eff_idle = None if (idle_timeout_sec is None or idle_timeout_sec <= 0) else int(idle_timeout_sec)

        normalized_apps = {a.strip().lower() for a in (allowed_apps or []) if a and a.strip()}
        if scope == "all":
            normalized_apps = {"*"}
        elif scope == "read_only":
            normalized_apps = set()

        grant = OneTimeGrant(
            grant_id=f"ota-{uuid.uuid4().hex[:12]}",
            client_name=client_name.strip() or "local-user",
            scope=scope,
            allowed_apps=normalized_apps,
            duration_mode=duration_mode,
            created_at=now,
            expires_at=expires_at,
            idle_timeout_sec=eff_idle,
            last_activity_at=now,
            granted_by=granted_by,
            note=note,
        )
        with self._lock:
            if self._one_time_grant is not None:
                self._one_time_history.append(self._one_time_grant.to_public_dict(now))
                if len(self._one_time_history) > 50:
                    self._one_time_history = self._one_time_history[-50:]
            self._one_time_grant = grant
        return grant

    def revoke_one_time(self, *, reason: str = "user_revoked", revoke_sessions: bool = True) -> bool:
        """Immediately revokes the active One-Time Grant (reverts to read-only)."""
        changed = False
        with self._lock:
            if self._one_time_grant is not None and not self._one_time_grant.revoked:
                self._one_time_grant.revoked = True
                self._one_time_grant.revoked_reason = reason
                changed = True
            if revoke_sessions:
                for g in self._sessions.values():
                    if not g.revoked:
                        g.revoked = True
                        changed = True
        return changed

    def get_one_time_grant(self, now: float | None = None) -> OneTimeGrant | None:
        t = time.time() if now is None else now
        with self._lock:
            g = self._one_time_grant
            if g is not None and g.is_active(t):
                return g
            return None

    def get_latest_one_time_grant(self) -> OneTimeGrant | None:
        with self._lock:
            return self._one_time_grant

    def one_time_state(self, now: float | None = None) -> dict:
        t = time.time() if now is None else now
        with self._lock:
            g = self._one_time_grant
            if g is None:
                return {
                    "active": False,
                    "state": "not_granted",
                    "scope": "read_only",
                    "allowed_apps": [],
                    "duration_mode": "",
                    "can_write": False,
                    "remaining_sec": 0,
                    "remaining_human": "未授权(只读)",
                    "grant_id": None,
                    "actions_executed": 0,
                    "granted_by": "",
                }
            return g.to_public_dict(t)

    def check_one_time_write_access(self, *, process_name: str, now: float | None = None) -> tuple[bool, str, str]:
        """Checks One-Time Auth write access for `process_name`.

        Returns `(allowed, rule_id, reason)`.
        - When no One-Time Grant has ever been created: returns `(False, "not_granted", ...)` so callers
          know whether to fall back to legacy `session_id` or prompt the local user once.
        - When a One-Time Grant is active (`all` / `allowlist` / `read_only`) or has expired/revoked,
          enforces scope and auto-reversion to read-only strictly!
        """
        t = time.time() if now is None else now
        with self._lock:
            g = self._one_time_grant
            if g is None:
                return (False, "not_granted", "No one-time authorization granted yet")
            if g.revoked:
                return (
                    False,
                    "one_time_auth_revoked",
                    "One-Time Authorization was revoked — reverted to read-only mode; local user must re-authorize.",
                )
            exp = g.expires_at
            idle = g.idle_timeout_sec
            if (exp is not None and t >= exp) or (
                idle is not None and idle > 0 and (t - g.last_activity_at) >= idle
            ):
                return (
                    False,
                    "one_time_auth_expired",
                    "One-Time Authorization expired — automatically reverted to read-only mode; local user must re-authorize.",
                )
            scope = g.scope
            if scope == "read_only":
                return (
                    False,
                    "one_time_auth_read_only",
                    "One-Time Authorization is set to read-only mode — write operations are blocked.",
                )
            if scope == "all":
                g.last_activity_at = t
                g.actions_executed += 1
                if exp is None:
                    return (True, "one_time_auth_all", g._session_all_reason)
                rem_f = exp - t
                if idle is not None and idle > 0 and idle < rem_f:
                    rem_f = float(idle)
                rem_sec = 0 if rem_f <= 0.0 else int(rem_f)
                return (
                    True,
                    "one_time_auth_all",
                    f"{g._all_reason_prefix}{format_remaining_human(rem_sec, g.duration_mode)})",
                )
            # scope == "allowlist"
            if process_name and (
                g._has_wildcard
                or (process_name in g._match_apps)
                or (process_name.strip().lower() in g._match_apps)
            ):
                g.last_activity_at = t
                g.actions_executed += 1
                return (
                    True,
                    "one_time_auth_allowlist",
                    f"{g._allow_reason_prefix}{process_name}')",
                )
            return (
                False,
                "one_time_auth_not_in_allowlist",
                f"One-Time Authorization allowlist does not include '{process_name or 'unknown'}' "
                f"{g._not_in_allowlist_suffix}",
            )

    # ---- Legacy Tier-1 Per-App Session Grants (Strict Mode & Backward Compatibility) ----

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
        ttl = max(30, min(ONE_TIME_24H_SEC, int(ttl_sec)))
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
            if self._one_time_grant is not None and session_id in (self._one_time_grant.grant_id, "one_time"):
                if not self._one_time_grant.revoked:
                    self._one_time_grant.revoked = True
                    self._one_time_grant.revoked_reason = "revoked_via_session_revoke"
                    return True
                return False
            grant = self._sessions.get(session_id)
            if grant is None:
                return False
            grant.revoked = True
            return True

    def revoke_all(self) -> int:
        with self._lock:
            count = 0
            if self._one_time_grant is not None and not self._one_time_grant.revoked:
                self._one_time_grant.revoked = True
                self._one_time_grant.revoked_reason = "revoke_all"
                count += 1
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

        now = time.time()
        with self._lock:
            grant = self._sessions.get(session_id)
            if grant is None:
                return (False, f"Unknown session_id '{session_id}'")
            if grant.revoked or now >= grant.expires_at:
                return (False, f"Session '{session_id}' has expired or been revoked")
            if requires_login and not grant.allow_login:
                return (False, f"Session '{session_id}' does not grant login authorization (allow_login=False)")
            if process_name:
                gm = self._guarded_match
                is_guarded = (process_name in gm) or (process_name.strip().lower() in gm)
                if is_guarded and not (
                    grant._has_wildcard
                    or (process_name in grant._match_apps)
                    or (process_name.strip().lower() in grant._match_apps)
                ):
                    return (
                        False,
                        f"Session '{session_id}' does not authorize app '{process_name}' "
                        f"(allowed: {list(grant._allowed_sorted)})",
                    )
            grant.actions_executed += 1
            return (True, grant._ok_reason)

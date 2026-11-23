from __future__ import annotations

import logging
import threading
import time
from collections import OrderedDict, deque
from typing import Any, Callable

log = logging.getLogger("honeypot.auth")

MAX_USERNAME = 63
MAX_PASSWORD = 256
MAX_TRACKED_USERS = 5000


class InvalidCredentials(Exception):
    pass


class NotAuthorized(Exception):
    pass


class AuthUnavailable(Exception):
    pass


class TooManyAttempts(Exception):
    def __init__(self, retry_after: int):
        super().__init__("demasiados intentos")
        self.retry_after = retry_after


class LoginLimiter:

    def __init__(self, max_attempts: int = 5, window: float = 300.0,
                 global_max: int | None = None, clock: Callable[[], float] = time.monotonic):
        self._max = max_attempts
        self._window = window
        self._global_max = global_max if global_max is not None else max_attempts * 6
        self._clock = clock
        self._lock = threading.Lock()
        self._users: OrderedDict[str, deque[float]] = OrderedDict()
        self._global: deque[float] = deque()

    def _prune(self, q: deque, now: float) -> None:
        while q and now - q[0] >= self._window:
            q.popleft()

    def check(self, user: str) -> None:
        now = self._clock()
        with self._lock:
            self._prune(self._global, now)
            q = self._users.get(user)
            if q is not None:
                self._prune(q, now)
            for attempts, limit in ((q, self._max), (self._global, self._global_max)):
                if attempts is not None and len(attempts) >= limit:
                    retry = int(self._window - (now - attempts[0])) + 1
                    raise TooManyAttempts(max(retry, 1))

    def fail(self, user: str) -> None:
        now = self._clock()
        with self._lock:
            q = self._users.setdefault(user, deque())
            self._users.move_to_end(user)
            q.append(now)
            self._global.append(now)
            while len(self._users) > MAX_TRACKED_USERS:
                self._users.popitem(last=False)

    def success(self, user: str) -> None:
        with self._lock:
            self._users.pop(user, None)


def _default_connect(conninfo: str):
    import psycopg
    return psycopg.connect(conninfo, connect_timeout=5, autocommit=True,
                           prepare_threshold=None, options="-c client_encoding=UTF8")


_AUTH_REJECTED = ("password authentication failed", "authentication failed",
                  "tenant or user not found", "eauthquery", "user not found",
                  "wrong password", "no pg_hba.conf entry")
_SERVER_BUSY = ("ecircuitbreaker", "temporarily blocked", "too many connections",
                "max client", "remaining connection slots", "shutting down",
                "starting up", "recovery mode", "no more connections", "pool", "timeout",
                "too many")


def _is_bad_credentials(message: str) -> bool:
    message = message.lower()
    if any(marker in message for marker in _AUTH_REJECTED):
        return True
    if "fatal:" not in message:
        return False
    return not any(marker in message for marker in _SERVER_BUSY)


def _safe_reason(exc: Exception, password: str) -> str:
    text = " ".join(str(exc).split())
    if password:
        text = text.replace(password, "***")
    return text[:240]


class DashboardAuth:
    def __init__(self, database_url: str, group_role: str = "dashboard_admins", *,
                 limiter: LoginLimiter | None = None,
                 connect: Callable[[str], Any] = _default_connect):
        from psycopg.conninfo import conninfo_to_dict

        from app.attacks.repository_pg import normalize_url
        self._url = normalize_url(database_url)
        self._group = group_role
        self._limiter = limiter or LoginLimiter()
        self._connect = connect
        service_user = conninfo_to_dict(self._url).get("user") or ""
        self._tenant = service_user.split(".", 1)[1] if "." in service_user else None

    def _login_user(self, username: str) -> str:
        if self._tenant and not username.endswith("." + self._tenant):
            return f"{username}.{self._tenant}"
        return username

    def _is_member(self, username: str) -> bool:
        conn = None
        try:
            conn = self._connect(self._url)
            row = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM pg_auth_members m "
                "JOIN pg_roles g ON g.oid = m.roleid "
                "JOIN pg_roles u ON u.oid = m.member "
                "WHERE g.rolname = %s AND u.rolname = %s AND u.rolcanlogin AND NOT u.rolsuper)",
                (self._group, username),
            ).fetchone()
            return bool(row and row[0])
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def verify(self, username: str, password: str) -> None:
        from psycopg import Error as PgError
        from psycopg import OperationalError
        from psycopg.conninfo import make_conninfo

        username = (username or "").strip()
        if (not username or not password or len(username) > MAX_USERNAME
                or len(password) > MAX_PASSWORD or "\x00" in username + password):
            raise InvalidCredentials()
        key = username.lower()
        self._limiter.check(key)

        try:
            member = self._is_member(username)
        except PgError as exc:
            log.error("Login: no se pudo consultar los roles: %s: %s",
                      type(exc).__name__, _safe_reason(exc, password))
            raise AuthUnavailable() from None
        if not member:
            self._limiter.fail(key)
            log.warning("Login rechazado para %r: no existe o no es miembro de %s",
                        username[:32], self._group)
            raise InvalidCredentials()

        conninfo = make_conninfo(self._url, user=self._login_user(username), password=password)
        conn = None
        try:
            conn = self._connect(conninfo)
        except OperationalError as exc:
            reason = _safe_reason(exc, password)
            if _is_bad_credentials(str(exc)):
                self._limiter.fail(key)
                log.warning("Login rechazado para %r: %s", username[:32], reason)
                raise InvalidCredentials() from None
            log.error("Login: la base de datos no esta disponible: %s", reason)
            raise AuthUnavailable() from None
        except PgError as exc:
            log.error("Login: error conectando a la base de datos: %s: %s",
                      type(exc).__name__, _safe_reason(exc, password))
            raise AuthUnavailable() from None
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        self._limiter.success(key)
        log.info("Login correcto: %r", username[:32])

import logging
import os
from dataclasses import dataclass, field

try:  # python-dotenv es opcional
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

log = logging.getLogger("config")


def _parse_pairs(raw: str, name: str) -> dict[str, str]:
    """'a:1,b:2' -> {'a': '1', 'b': '2'}."""
    pairs: dict[str, str] = {}
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        key, sep, value = part.partition(":")
        if not sep or not key.strip() or not value.strip():
            raise ValueError(f"{name} debe tener el formato 'clave:valor,clave2:valor2'")
        pairs[key.strip()] = value.strip()
    return pairs


def _parse_list(raw: str) -> frozenset[str]:
    return frozenset(p.strip() for p in raw.split(",") if p.strip())


@dataclass(frozen=True)
class Settings:
    database_path: str = "honeypot.db"
    database_url: str | None = None      # si existe, se usa PostgreSQL en vez de SQLite
    sensor_keys: dict[str, str] = field(default_factory=dict)
    admin_key: str = ""
    # login del dashboard con roles de PostgreSQL
    dashboard_role: str = "dashboard_admins"
    login_max_attempts: int = 5
    login_window_seconds: int = 300
    # ciclo de vida
    attack_idle_seconds: int = 30 * 60   # sin actividad de ese tipo => ataque finalizado
    sweep_interval: int = 60
    sensor_offline_seconds: int = 300
    # telegram
    telegram_token: str | None = None
    telegram_chat_id: str | None = None
    telegram_min_interval: float = 3.0   # los grupos permiten ~20 mensajes/min
    telegram_edit_interval: float = 15.0
    telegram_allowed_users: frozenset[str] = frozenset()
    telegram_topics: dict[str, str] = field(default_factory=dict)  # sensor -> id de tema


def load_settings() -> Settings:
    settings = Settings(
        database_path=os.getenv("DATABASE_PATH", "honeypot.db"),
        database_url=os.getenv("DATABASE_URL") or None,
        sensor_keys=_parse_pairs(os.getenv("SENSOR_KEYS", ""), "SENSOR_KEYS"),
        admin_key=os.getenv("ADMIN_API_KEY", ""),
        dashboard_role=os.getenv("DASHBOARD_ROLE", "dashboard_admins"),
        login_max_attempts=int(os.getenv("LOGIN_MAX_ATTEMPTS", "5")),
        login_window_seconds=int(os.getenv("LOGIN_WINDOW_SECONDS", "300")),
        attack_idle_seconds=int(float(os.getenv("ATTACK_IDLE_MINUTES", "30")) * 60),
        sweep_interval=int(os.getenv("SWEEP_INTERVAL", "60")),
        sensor_offline_seconds=int(os.getenv("SENSOR_OFFLINE_SECONDS", "300")),
        telegram_token=os.getenv("TELEGRAM_BOT_TOKEN") or None,
        telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID") or None,
        telegram_min_interval=float(os.getenv("TELEGRAM_MIN_INTERVAL", "3.0")),
        telegram_edit_interval=float(os.getenv("TELEGRAM_EDIT_INTERVAL", "15")),
        telegram_allowed_users=_parse_list(os.getenv("TELEGRAM_ALLOWED_USERS", "")),
        telegram_topics=_parse_pairs(os.getenv("TELEGRAM_TOPICS", ""), "TELEGRAM_TOPICS"),
    )
    if not settings.sensor_keys:
        log.warning("SENSOR_KEYS vacio: ningun sensor podra enviar eventos")
    if not settings.admin_key:
        log.warning("ADMIN_API_KEY vacio: los endpoints de lectura estaran deshabilitados")
    return settings

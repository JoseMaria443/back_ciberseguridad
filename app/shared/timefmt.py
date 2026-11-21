"""Formato de fechas y duraciones para mensajes y reportes."""
import os
from datetime import datetime, timezone
from functools import lru_cache


@lru_cache(maxsize=1)
def _tz():
    name = os.getenv("REPORT_TZ", "America/Mexico_City")
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(name)
    except Exception:  # sin tzdata: se usa UTC
        return timezone.utc


def fmt_ts(ts: float | None) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts, tz=_tz()).strftime("%Y-%m-%d %H:%M:%S")


def fmt_duration(seconds: float) -> str:
    total = int(max(0, seconds))
    hours, rest = divmod(total, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours} h {minutes} min"
    if minutes:
        return f"{minutes} min {secs} s"
    return f"{secs} s"

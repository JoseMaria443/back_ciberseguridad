from __future__ import annotations

import json
import logging
import threading
from typing import Any, Callable

import psycopg
from psycopg.rows import dict_row

log = logging.getLogger("honeypot.db")

# Mismo esquema que db/schema_postgres.sql
SCHEMA = """
CREATE TABLE IF NOT EXISTS sensors (
    name            TEXT PRIMARY KEY,
    first_seen      DOUBLE PRECISION NOT NULL,
    last_seen       DOUBLE PRECISION NOT NULL,
    info            TEXT,
    offline_alerted INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS attacks (
    id          BIGSERIAL PRIMARY KEY,
    sensor      TEXT NOT NULL,
    src_ip      TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('recon','brute_force','intrusion','malware','persistence','admin')),
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','closed')),
    country     TEXT,
    first_seen  DOUBLE PRECISION NOT NULL,
    last_seen   DOUBLE PRECISION NOT NULL,
    closed_at   DOUBLE PRECISION,
    severity    INTEGER NOT NULL CHECK (severity BETWEEN 1 AND 5),
    event_count INTEGER NOT NULL DEFAULT 0,
    summary     TEXT NOT NULL,
    notify_ref  TEXT
);
CREATE INDEX IF NOT EXISTS idx_attacks_open   ON attacks(sensor, src_ip, type, status, last_seen);
CREATE INDEX IF NOT EXISTS idx_attacks_status ON attacks(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_attacks_ip     ON attacks(src_ip);

CREATE TABLE IF NOT EXISTS events (
    id        BIGSERIAL PRIMARY KEY,
    attack_id BIGINT NOT NULL REFERENCES attacks(id),
    ts        DOUBLE PRECISION NOT NULL,
    type      TEXT NOT NULL,
    payload   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_attack ON events(attack_id, ts);
"""


def normalize_url(url: str) -> str:
    """Algunos proveedores entregan 'postgres://', que psycopg no acepta."""
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


def _attack(row: dict) -> dict[str, Any]:
    data = dict(row)
    data["summary"] = json.loads(data["summary"])
    return data


class PostgresRepository:
    def __init__(self, url: str):
        self._url = normalize_url(url)
        self._lock = threading.RLock()
        self._conn: psycopg.Connection | None = None
        with self._lock:
            self._run(lambda c: c.execute(SCHEMA))

    # ---------- conexion ----------
    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(
            self._url, autocommit=True, row_factory=dict_row,
            prepare_threshold=None, connect_timeout=15,
            options="-c client_encoding=UTF8",   # texto siempre como str, aunque la BD sea SQL_ASCII
        )

    def _run(self, fn: Callable[[psycopg.Connection], Any]) -> Any:
        """Ejecuta fn(conn); si la conexion murio, reconecta y reintenta una vez."""
        for attempt in (1, 2):
            try:
                if self._conn is None or self._conn.closed:
                    self._conn = self._connect()
                return fn(self._conn)
            except psycopg.OperationalError:
                self._drop_conn()
                if attempt == 2:
                    raise
                log.warning("Conexion a la base de datos perdida; reintentando")

    def _drop_conn(self) -> None:
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:
            pass
        self._conn = None

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        with self._lock:
            return self._run(lambda c: c.execute(sql, params).fetchone())

    def _all(self, sql: str, params: tuple | list = ()) -> list[dict]:
        with self._lock:
            return self._run(lambda c: c.execute(sql, params).fetchall())

    def _exec(self, sql: str, params: tuple = ()) -> None:
        with self._lock:
            self._run(lambda c: c.execute(sql, params))

    # ---------- ataques: escritura ----------
    def find_open(self, sensor: str, ip: str, attack_type: str, since: float) -> dict | None:
        row = self._one(
            "SELECT * FROM attacks WHERE sensor = %s AND src_ip = %s AND type = %s "
            "AND status = 'open' AND last_seen >= %s ORDER BY last_seen DESC LIMIT 1",
            (sensor, ip, attack_type, since),
        )
        return _attack(row) if row else None

    def create_attack(self, sensor: str, ip: str, attack_type: str, now: float,
                      severity: int, summary: dict, country: str | None) -> dict:
        row = self._one(
            "INSERT INTO attacks(sensor, src_ip, type, status, country, first_seen, "
            "last_seen, severity, event_count, summary) "
            "VALUES (%s, %s, %s, 'open', %s, %s, %s, %s, 1, %s) RETURNING id",
            (sensor, ip, attack_type, country, now, now, severity, json.dumps(summary)),
        )
        return self.get_attack(row["id"])

    def update_attack(self, attack_id: int, now: float, severity: int,
                      summary: dict, country: str | None) -> dict:
        self._exec(
            "UPDATE attacks SET last_seen = %s, severity = %s, summary = %s, "
            "event_count = event_count + 1, country = COALESCE(country, %s) WHERE id = %s",
            (now, severity, json.dumps(summary), country, attack_id),
        )
        return self.get_attack(attack_id)

    def add_event(self, attack_id: int, ts: float, event_type: str, data: dict) -> None:
        self._exec(
            "INSERT INTO events(attack_id, ts, type, payload) VALUES (%s, %s, %s, %s)",
            (attack_id, ts, event_type, json.dumps(data, ensure_ascii=False)),
        )

    def set_notify_ref(self, attack_id: int, ref: str) -> None:
        self._exec("UPDATE attacks SET notify_ref = %s WHERE id = %s", (ref, attack_id))

    def close_idle(self, cutoff: float, now: float) -> list[dict]:
        """Cierra los ataques abiertos cuya ultima actividad es anterior a `cutoff`."""
        rows = self._all(
            "UPDATE attacks SET status = 'closed', closed_at = %s "
            "WHERE status = 'open' AND last_seen < %s RETURNING id",
            (now, cutoff),
        )
        return [self.get_attack(r["id"]) for r in sorted(rows, key=lambda r: r["id"])]

    # ---------- ataques: lectura ----------
    def get_attack(self, attack_id: int, with_events: bool = False,
                   event_limit: int = 500) -> dict | None:
        row = self._one("SELECT * FROM attacks WHERE id = %s", (attack_id,))
        if row is None:
            return None
        attack = _attack(row)
        if with_events:
            events = self._all(
                "SELECT id, ts, type, payload FROM events WHERE attack_id = %s "
                "ORDER BY ts, id LIMIT %s", (attack_id, event_limit),
            )
            attack["events"] = [
                {"id": e["id"], "ts": e["ts"], "type": e["type"],
                 "data": json.loads(e["payload"])} for e in events
            ]
        return attack

    def list_attacks(self, *, status: str = "closed", sensor: str | None = None,
                     ip: str | None = None, attack_type: str | None = None,
                     min_severity: int = 1, since_ts: float | None = None,
                     limit: int = 50, offset: int = 0) -> list[dict]:
        where, params = ["severity >= %s"], [min_severity]
        if status != "all":
            where.append("status = %s")
            params.append(status)
        if sensor:
            where.append("sensor = %s")
            params.append(sensor)
        if ip:
            where.append("src_ip = %s")
            params.append(ip)
        if attack_type:
            where.append("type = %s")
            params.append(attack_type)
        if since_ts is not None:
            where.append("last_seen >= %s")
            params.append(since_ts)
        query = (f"SELECT * FROM attacks WHERE {' AND '.join(where)} "
                 "ORDER BY last_seen DESC, id DESC LIMIT %s OFFSET %s")
        params += [limit, offset]
        return [_attack(r) for r in self._all(query, params)]

    # ---------- sensores ----------
    def touch_sensor(self, name: str, now: float, info: dict | None = None) -> None:
        self._exec(
            "INSERT INTO sensors(name, first_seen, last_seen, info) VALUES (%s, %s, %s, %s) "
            "ON CONFLICT(name) DO UPDATE SET last_seen = EXCLUDED.last_seen, "
            "info = COALESCE(EXCLUDED.info, sensors.info)",
            (name, now, now, json.dumps(info) if info else None),
        )

    def list_sensors(self) -> list[dict]:
        result = []
        for r in self._all("SELECT * FROM sensors ORDER BY name"):
            d = dict(r)
            d["info"] = json.loads(d["info"]) if d["info"] else {}
            d["offline_alerted"] = bool(d["offline_alerted"])
            result.append(d)
        return result

    def set_offline_alerted(self, name: str, flag: bool) -> None:
        self._exec(
            "UPDATE sensors SET offline_alerted = %s WHERE name = %s", (int(flag), name)
        )

    def close(self) -> None:
        with self._lock:
            self._drop_conn()

import json
import sqlite3
import threading
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS attacks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor      TEXT NOT NULL,
    src_ip      TEXT NOT NULL,
    type        TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    country     TEXT,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    closed_at   REAL,
    severity    INTEGER NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 0,
    summary     TEXT NOT NULL,
    notify_ref  TEXT
);
CREATE INDEX IF NOT EXISTS idx_attacks_open ON attacks(sensor, src_ip, type, status, last_seen);
CREATE INDEX IF NOT EXISTS idx_attacks_status ON attacks(status, last_seen);
CREATE INDEX IF NOT EXISTS idx_attacks_ip ON attacks(src_ip);

CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    attack_id INTEGER NOT NULL REFERENCES attacks(id),
    ts        REAL NOT NULL,
    type      TEXT NOT NULL,
    payload   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_attack ON events(attack_id, ts);

CREATE TABLE IF NOT EXISTS sensors (
    name            TEXT PRIMARY KEY,
    first_seen      REAL NOT NULL,
    last_seen       REAL NOT NULL,
    info            TEXT,
    offline_alerted INTEGER NOT NULL DEFAULT 0
);
"""


def _attack(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["summary"] = json.loads(data["summary"])
    return data


class SqliteRepository:
    def __init__(self, path: str = "honeypot.db"):
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.executescript(SCHEMA)

    # ---------- ataques: escritura ----------
    def find_open(self, sensor: str, ip: str, attack_type: str, since: float) -> dict | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM attacks WHERE sensor = ? AND src_ip = ? AND type = ? "
                "AND status = 'open' AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1",
                (sensor, ip, attack_type, since),
            ).fetchone()
        return _attack(row) if row else None

    def create_attack(self, sensor: str, ip: str, attack_type: str, now: float,
                      severity: int, summary: dict, country: str | None) -> dict:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO attacks(sensor, src_ip, type, status, country, first_seen, "
                "last_seen, severity, event_count, summary) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, 1, ?)",
                (sensor, ip, attack_type, country, now, now, severity, json.dumps(summary)),
            )
            attack_id = cur.lastrowid
        return self.get_attack(attack_id)

    def update_attack(self, attack_id: int, now: float, severity: int,
                      summary: dict, country: str | None) -> dict:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE attacks SET last_seen = ?, severity = ?, summary = ?, "
                "event_count = event_count + 1, country = COALESCE(country, ?) WHERE id = ?",
                (now, severity, json.dumps(summary), country, attack_id),
            )
        return self.get_attack(attack_id)

    def add_event(self, attack_id: int, ts: float, event_type: str, data: dict) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO events(attack_id, ts, type, payload) VALUES (?, ?, ?, ?)",
                (attack_id, ts, event_type, json.dumps(data, ensure_ascii=False)),
            )

    def set_notify_ref(self, attack_id: int, ref: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("UPDATE attacks SET notify_ref = ? WHERE id = ?", (ref, attack_id))

    def close_idle(self, cutoff: float, now: float) -> list[dict]:
        """Cierra los ataques abiertos cuya ultima actividad es anterior a `cutoff`."""
        with self._lock, self._conn:
            ids = [r["id"] for r in self._conn.execute(
                "SELECT id FROM attacks WHERE status = 'open' AND last_seen < ?", (cutoff,)
            ).fetchall()]
            for attack_id in ids:
                self._conn.execute(
                    "UPDATE attacks SET status = 'closed', closed_at = ? WHERE id = ?",
                    (now, attack_id),
                )
        return [self.get_attack(i) for i in ids]

    # ---------- ataques: lectura ----------
    def get_attack(self, attack_id: int, with_events: bool = False,
                   event_limit: int = 500) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM attacks WHERE id = ?", (attack_id,)).fetchone()
            if row is None:
                return None
            attack = _attack(row)
            if with_events:
                events = self._conn.execute(
                    "SELECT id, ts, type, payload FROM events WHERE attack_id = ? "
                    "ORDER BY ts, id LIMIT ?", (attack_id, event_limit),
                ).fetchall()
                attack["events"] = [
                    {"id": e["id"], "ts": e["ts"], "type": e["type"],
                     "data": json.loads(e["payload"])} for e in events
                ]
        return attack

    def list_attacks(self, *, status: str = "closed", sensor: str | None = None,
                     ip: str | None = None, attack_type: str | None = None,
                     min_severity: int = 1, since_ts: float | None = None,
                     limit: int = 50, offset: int = 0) -> list[dict]:
        where, params = ["severity >= ?"], [min_severity]
        if status != "all":
            where.append("status = ?")
            params.append(status)
        if sensor:
            where.append("sensor = ?")
            params.append(sensor)
        if ip:
            where.append("src_ip = ?")
            params.append(ip)
        if attack_type:
            where.append("type = ?")
            params.append(attack_type)
        if since_ts is not None:
            where.append("last_seen >= ?")
            params.append(since_ts)
        query = (f"SELECT * FROM attacks WHERE {' AND '.join(where)} "
                 "ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?")
        params += [limit, offset]
        with self._lock:
            return [_attack(r) for r in self._conn.execute(query, params).fetchall()]

    # ---------- sensores ----------
    def touch_sensor(self, name: str, now: float, info: dict | None = None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO sensors(name, first_seen, last_seen, info) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(name) DO UPDATE SET last_seen = excluded.last_seen, "
                "info = COALESCE(excluded.info, sensors.info)",
                (name, now, now, json.dumps(info) if info else None),
            )

    def list_sensors(self) -> list[dict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM sensors ORDER BY name").fetchall()
        result = []
        for r in rows:
            d = dict(r)
            d["info"] = json.loads(d["info"]) if d["info"] else {}
            d["offline_alerted"] = bool(d["offline_alerted"])
            result.append(d)
        return result

    def set_offline_alerted(self, name: str, flag: bool) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE sensors SET offline_alerted = ? WHERE name = ?", (int(flag), name)
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def open_repository(database_url: str | None = None, database_path: str = "honeypot.db"):
    """PostgreSQL si hay DATABASE_URL; si no, SQLite en un archivo."""
    if database_url:
        from app.attacks.repository_pg import PostgresRepository
        return PostgresRepository(database_url)
    return SqliteRepository(database_path)

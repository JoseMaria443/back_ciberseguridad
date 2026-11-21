"""Consultas sobre ataques (lo usan los endpoints y los comandos del bot)."""
from __future__ import annotations

import time
from collections.abc import Callable

from app.attacks.domain import TYPE_LABELS, AttackType
from app.attacks.repository import SqliteRepository


class AttackService:
    def __init__(self, repo: SqliteRepository, clock: Callable[[], float] = time.time):
        self._repo = repo
        self._clock = clock

    @staticmethod
    def present(attack: dict) -> dict:
        out = dict(attack)
        out["type_label"] = TYPE_LABELS[AttackType(out["type"])]
        out["duration"] = max(0.0, out["last_seen"] - out["first_seen"])
        return out

    def list(self, *, status: str = "closed", sensor: str | None = None,
             ip: str | None = None, attack_type: str | None = None,
             min_severity: int = 1, since_seconds: float | None = None,
             limit: int = 50, offset: int = 0) -> list[dict]:
        since_ts = None if since_seconds is None else self._clock() - since_seconds
        rows = self._repo.list_attacks(
            status=status, sensor=sensor, ip=ip, attack_type=attack_type,
            min_severity=min_severity, since_ts=since_ts, limit=limit, offset=offset)
        return [self.present(r) for r in rows]

    def get(self, attack_id: int, with_events: bool = False) -> dict | None:
        attack = self._repo.get_attack(attack_id, with_events=with_events)
        return self.present(attack) if attack else None

    def ip_history(self, ip: str, limit: int = 50) -> list[dict]:
        return self.list(status="all", ip=ip, limit=limit)

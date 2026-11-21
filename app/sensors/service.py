"""Estado de los sensores: latidos y deteccion de sensor caido."""
from __future__ import annotations

import time
from collections.abc import Callable

from app.alerts.notifier import Notifier
from app.attacks.repository import SqliteRepository


class SensorService:
    def __init__(self, repo: SqliteRepository, notifier: Notifier,
                 offline_after: int = 300, clock: Callable[[], float] = time.time):
        self._repo = repo
        self._notifier = notifier
        self._offline_after = offline_after
        self._clock = clock

    def heartbeat(self, name: str, info: dict | None = None) -> dict:
        now = self._clock()
        self._repo.touch_sensor(name, now, info)
        return {"status": "ok", "server_time": now}

    def list(self) -> list[dict]:
        now = self._clock()
        sensors = self._repo.list_sensors()
        for s in sensors:
            s["seconds_since_seen"] = max(0, now - s["last_seen"])
            s["online"] = s["seconds_since_seen"] <= self._offline_after
        return sensors

    async def check(self) -> None:
        """Avisa una sola vez cuando un sensor se calla y otra cuando vuelve."""
        for s in self.list():
            if not s["online"] and not s["offline_alerted"]:
                self._repo.set_offline_alerted(s["name"], True)
                await self._notifier.system(
                    "sensor_down", {"sensor": s["name"], "last_seen": s["last_seen"]})
            elif s["online"] and s["offline_alerted"]:
                self._repo.set_offline_alerted(s["name"], False)
                await self._notifier.system("sensor_up", {"sensor": s["name"]})

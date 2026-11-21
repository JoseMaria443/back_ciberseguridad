"""Caso de uso: ingesta de eventos y ciclo de vida de los ataques.

Un evento se agrupa en el ataque abierto de la misma IP + sensor + TIPO. Si no
existe (o paso la ventana de inactividad), abre uno nuevo y por tanto un mensaje
nuevo. Las notificaciones salen en segundo plano, en orden por ataque.
"""
import asyncio
import logging
import time
from collections.abc import Callable

from app.alerts.notifier import Notifier
from app.attacks.domain import (
    TYPE_LABELS, attack_type_for, new_summary, severity_for, update_summary,
)
from app.attacks.repository import SqliteRepository
from app.events.schemas import EventIn

log = logging.getLogger("ingest")

MAX_STORED_EVENTS = 500  # por ataque; despues solo se cuentan (evita llenar el disco)
_PRIORITY = {"updated": 1, "escalated": 2, "opened": 3}


class IngestService:
    def __init__(self, repo: SqliteRepository, notifier: Notifier,
                 idle_seconds: int = 1800, clock: Callable[[], float] = time.time):
        self._repo = repo
        self._notifier = notifier
        self._idle = idle_seconds
        self._clock = clock
        self._tasks: set[asyncio.Task] = set()
        self._pending: dict[int, str] = {}
        self._locks: dict[int, asyncio.Lock] = {}

    # ---------- ingesta ----------
    async def ingest(self, sensor: str, event: EventIn) -> dict:
        now = self._clock()
        data = event.model_dump(exclude_none=True)
        attack_type = attack_type_for(event.type)
        ts = data.get("timestamp") or now

        self._repo.touch_sensor(sensor, now)
        attack = self._repo.find_open(sensor, data["src_ip"], attack_type.value,
                                      since=now - self._idle)
        if attack is None:
            summary = update_summary(attack_type, new_summary(attack_type), data, ts)
            severity = severity_for(attack_type, summary)
            attack = self._repo.create_attack(sensor, data["src_ip"], attack_type.value,
                                              now, severity, summary, data.get("country"))
            kind = "opened"
        else:
            previous = attack["severity"]
            summary = update_summary(attack_type, attack["summary"], data, ts)
            severity = max(previous, severity_for(attack_type, summary))
            attack = self._repo.update_attack(attack["id"], now, severity, summary,
                                              data.get("country"))
            kind = "escalated" if severity > previous else "updated"

        if attack["event_count"] <= MAX_STORED_EVENTS:
            self._repo.add_event(attack["id"], ts, event.type, data)

        self._schedule(attack["id"], kind)
        return {
            "attack_id": attack["id"],
            "attack_type": attack_type.value,
            "attack_label": TYPE_LABELS[attack_type],
            "new_attack": kind == "opened",
            "severity": severity,
        }

    # ---------- cierre por inactividad ----------
    async def sweep(self) -> list[int]:
        """Cierra los ataques inactivos y publica su mensaje final."""
        now = self._clock()
        closed = self._repo.close_idle(now - self._idle, now)
        for attack in closed:
            self._pending.pop(attack["id"], None)  # una actualizacion pendiente ya no aplica
            await self._publish_now(attack["id"], "closed")
            self._locks.pop(attack["id"], None)
        return [a["id"] for a in closed]

    # ---------- notificaciones ordenadas por ataque ----------
    def _schedule(self, attack_id: int, kind: str) -> None:
        current = self._pending.get(attack_id)
        if current is not None:  # ya hay una en cola: se fusiona (gana la mas importante)
            if _PRIORITY[kind] > _PRIORITY[current]:
                self._pending[attack_id] = kind
            return
        self._pending[attack_id] = kind
        task = asyncio.create_task(self._run_pending(attack_id))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _run_pending(self, attack_id: int) -> None:
        lock = self._locks.setdefault(attack_id, asyncio.Lock())
        async with lock:
            kind = self._pending.pop(attack_id, None)
            if kind is not None:
                await self._publish_locked(attack_id, kind)

    async def _publish_now(self, attack_id: int, kind: str) -> None:
        lock = self._locks.setdefault(attack_id, asyncio.Lock())
        async with lock:
            await self._publish_locked(attack_id, kind)

    async def _publish_locked(self, attack_id: int, kind: str) -> None:
        attack = self._repo.get_attack(attack_id)  # estado fresco, con la ref ya guardada
        if attack is None:
            return
        try:
            ref = await self._notifier.publish(kind, attack)
        except Exception:
            log.exception("Fallo al publicar la alerta del ataque %s", attack_id)
            return
        if ref and not attack.get("notify_ref"):
            self._repo.set_notify_ref(attack_id, ref)

    async def drain(self) -> None:
        """Espera las notificaciones pendientes (apagado y pruebas)."""
        while self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

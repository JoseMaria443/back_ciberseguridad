"""Piezas de prueba compartidas."""
from app.alerts.notifier import NullNotifier
from app.attacks.domain import (
    AttackType, attack_type_for, new_summary, severity_for, update_summary,
)
from app.events.schemas import EventIn


class Clock:
    """Reloj falso: permite avanzar el tiempo sin esperar."""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeNotifier(NullNotifier):
    """Registra lo publicado. Devuelve una ref al abrir, como Telegram."""

    def __init__(self):
        self.published: list[tuple[str, int]] = []   # (kind, attack_id)
        self.attacks: list[dict] = []
        self.system_events: list[tuple[str, dict]] = []
        self.muted = 0

    async def publish(self, kind, attack):
        self.published.append((kind, attack["id"]))
        self.attacks.append(attack)
        return attack.get("notify_ref") or f"ref-{attack['id']}"

    async def system(self, kind, info):
        self.system_events.append((kind, info))

    def mute(self, minutes):
        self.muted = minutes

    def muted_minutes_left(self):
        return self.muted


def ev(event_type: str, ip: str = "203.0.113.5", **fields) -> EventIn:
    return EventIn(type=event_type, src_ip=ip, **fields)


def make_attack(events: list[dict], attack_id: int = 1, sensor: str = "nivel1-abierto",
                ip: str = "203.0.113.5", status: str = "open", **extra) -> dict:
    """Arma un ataque (dict) aplicando los eventos con las reglas reales del dominio."""
    attack_type = attack_type_for(events[0]["type"])
    summary, severity, ts = new_summary(attack_type), 1, 1000.0
    for i, event in enumerate(events):
        summary = update_summary(attack_type, summary, event, ts + i)
        severity = max(severity, severity_for(attack_type, summary))
    attack = {
        "id": attack_id, "sensor": sensor, "src_ip": ip, "type": attack_type.value,
        "status": status, "country": "NL", "first_seen": ts, "last_seen": ts + len(events),
        "closed_at": None, "severity": severity, "event_count": len(events),
        "summary": summary, "notify_ref": None,
    }
    attack.update(extra)
    return attack

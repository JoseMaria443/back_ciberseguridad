"""Notificador de consola: para desarrollo y demos sin Telegram."""
import itertools
import re


class ConsoleNotifier:
    def __init__(self):
        self._refs = itertools.count(1)
        self._muted = 0

    async def publish(self, kind: str, attack: dict) -> str | None:
        from app.alerts.formatting import format_attack

        ref = attack.get("notify_ref") or str(next(self._refs))
        text = re.sub(r"<[^>]+>", "", format_attack(
            attack, "opened" if kind == "opened" else kind))
        print(f"\n--- [{kind.upper()}] mensaje #{ref} ---\n{text}")
        return ref

    async def system(self, kind: str, info: dict) -> None:
        from app.alerts.formatting import format_system

        print(f"\n--- [SISTEMA] ---\n{re.sub(r'<[^>]+>', '', format_system(kind, info))}")

    def mute(self, minutes: int) -> None:
        self._muted = minutes

    def muted_minutes_left(self) -> int:
        return self._muted

    async def run_background(self) -> None:
        return None

    async def close(self) -> None:
        return None

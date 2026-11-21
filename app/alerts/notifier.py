"""Puerto de notificacion: cualquier destino de alertas implementa esta interfaz.

`publish(kind, attack)` recibe el ataque completo (dict con su summary) y devuelve
una referencia al mensaje (en Telegram, el message_id) para poder editarlo o
responderle despues. kind:
  opened    primer evento del ataque -> mensaje nuevo
  updated   mas actividad del mismo ataque -> se edita el mensaje (sin sonido)
  escalated subio la severidad -> respuesta con notificacion
  closed    30 min sin actividad -> respuesta final
"""
from typing import Protocol


class Notifier(Protocol):
    async def publish(self, kind: str, attack: dict) -> str | None: ...

    async def system(self, kind: str, info: dict) -> None:
        """Avisos del sistema (sensor caido, sensor recuperado)."""
        ...

    def mute(self, minutes: int) -> None:
        """Alertas en silencio (se siguen enviando, sin sonido). 0 = desactivar."""
        ...

    def muted_minutes_left(self) -> int: ...

    async def run_background(self) -> None: ...

    async def close(self) -> None: ...


class NullNotifier:
    """No envia nada. Se usa cuando no hay Telegram configurado."""

    async def publish(self, kind: str, attack: dict) -> str | None:
        return None

    async def system(self, kind: str, info: dict) -> None:
        return None

    def mute(self, minutes: int) -> None:
        return None

    def muted_minutes_left(self) -> int:
        return 0

    async def run_background(self) -> None:
        return None

    async def close(self) -> None:
        return None

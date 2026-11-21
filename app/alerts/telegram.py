"""Notificador de Telegram: un mensaje por ataque.

- opened   -> mensaje nuevo (con notificacion)
- updated  -> se EDITA ese mensaje (sin sonido); las ediciones se agrupan (debounce)
- escalated-> respuesta al mensaje original (con notificacion)
- closed   -> ultima edicion + respuesta final

Limites: los grupos permiten ~20 mensajes por minuto, por eso hay un intervalo
minimo entre llamadas (`min_interval`) y las ediciones se agrupan. Los reintentos
respetan el `retry_after` de Telegram. El token nunca se escribe en los logs.
"""
import asyncio
import logging
import time

import httpx

from app.alerts.formatting import format_attack, format_system

log = logging.getLogger("telegram")

API_URL = "https://api.telegram.org/bot{token}/{method}"


class TelegramNotifier:
    def __init__(self, token: str, chat_id: str, *, min_interval: float = 3.0,
                 edit_interval: float = 15.0, topics: dict[str, str] | None = None,
                 client: httpx.AsyncClient | None = None, clock=time.time):
        self._token = token
        self._chat_id = str(chat_id)
        self._min_interval = min_interval
        self._edit_interval = edit_interval
        self._topics = topics or {}
        self._client = client or httpx.AsyncClient(timeout=15)
        self._clock = clock
        self._lock = asyncio.Lock()
        self._last_call = 0.0
        self._muted_until = 0.0
        self._dirty: dict[int, dict] = {}        # ataque -> ultimo estado pendiente de editar
        self._last_edit: dict[int, float] = {}

    # ---------- llamada de bajo nivel ----------
    async def _call(self, method: str, payload: dict) -> dict | None:
        """Devuelve el JSON de Telegram (ok o no), o None si fallo la red."""
        url = API_URL.format(token=self._token, method=method)
        async with self._lock:
            for _ in range(3):
                wait = self._min_interval - (time.monotonic() - self._last_call)
                if wait > 0:
                    await asyncio.sleep(wait)
                try:
                    resp = await self._client.post(url, json=payload)
                except httpx.HTTPError as exc:
                    log.warning("Error de red con Telegram (%s)", type(exc).__name__)
                    await asyncio.sleep(2)
                    continue
                self._last_call = time.monotonic()
                try:
                    data = resp.json()
                except ValueError:
                    data = {"ok": False, "description": resp.text[:200]}
                if resp.status_code == 429:
                    retry = data.get("parameters", {}).get("retry_after", 5)
                    log.warning("Telegram 429: esperando %ss", retry)
                    await asyncio.sleep(retry + 1)
                    continue
                if not data.get("ok") and "not modified" not in data.get("description", ""):
                    log.error("Telegram %s fallo: %s %s", method, resp.status_code,
                              data.get("description"))
                return data
        return None

    @property
    def _silent(self) -> bool:
        return self._clock() < self._muted_until

    async def _send(self, text: str, *, sensor: str | None = None,
                    reply_to: str | None = None) -> str | None:
        payload: dict = {
            "chat_id": self._chat_id,
            "text": text[:4000],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "disable_notification": self._silent,
        }
        if sensor and sensor in self._topics:
            payload["message_thread_id"] = int(self._topics[sensor])
        if reply_to:
            payload["reply_parameters"] = {"message_id": int(reply_to),
                                           "allow_sending_without_reply": True}
        data = await self._call("sendMessage", payload)
        if data and data.get("ok"):
            return str(data["result"]["message_id"])
        return None

    async def _edit(self, ref: str, text: str) -> bool:
        data = await self._call("editMessageText", {
            "chat_id": self._chat_id, "message_id": int(ref), "text": text[:4000],
            "parse_mode": "HTML", "disable_web_page_preview": True,
        })
        ok = bool(data) and (data.get("ok") or "not modified" in data.get("description", ""))
        return ok

    # ---------- puerto Notifier ----------
    async def publish(self, kind: str, attack: dict) -> str | None:
        attack_id, ref, sensor = attack["id"], attack.get("notify_ref"), attack["sensor"]

        if kind == "opened":
            return await self._send(format_attack(attack, "opened"), sensor=sensor)

        if kind == "updated":
            if not ref:  # el mensaje original nunca salio: se manda como nuevo
                return await self._send(format_attack(attack, "opened"), sensor=sensor)
            if self._clock() - self._last_edit.get(attack_id, 0.0) >= self._edit_interval:
                self._dirty.pop(attack_id, None)
                await self._edit(ref, format_attack(attack, "updated"))
                self._last_edit[attack_id] = self._clock()
            else:
                self._dirty[attack_id] = attack  # lo edita el bucle de fondo
            return ref

        if kind == "escalated":
            new_ref = await self._send(format_attack(attack, "escalated"),
                                       sensor=sensor, reply_to=ref)
            if ref:
                self._dirty[attack_id] = attack  # el original tambien se pone al dia
            return ref or new_ref

        if kind == "closed":
            self._dirty.pop(attack_id, None)
            self._last_edit.pop(attack_id, None)
            if ref:
                await self._edit(ref, format_attack(attack, "updated"))
            new_ref = await self._send(format_attack(attack, "closed"),
                                       sensor=sensor, reply_to=ref)
            return ref or new_ref

        log.warning("Tipo de publicacion desconocido: %s", kind)
        return ref

    async def system(self, kind: str, info: dict) -> None:
        await self._send(format_system(kind, info))

    def mute(self, minutes: int) -> None:
        self._muted_until = self._clock() + max(0, minutes) * 60

    def muted_minutes_left(self) -> int:
        return max(0, int((self._muted_until - self._clock() + 59) // 60))

    # ---------- tarea de fondo: ediciones agrupadas ----------
    async def flush_dirty(self) -> None:
        for attack_id, attack in list(self._dirty.items()):
            if self._clock() - self._last_edit.get(attack_id, 0.0) < self._edit_interval:
                continue
            self._dirty.pop(attack_id, None)
            if attack.get("notify_ref"):
                await self._edit(attack["notify_ref"], format_attack(attack, "updated"))
                self._last_edit[attack_id] = self._clock()

    async def run_background(self) -> None:
        while True:
            await asyncio.sleep(max(1.0, self._edit_interval / 3))
            try:
                await self.flush_dirty()
            except Exception:
                log.exception("Fallo al actualizar mensajes pendientes")

    async def close(self) -> None:
        await self._client.aclose()

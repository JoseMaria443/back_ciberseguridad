"""Escucha de comandos del bot (long polling).

- Solo atiende al chat/grupo autorizado (TELEGRAM_CHAT_ID).
- Los comandos de lectura sirven a todo el grupo; los que cambian algo
  (`admin_only`) solo a los ids de TELEGRAM_ALLOWED_USERS.
- Solo puede haber UN proceso haciendo polling por bot: si corres otro programa
  con el mismo token (por ejemplo una demo), Telegram responde 409.
"""
import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

import httpx

from app.alerts.formatting import esc

log = logging.getLogger("commands")


@dataclass(frozen=True)
class Command:
    func: Callable[[list[str]], Awaitable[str]]
    help: str
    admin_only: bool = False


class CommandListener:
    def __init__(self, token: str, chat_id: str, commands: dict[str, Command],
                 allowed_user_ids: frozenset[str] = frozenset(),
                 client: httpx.AsyncClient | None = None):
        self._chat_id = str(chat_id)
        self._commands = commands
        self._allowed = frozenset(str(u) for u in allowed_user_ids)
        self._base = f"https://api.telegram.org/bot{token}"
        self._client = client or httpx.AsyncClient(timeout=40)
        self._offset = 0

    def help_text(self) -> str:
        lines = ["<b>Comandos</b>"]
        for name, cmd in sorted(self._commands.items()):
            lock = " 🔒" if cmd.admin_only else ""
            lines.append(f"{esc(name)} — {esc(cmd.help, 80)}{lock}")
        return "\n".join(lines)

    async def _reply(self, text: str, thread_id: int | None = None) -> None:
        payload = {"chat_id": self._chat_id, "text": text[:4000], "parse_mode": "HTML",
                   "disable_web_page_preview": True}
        if thread_id:
            payload["message_thread_id"] = thread_id
        try:
            await self._client.post(f"{self._base}/sendMessage", json=payload)
        except httpx.HTTPError as exc:
            log.warning("No se pudo responder un comando (%s)", type(exc).__name__)

    async def handle_update(self, update: dict) -> None:
        msg = update.get("message") or {}
        if str(msg.get("chat", {}).get("id")) != self._chat_id:
            return  # chat no autorizado: se ignora en silencio
        text = (msg.get("text") or "").strip()
        if not text.startswith("/"):
            return
        parts = text.split()
        name, args = parts[0].split("@")[0].lower(), parts[1:]
        thread_id = msg.get("message_thread_id")

        if name in ("/ayuda", "/help", "/start"):
            await self._reply(self.help_text(), thread_id)
            return
        command = self._commands.get(name)
        if command is None:
            return
        if command.admin_only and str(msg.get("from", {}).get("id")) not in self._allowed:
            await self._reply("🔒 Este comando solo lo pueden usar los administradores "
                              "(TELEGRAM_ALLOWED_USERS).", thread_id)
            return
        try:
            await self._reply(await command.func(args), thread_id)
        except ValueError as exc:
            await self._reply(f"⚠️ {esc(exc, 200)}", thread_id)
        except Exception:
            log.exception("Error en el comando %s", name)
            await self._reply("⚠️ Error interno al ejecutar el comando.", thread_id)

    async def run(self) -> None:
        while True:
            try:
                resp = await self._client.get(f"{self._base}/getUpdates", params={
                    "timeout": 30, "offset": self._offset, "allowed_updates": '["message"]'})
                data = resp.json()
                if resp.status_code == 409:
                    log.warning("Otro proceso esta haciendo polling con este bot (409)")
                    await asyncio.sleep(15)
                    continue
                for update in data.get("result", []):
                    self._offset = update["update_id"] + 1
                    await self.handle_update(update)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Error en el polling de comandos (%s)", type(exc).__name__)
                await asyncio.sleep(5)

    async def close(self) -> None:
        await self._client.aclose()

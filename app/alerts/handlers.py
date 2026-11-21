"""Comandos del bot conectados a los servicios (mismos casos de uso que los endpoints)."""
import ipaddress

from app.alerts.commands import Command
from app.alerts.formatting import (
    esc, format_attack, format_attack_list, format_attack_report, format_compare,
    format_general_report, format_ip_history, format_status, format_top,
)
from app.alerts.notifier import Notifier
from app.attacks.domain import parse_period
from app.attacks.service import AttackService
from app.reports.service import AttackNotClosed, ReportService
from app.sensors.service import SensorService


def build_commands(attacks: AttackService, reports: ReportService,
                   sensors: SensorService, notifier: Notifier) -> dict[str, Command]:

    async def estado(args: list[str]) -> str:
        open_now = attacks.list(status="open", limit=200)
        closed = attacks.list(status="closed", since_seconds=86400, limit=200)
        return format_status(sensors.list(), len(open_now), len(closed))

    async def ultimos(args: list[str]) -> str:
        n = int(args[0]) if args and args[0].isdigit() else 8
        return format_attack_list(attacks.list(status="all", limit=min(max(n, 1), 20)),
                                  "Últimos ataques")

    async def abiertos(args: list[str]) -> str:
        return format_attack_list(attacks.list(status="open", limit=20), "Ataques activos")

    async def ataque(args: list[str]) -> str:
        if not args or not args[0].isdigit():
            raise ValueError("Uso: /ataque <id>")
        attack = attacks.get(int(args[0]))
        if attack is None:
            raise ValueError("Ataque no encontrado")
        return format_attack(attack, "closed" if attack["status"] == "closed" else "updated")

    async def ip(args: list[str]) -> str:
        if not args:
            raise ValueError("Uso: /ip <dirección>")
        try:
            address = str(ipaddress.ip_address(args[0]))
        except ValueError:
            raise ValueError("Esa no es una IP válida") from None
        return format_ip_history(address, attacks.ip_history(address, limit=15))

    async def top(args: list[str]) -> str:
        period = args[0] if args else "24h"
        parse_period(period)  # valida y da un error claro
        return format_top(reports.overview(period))

    async def reporte(args: list[str]) -> str:
        if args and args[0].isdigit():
            try:
                return format_attack_report(reports.attack_report(int(args[0])))
            except LookupError:
                raise ValueError("Ataque no encontrado") from None
            except AttackNotClosed as exc:
                raise ValueError(str(exc)) from None
        period = args[0] if args else "24h"
        parse_period(period)
        return format_general_report(reports.general_report(period))

    async def comparar(args: list[str]) -> str:
        return format_compare(reports.compare())

    async def silenciar(args: list[str]) -> str:
        if not args or not args[0].isdigit():
            raise ValueError("Uso: /silenciar <minutos>")
        minutes = min(int(args[0]), 24 * 60)
        notifier.mute(minutes)
        return f"🔕 Alertas sin sonido durante {minutes} min (los mensajes se siguen enviando)."

    async def activar(args: list[str]) -> str:
        notifier.mute(0)
        return "🔔 Alertas con sonido de nuevo."

    return {
        "/estado": Command(estado, "sensores y ataques activos"),
        "/ultimos": Command(ultimos, "últimos ataques (/ultimos 10)"),
        "/abiertos": Command(abiertos, "ataques en curso"),
        "/ataque": Command(ataque, "detalle de un ataque (/ataque 12)"),
        "/ip": Command(ip, "historial de una IP"),
        "/top": Command(top, "IPs, usuarios y países más frecuentes"),
        "/reporte": Command(reporte, "/reporte 12 (ataque) o /reporte 7d (general)"),
        "/comparar": Command(comparar, "comparativa de los 3 niveles"),
        "/silenciar": Command(silenciar, "alertas sin sonido N min", admin_only=True),
        "/activar": Command(activar, "reactivar el sonido", admin_only=True),
    }

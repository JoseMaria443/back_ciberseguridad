"""Punto de arranque: aqui (y solo aqui) se eligen las implementaciones concretas.

    uvicorn app.main:app --host 127.0.0.1 --port 8000
"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.alerts.commands import CommandListener
from app.alerts.handlers import build_commands
from app.alerts.notifier import NullNotifier, Notifier
from app.attacks.repository import open_repository
from app.attacks.router import router as attacks_router
from app.attacks.service import AttackService
from app.auth.router import router as auth_router
from app.auth.service import DashboardAuth, LoginLimiter
from app.events.router import router as events_router
from app.events.service import IngestService
from app.reports.router import router as reports_router
from app.reports.service import ReportService
from app.sensors.router import router as sensors_router
from app.sensors.service import SensorService
from app.shared.config import Settings, load_settings

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("main")
# httpx imprime la URL completa en INFO y la de Telegram lleva el token del bot:
# sin esto el token queda escrito en los logs de Render.
for _noisy in ("httpx", "httpcore"):
    logging.getLogger(_noisy).setLevel(logging.WARNING)


def build_notifier(settings: Settings) -> Notifier:
    if settings.telegram_token and settings.telegram_chat_id:
        from app.alerts.telegram import TelegramNotifier

        return TelegramNotifier(
            settings.telegram_token, settings.telegram_chat_id,
            min_interval=settings.telegram_min_interval,
            edit_interval=settings.telegram_edit_interval,
            topics=settings.telegram_topics)
    log.warning("Telegram no configurado: las alertas estan desactivadas")
    return NullNotifier()


async def _sweeper(ingest: IngestService, sensors: SensorService, interval: int) -> None:
    """Cierra ataques inactivos y vigila que los sensores sigan vivos."""
    while True:
        await asyncio.sleep(interval)
        try:
            await ingest.sweep()
            await sensors.check()
        except Exception:
            log.exception("Fallo en la tarea de cierre de ataques")


def create_app(settings: Settings | None = None, notifier: Notifier | None = None) -> FastAPI:
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        repo = open_repository(settings.database_url, settings.database_path)
        alerts = notifier or build_notifier(settings)
        ingest = IngestService(repo, alerts, idle_seconds=settings.attack_idle_seconds)
        attacks = AttackService(repo)
        reports = ReportService(repo, attacks)
        sensors = SensorService(repo, alerts, offline_after=settings.sensor_offline_seconds)

        app.state.settings = settings
        app.state.repo = repo
        app.state.ingest = ingest
        app.state.attacks = attacks
        app.state.reports = reports
        app.state.sensors = sensors
        app.state.dashboard_auth = (
            DashboardAuth(settings.database_url, settings.dashboard_role,
                          limiter=LoginLimiter(settings.login_max_attempts,
                                               settings.login_window_seconds))
            if settings.database_url else None)

        tasks = [
            asyncio.create_task(alerts.run_background()),
            asyncio.create_task(_sweeper(ingest, sensors, settings.sweep_interval)),
        ]
        listener = None
        if settings.telegram_token and settings.telegram_chat_id:
            listener = CommandListener(
                settings.telegram_token, settings.telegram_chat_id,
                build_commands(attacks, reports, sensors, alerts),
                allowed_user_ids=settings.telegram_allowed_users)
            tasks.append(asyncio.create_task(listener.run()))
        try:
            yield
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await ingest.drain()
            if listener:
                await listener.close()
            await alerts.close()
            repo.close()

    app = FastAPI(title="Honeypot API", version="0.2.0", lifespan=lifespan)
    app.include_router(events_router)
    app.include_router(sensors_router)
    app.include_router(attacks_router)
    app.include_router(reports_router)
    app.include_router(auth_router)

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok"}

    return app


app = create_app()

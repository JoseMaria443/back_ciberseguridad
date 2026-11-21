from fastapi import APIRouter, Depends, Request

from app.events.schemas import EventAck, EventIn
from app.sensors.auth import authenticate_sensor

router = APIRouter(prefix="/api/v1", tags=["events"])


@router.post("/events", response_model=EventAck, status_code=202)
async def post_event(
    event: EventIn,
    request: Request,
    sensor: str = Depends(authenticate_sensor),
) -> dict:
    """Ingesta de un evento enviado por el agente de un honeypot."""
    return await request.app.state.ingest.ingest(sensor, event)

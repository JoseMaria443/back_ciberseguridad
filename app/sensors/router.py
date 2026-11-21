from fastapi import APIRouter, Depends, Request

from app.sensors.auth import authenticate_sensor, require_admin
from app.sensors.schemas import HeartbeatIn

router = APIRouter(prefix="/api/v1", tags=["sensors"])


@router.post("/heartbeat")
def heartbeat(request: Request, body: HeartbeatIn = HeartbeatIn(),
              sensor: str = Depends(authenticate_sensor)) -> dict:
    """El agente avisa cada ~60 s que el honeypot sigue vivo."""
    return request.app.state.sensors.heartbeat(sensor, body.model_dump(exclude_none=True))


@router.get("/sensors", dependencies=[Depends(require_admin)])
def list_sensors(request: Request) -> list[dict]:
    return request.app.state.sensors.list()

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request

from app.attacks.domain import AttackType, parse_period
from app.sensors.auth import require_admin
from app.shared.validation import MAX_ID, MAX_OFFSET, SENSOR_PATTERN, valid_ip

router = APIRouter(prefix="/api/v1", tags=["attacks"], dependencies=[Depends(require_admin)])


@router.get("/attacks")
def list_attacks(
    request: Request,
    status: Literal["closed", "open", "all"] = "closed",
    sensor: str | None = Query(None, max_length=64, pattern=SENSOR_PATTERN),
    ip: str | None = Query(None, max_length=45),
    attack_type: str | None = Query(None, alias="type", max_length=16),
    min_severity: int = Query(1, ge=1, le=5),
    period: str | None = Query(None, max_length=16, description="24h, 7d, hoy, semana, todo"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0, le=MAX_OFFSET),
) -> list[dict]:
    if attack_type and attack_type not in {t.value for t in AttackType}:
        raise HTTPException(422, f"type debe ser uno de {[t.value for t in AttackType]}")
    try:
        since = parse_period(period) if period else None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return request.app.state.attacks.list(
        status=status, sensor=sensor, ip=valid_ip(ip), attack_type=attack_type,
        min_severity=min_severity, since_seconds=since, limit=limit, offset=offset)


@router.get("/attacks/{attack_id}")
def get_attack(request: Request, attack_id: int = Path(ge=1, le=MAX_ID)) -> dict:
    attack = request.app.state.attacks.get(attack_id, with_events=True)
    if attack is None:
        raise HTTPException(404, "Ataque no encontrado")
    return attack

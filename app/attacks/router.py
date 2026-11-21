"""Endpoints de lectura para el front.

Por defecto solo devuelven ataques FINALIZADOS (`status=closed`): el front no
debe mostrar nada a medias. `status=open|all` existe para herramientas internas.
"""
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.attacks.domain import AttackType, parse_period
from app.sensors.auth import require_admin

router = APIRouter(prefix="/api/v1", tags=["attacks"], dependencies=[Depends(require_admin)])


@router.get("/attacks")
def list_attacks(
    request: Request,
    status: Literal["closed", "open", "all"] = "closed",
    sensor: str | None = None,
    ip: str | None = None,
    attack_type: str | None = Query(None, alias="type"),
    min_severity: int = Query(1, ge=1, le=5),
    period: str | None = Query(None, description="24h, 7d, hoy, semana, todo"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> list[dict]:
    if attack_type and attack_type not in {t.value for t in AttackType}:
        raise HTTPException(422, f"type debe ser uno de {[t.value for t in AttackType]}")
    try:
        since = parse_period(period) if period else None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return request.app.state.attacks.list(
        status=status, sensor=sensor, ip=ip, attack_type=attack_type,
        min_severity=min_severity, since_seconds=since, limit=limit, offset=offset)


@router.get("/attacks/{attack_id}")
def get_attack(attack_id: int, request: Request) -> dict:
    attack = request.app.state.attacks.get(attack_id, with_events=True)
    if attack is None:
        raise HTTPException(404, "Ataque no encontrado")
    return attack

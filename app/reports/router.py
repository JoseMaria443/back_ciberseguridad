from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request

from app.attacks.domain import parse_period
from app.reports.service import AttackNotClosed
from app.sensors.auth import require_admin
from app.shared.validation import MAX_ID

router = APIRouter(prefix="/api/v1", tags=["reports"], dependencies=[Depends(require_admin)])


def _check_period(period: str) -> str:
    try:
        parse_period(period)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return period


@router.get("/attacks/{attack_id}/report")
def attack_report(request: Request, attack_id: int = Path(ge=1, le=MAX_ID)) -> dict:
    try:
        return request.app.state.reports.attack_report(attack_id)
    except LookupError:
        raise HTTPException(404, "Ataque no encontrado") from None
    except AttackNotClosed as exc:
        raise HTTPException(409, str(exc)) from None


@router.get("/reports")
def general_report(request: Request, period: str = Query("24h", max_length=16)) -> dict:
    return request.app.state.reports.general_report(_check_period(period))


@router.get("/stats/overview")
def overview(request: Request, period: str = Query("24h", max_length=16)) -> dict:
    return request.app.state.reports.overview(_check_period(period))


@router.get("/stats/compare")
def compare(request: Request) -> list[dict]:
    return request.app.state.reports.compare()

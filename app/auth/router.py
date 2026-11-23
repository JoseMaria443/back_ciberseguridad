"""POST /api/v1/auth/login -> entrega la admin key a quien sea miembro del rol del dashboard."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.auth.service import (AuthUnavailable, InvalidCredentials, NotAuthorized,
                              TooManyAttempts)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginCredentials(BaseModel):
    username: str
    password: str


class ApiKeyResponse(BaseModel):
    admin_api_key: str


@router.post("/login", response_model=ApiKeyResponse)
def login(credentials: LoginCredentials, request: Request) -> ApiKeyResponse:
    admin_key = request.app.state.settings.admin_key
    if not admin_key:
        raise HTTPException(status_code=503, detail="ADMIN_API_KEY no configurada")
    auth = request.app.state.dashboard_auth
    if auth is None:
        raise HTTPException(status_code=503,
                            detail="Login no disponible: falta DATABASE_URL (PostgreSQL)")
    try:
        auth.verify(credentials.username, credentials.password)
    except InvalidCredentials:
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos") from None
    except NotAuthorized:
        raise HTTPException(status_code=403,
                            detail="El rol no tiene permisos para acceder al dashboard") from None
    except TooManyAttempts as exc:
        raise HTTPException(status_code=429, detail="Demasiados intentos; espera un momento",
                            headers={"Retry-After": str(exc.retry_after)}) from None
    except AuthUnavailable:
        raise HTTPException(status_code=503,
                            detail="Servicio de autenticación no disponible") from None
    return ApiKeyResponse(admin_api_key=admin_key)

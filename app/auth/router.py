from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app.auth.service import AuthUnavailable, InvalidCredentials, TooManyAttempts
from app.auth.tokens import MIN_SECRET_LENGTH, issue_token

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginCredentials(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


@router.post("/login", response_model=TokenResponse)
def login(credentials: LoginCredentials, request: Request) -> TokenResponse:
    settings = request.app.state.settings
    if len(settings.jwt_secret) < MIN_SECRET_LENGTH:
        raise HTTPException(status_code=503, detail="JWT_SECRET no configurado")
    auth = request.app.state.dashboard_auth
    if auth is None:
        raise HTTPException(status_code=503,
                            detail="Login no disponible: falta DATABASE_URL (PostgreSQL)")
    try:
        auth.verify(credentials.username, credentials.password)
    except InvalidCredentials:
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos") from None
    except TooManyAttempts as exc:
        raise HTTPException(status_code=429, detail="Demasiados intentos; espera un momento",
                            headers={"Retry-After": str(exc.retry_after)}) from None
    except AuthUnavailable:
        raise HTTPException(status_code=503,
                            detail="Servicio de autenticación no disponible") from None
    token, lifetime = issue_token(settings.jwt_secret, credentials.username.strip(),
                                  settings.jwt_expires_minutes)
    return TokenResponse(access_token=token, expires_in=lifetime)

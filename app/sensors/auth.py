import hmac

from fastapi import Header, HTTPException, Request

from app.auth.tokens import MIN_SECRET_LENGTH, TokenError, verify_token


def authenticate_sensor(request: Request, x_api_key: str | None = Header(None)) -> str:
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Falta la cabecera X-API-Key")
    found: str | None = None
    for sensor, key in request.app.state.settings.sensor_keys.items():
        if hmac.compare_digest(x_api_key.encode(), key.encode()):
            found = sensor
    if found is None:
        raise HTTPException(status_code=401, detail="API key invalida")
    return found


def require_admin(request: Request, x_admin_key: str | None = Header(None),
                  authorization: str | None = Header(None)) -> None:
    settings = request.app.state.settings
    secret_ok = len(settings.jwt_secret) >= MIN_SECRET_LENGTH
    if authorization:
        scheme, _, token = authorization.partition(" ")
        token = token.strip()
        challenge = {"WWW-Authenticate": "Bearer"}
        if scheme.lower() != "bearer" or not token or not secret_ok:
            raise HTTPException(status_code=401, detail="Token invalido", headers=challenge)
        try:
            verify_token(settings.jwt_secret, token)
        except TokenError:
            raise HTTPException(status_code=401, detail="Token invalido o expirado",
                                headers=challenge) from None
        return
    admin_key = settings.admin_key
    if not admin_key:
        if secret_ok:
            raise HTTPException(status_code=401, detail="Falta el token de acceso",
                                headers={"WWW-Authenticate": "Bearer"})
        raise HTTPException(status_code=503, detail="ADMIN_API_KEY no configurada")
    if not x_admin_key or not hmac.compare_digest(x_admin_key.encode(), admin_key.encode()):
        raise HTTPException(status_code=401, detail="Admin key invalida")

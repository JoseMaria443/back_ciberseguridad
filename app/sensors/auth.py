"""Autenticacion: una API key por sensor (escritura) y una de administrador (lectura)."""
import hmac

from fastapi import Header, HTTPException, Request


def authenticate_sensor(request: Request, x_api_key: str | None = Header(None)) -> str:
    """Devuelve el nombre del sensor dueno de la clave. El sensor nunca se toma del body."""
    if not x_api_key:
        raise HTTPException(status_code=401, detail="Falta la cabecera X-API-Key")
    found: str | None = None
    for sensor, key in request.app.state.settings.sensor_keys.items():
        if hmac.compare_digest(x_api_key.encode(), key.encode()):
            found = sensor  # no se corta el ciclo: tiempo constante
    if found is None:
        raise HTTPException(status_code=401, detail="API key invalida")
    return found


def require_admin(request: Request, x_admin_key: str | None = Header(None)) -> None:
    admin_key = request.app.state.settings.admin_key
    if not admin_key:
        # Falla cerrado: sin clave configurada, la lectura queda deshabilitada
        raise HTTPException(status_code=503, detail="ADMIN_API_KEY no configurada")
    if not x_admin_key or not hmac.compare_digest(x_admin_key.encode(), admin_key.encode()):
        raise HTTPException(status_code=401, detail="Admin key invalida")

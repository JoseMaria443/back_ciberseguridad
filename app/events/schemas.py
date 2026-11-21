"""Esquemas de entrada. Todo lo que llega es hostil: se valida y se limita el tamano."""
import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

EventType = Literal[
    "connection",      # conexion a un puerto senuelo / Cowrie sin login (reconocimiento)
    "login_failed",
    "login_success",
    "command",
    "file_download",
    "tunnel",
    "admin_probe",     # intento contra el SSH real de administracion
]


class EventIn(BaseModel):
    """Evento que envia el agente. El sensor NO viene aqui: sale de la API key."""

    model_config = ConfigDict(extra="forbid")

    type: EventType
    src_ip: str = Field(max_length=45)
    src_port: int | None = Field(None, ge=0, le=65535)
    dst_port: int | None = Field(None, ge=0, le=65535)
    country: str | None = Field(None, max_length=64)
    username: str | None = Field(None, max_length=128)
    password: str | None = Field(None, max_length=128)
    command: str | None = Field(None, max_length=1000)
    url: str | None = Field(None, max_length=500)
    sha256: str | None = Field(None, pattern=r"^[A-Fa-f0-9]{64}$")
    detail: str | None = Field(None, max_length=500)
    timestamp: float | None = Field(None, description="Epoch del evento segun el agente")

    @field_validator("src_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("src_ip no es una IP valida") from None


class EventAck(BaseModel):
    attack_id: int
    attack_type: str
    attack_label: str
    new_attack: bool
    severity: int

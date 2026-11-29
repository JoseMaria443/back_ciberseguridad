import ipaddress

from fastapi import HTTPException

MAX_ID = 2**63 - 1
MAX_OFFSET = 1_000_000
SENSOR_PATTERN = r"^[A-Za-z0-9._-]+$"


def valid_ip(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise HTTPException(422, "ip no es una IP valida") from None

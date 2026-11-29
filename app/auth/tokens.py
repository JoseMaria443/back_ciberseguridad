import time

import jwt

ALGORITHM = "HS256"
ISSUER = "honeypot-api"
MIN_SECRET_LENGTH = 32


class TokenError(Exception):
    pass


def issue_token(secret: str, subject: str, minutes: int, now: float | None = None) -> tuple[str, int]:
    issued = int(time.time() if now is None else now)
    lifetime = minutes * 60
    claims = {"sub": subject, "iss": ISSUER, "iat": issued, "exp": issued + lifetime}
    return jwt.encode(claims, secret, algorithm=ALGORITHM), lifetime


def verify_token(secret: str, token: str) -> dict:
    try:
        return jwt.decode(
            token, secret, algorithms=[ALGORITHM], issuer=ISSUER,
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
    except jwt.PyJWTError:
        raise TokenError from None

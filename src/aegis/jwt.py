from datetime import datetime, timezone, timedelta
from typing import Any
import jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError
from aegis.config import settings
from aegis.errors import AppError

ALGORITHM = "HS256"


def create_access_token(user_id: str) -> str:
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user_id,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(
            (now + timedelta(seconds=settings.ACCESS_TOKEN_TTL_SEC)).timestamp()
        ),
    }

    return jwt.encode(
        payload, settings.JWT_ACCESS_SECRET.get_secret_value(), algorithm=ALGORITHM
    )


def decode_access_token(token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            token,
            settings.JWT_ACCESS_SECRET.get_secret_value(),
            algorithms=[ALGORITHM],
            options={"require": ["sub", "exp", "iat", "type"]},
        )
        if payload.get("type") != "access":
            raise AppError(401, "INVALID_TOKEN", "Invalid token type")
        return payload
    except ExpiredSignatureError:
        raise AppError(401, "TOKEN_EXPIRED", "Access token has expired")
    except InvalidTokenError:
        raise AppError(401, "INVALID_TOKEN", "Access token is invalid")

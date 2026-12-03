from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib, secrets
from uuid import uuid4
from aegis.config import settings
from aegis.errors import AppError


@dataclass(slots=True)  # what exactly is a data class
class RefreshTokenRecord:
    token_hash: str
    user_id: str
    family_id: str
    expires_at: datetime
    used: bool = False
    revoked: bool = False


_token_by_hash: dict[str, RefreshTokenRecord] = {}


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def issue_refresh_token(user_id: str, family_id: str | None = None) -> str:
    raw_token = secrets.token_urlsafe(32)
    token_hash = _hash_token(raw_token)
    fam_id = family_id or str(uuid4())
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=settings.REFRESH_TOKEN_TTL_SEC
    )
    _token_by_hash[token_hash] = RefreshTokenRecord(
        token_hash=token_hash, user_id=user_id, family_id=fam_id, expires_at=expires_at
    )
    return raw_token


def revoke_family(family_id: str) -> None:
    for rec in _token_by_hash.values():
        if rec.family_id == family_id:
            rec.revoked = True


def rotate_refresh_token(raw_token: str) -> tuple[str, str]:
    record = _token_by_hash.get(_hash_token(raw_token=raw_token))
    if record is None:
        raise AppError(401, "INVALID_REFRESH_TOKEN", "Invalid refresh token")
    if record.used or record.revoked:
        revoke_family(record.family_id)
        raise AppError(
            401, "TOKEN_REUSE_DETECTED", "Refresh token reuse detected; session revoked"
        )
    if datetime.now(timezone.utc) >= record.expires_at:
        raise AppError(401, "REFRESH_TOKEN_EXPIRED", "Refresh token has expired")
    record.used = True
    new_raw = issue_refresh_token(record.user_id, family_id=record.family_id)
    return (record.user_id, new_raw)


def revoke_refresh_token(raw_token: str) -> None:
    record = _token_by_hash.get(_hash_token(raw_token))
    if record:
        revoke_family(record.family_id)

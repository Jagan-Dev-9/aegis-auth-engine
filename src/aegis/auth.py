from dataclasses import dataclass
from uuid import uuid4
from fastapi import APIRouter, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
)
from aegis.config import settings
from aegis.errors import AppError
from aegis.jwt import create_access_token, decode_access_token
from aegis.passwords import hash_password, verify_password


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


LoginRequest = RegisterRequest


class UserPublic(BaseModel):
    id: str
    email: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


@dataclass(slots=True)
class UserRecord:
    id: str
    email: str
    password_hash: str


_users_by_email: dict[str, UserRecord] = {}
_DUMMY_HASH = hash_password("dummy-password")

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> UserRecord:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AppError(401, "MISSING_TOKEN", "Missing or invalid Authorization header")
    payload = decode_access_token(credentials.credentials)
    for user in _users_by_email.values():
        if user.id == payload["sub"]:
            return user
    raise AppError(401, "INVALID_TOKEN", "User no longer exists")


router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED
)
async def register(payload: RegisterRequest) -> UserPublic:
    email = payload.email.strip().lower()
    if email in _users_by_email:
        raise AppError(409, "EMAIL_ALREADY_EXISTS", "Email already exists")
    user = UserRecord(
        id=str(uuid4()), email=email, password_hash=hash_password(payload.password)
    )
    _users_by_email[email] = user
    return UserPublic(id=user.id, email=user.email)


@router.post("/login", response_model=TokenResponse, status_code=status.HTTP_200_OK)
async def login(payload: LoginRequest) -> TokenResponse:
    email = payload.email.strip().lower()
    user = _users_by_email.get(email)
    verify = verify_password(
        payload.password, user.password_hash if user else _DUMMY_HASH
    )
    if user is None or not verify:
        raise AppError(401, "INVALID_CREDENTIALS", "Invalid email or password")
    token = create_access_token(user.id)
    return TokenResponse(access_token=token, expires_in=settings.ACCESS_TOKEN_TTL_SEC)

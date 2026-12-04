from dataclasses import dataclass
from uuid import uuid4
from fastapi import APIRouter, Depends, status, Response, Cookie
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
from aegis.passwords import hash_password, verify_password, hash_password_sync
from aegis.refresh import (
    issue_refresh_token,
    rotate_refresh_token,
    revoke_refresh_token,
)
from aegis.ratelimit import rate_limit
from http.cookies import SimpleCookie

REFRESH_COOKIE_NAME = "refresh_token"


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
_users_by_id: dict[str, UserRecord] = {}
_DUMMY_HASH = hash_password_sync("dummy-password")

bearer_scheme = HTTPBearer(auto_error=False)


def _set_refresh_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=raw_token,
        max_age=settings.REFRESH_TOKEN_TTL_SEC,
        httponly=True,
        secure=(settings.ENVIRONMENT == "production"),
        samesite="strict",
        path="/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(
        key=REFRESH_COOKIE_NAME,
        httponly=True,
        secure=(settings.ENVIRONMENT == "production"),
        samesite="strict",
        path="/auth",
    )


def _delete_cookie_header() -> str:
    c = SimpleCookie()
    c[REFRESH_COOKIE_NAME] = ""
    c[REFRESH_COOKIE_NAME]["max-age"] = 0
    c[REFRESH_COOKIE_NAME]["path"] = "/auth"
    c[REFRESH_COOKIE_NAME]["httponly"] = True
    c[REFRESH_COOKIE_NAME]["samesite"] = "strict"
    if settings.ENVIRONMENT == "production":
        c[REFRESH_COOKIE_NAME]["secure"] = True
    return c[REFRESH_COOKIE_NAME].OutputString()


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> UserRecord:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AppError(401, "MISSING_TOKEN", "Missing or invalid Authorization header")
    payload = decode_access_token(credentials.credentials)
    user = _users_by_id.get(payload["sub"])
    if user is None:
        raise AppError(401, "INVALID_TOKEN", "User no longer exists")
    return user


router = APIRouter(prefix="/auth", tags=["auth"])


@router.post(
    "/register",
    response_model=UserPublic,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("register", max_requests=5, window_seconds=60))],
)
async def register(payload: RegisterRequest) -> UserPublic:
    email = payload.email.strip().lower()
    if email in _users_by_email:
        raise AppError(409, "EMAIL_ALREADY_EXISTS", "Email already exists")
    user = UserRecord(
        id=str(uuid4()),
        email=email,
        password_hash=await hash_password(payload.password),
    )
    _users_by_email[email] = user
    _users_by_id[user.id] = user
    return UserPublic(id=user.id, email=user.email)


@router.post(
    "/login",
    response_model=TokenResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit("login", max_requests=10, window_seconds=60))],
)
async def login(payload: LoginRequest, response: Response) -> TokenResponse:
    email = payload.email.strip().lower()
    user = _users_by_email.get(email)
    verified = await verify_password(
        payload.password, user.password_hash if user else _DUMMY_HASH
    )
    if user is None or not verified:
        raise AppError(401, "INVALID_CREDENTIALS", "Invalid email or password")
    refresh_token = issue_refresh_token(user.id)
    _set_refresh_cookie(response, refresh_token)
    token = create_access_token(user.id)
    return TokenResponse(
        access_token=token,
        expires_in=settings.ACCESS_TOKEN_TTL_SEC,
    )


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
    response: Response,
    refresh_token: str | None = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
) -> TokenResponse:
    if not refresh_token:
        raise AppError(401, "MISSING_REFRESH_TOKEN", "Missing refresh token cookie")
    try:
        user_id, new_refresh = rotate_refresh_token(refresh_token)
    except AppError as exc:
        exc.headers = {**(exc.headers or {}), "Set-Cookie": _delete_cookie_header()}
        raise
    if user_id not in _users_by_id:
        raise AppError(
            401,
            "INVALID_TOKEN",
            "User no longer exists",
            headers={"Set-Cookie": _delete_cookie_header()},
        )

    _set_refresh_cookie(response, new_refresh)
    access_token = create_access_token(user_id)
    return TokenResponse(
        access_token=access_token,
        expires_in=settings.ACCESS_TOKEN_TTL_SEC,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    response: Response,
    refresh_token: str | None = Cookie(default=None, alias=REFRESH_COOKIE_NAME),
) -> Response:
    if refresh_token:
        revoke_refresh_token(refresh_token)
    _clear_refresh_cookie(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response

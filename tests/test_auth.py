import pytest
from httpx import ASGITransport, AsyncClient

from aegis.auth import _users_by_email
from aegis.config import settings
from aegis.jwt import create_access_token
from aegis.main import app
from aegis.ratelimit import _buckets
from aegis.refresh import _token_by_hash


@pytest.fixture(autouse=True)
def reset_in_memory_stores() -> None:
    _users_by_email.clear()
    _token_by_hash.clear()
    _buckets.clear()


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def test_register_login_and_me_happy_path() -> None:
    async with _client() as client:
        reg = await client.post(
            "/auth/register",
            json={"email": "jagan@example.com", "password": "strongpassword123"},
        )
        assert reg.status_code == 201
        user_data = reg.json()
        assert user_data["email"] == "jagan@example.com"
        assert "password_hash" not in user_data

        dup = await client.post(
            "/auth/register",
            json={"email": "jagan@example.com", "password": "strongpassword123"},
        )
        assert dup.status_code == 409
        assert dup.json()["error"]["code"] == "EMAIL_ALREADY_EXISTS"

        login = await client.post(
            "/auth/login",
            json={"email": "jagan@example.com", "password": "strongpassword123"},
        )
        assert login.status_code == 200
        tokens = login.json()
        assert tokens["token_type"] == "bearer"

        me = await client.get(
            "/me",
            headers={"Authorization": f"Bearer {tokens['access_token']}"},
        )
        assert me.status_code == 200
        assert me.json() == {"id": user_data["id"], "email": "jagan@example.com"}


async def test_login_wrong_password_and_unknown_email() -> None:
    async with _client() as client:
        await client.post(
            "/auth/register",
            json={"email": "jagan@example.com", "password": "strongpassword123"},
        )

        wrong_pw = await client.post(
            "/auth/login",
            json={"email": "jagan@example.com", "password": "wrongpassword999"},
        )
        assert wrong_pw.status_code == 401
        assert wrong_pw.json()["error"]["code"] == "INVALID_CREDENTIALS"

        unknown = await client.post(
            "/auth/login",
            json={"email": "nobody@example.com", "password": "strongpassword123"},
        )
        assert unknown.status_code == 401
        assert unknown.json()["error"]["code"] == "INVALID_CREDENTIALS"


async def test_me_rejects_missing_tampered_and_expired_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with _client() as client:
        missing = await client.get("/me")
        assert missing.status_code == 401
        assert missing.json()["error"]["code"] == "MISSING_TOKEN"

        tampered = await client.get(
            "/me",
            headers={"Authorization": "Bearer invalid.jwt.token"},
        )
        assert tampered.status_code == 401
        assert tampered.json()["error"]["code"] == "INVALID_TOKEN"

        monkeypatch.setattr(settings, "ACCESS_TOKEN_TTL_SEC", -1)
        expired_token = create_access_token("user-123")
        expired = await client.get(
            "/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        assert expired.status_code == 401
        assert expired.json()["error"]["code"] == "TOKEN_EXPIRED"


async def test_refresh_rotation_and_replay_revokes_family() -> None:
    async with _client() as client:
        await client.post(
            "/auth/register",
            json={"email": "rot@example.com", "password": "strongpassword123"},
        )
        login = await client.post(
            "/auth/login",
            json={"email": "rot@example.com", "password": "strongpassword123"},
        )
        r1 = login.json()["refresh_token"]

        rot = await client.post("/auth/refresh", json={"refresh_token": r1})
        assert rot.status_code == 200
        r2 = rot.json()["refresh_token"]
        assert r2 != r1

        replay_r1 = await client.post("/auth/refresh", json={"refresh_token": r1})
        assert replay_r1.status_code == 401
        assert replay_r1.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"

        blocked_r2 = await client.post("/auth/refresh", json={"refresh_token": r2})
        assert blocked_r2.status_code == 401
        assert blocked_r2.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"


async def test_logout_revokes_refresh_family() -> None:
    async with _client() as client:
        await client.post(
            "/auth/register",
            json={"email": "out@example.com", "password": "strongpassword123"},
        )
        login = await client.post(
            "/auth/login",
            json={"email": "out@example.com", "password": "strongpassword123"},
        )
        r1 = login.json()["refresh_token"]

        logout = await client.post("/auth/logout", json={"refresh_token": r1})
        assert logout.status_code == 204

        after_logout = await client.post("/auth/refresh", json={"refresh_token": r1})
        assert after_logout.status_code == 401
        assert after_logout.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"


async def test_extra_fields_forbidden() -> None:
    async with _client() as client:
        res = await client.post(
            "/auth/register",
            json={
                "email": "attacker@example.com",
                "password": "strongpassword123",
                "is_admin": True,
            },
        )
        assert res.status_code == 422
        assert res.json()["error"]["code"] == "VALIDATION_ERROR"


async def test_rate_limiter_blocks_excess_requests() -> None:
    async with _client() as client:
        for i in range(5):
            res = await client.post(
                "/auth/register",
                json={"email": f"user{i}@example.com", "password": "strongpassword123"},
            )
            assert res.status_code == 201

        blocked = await client.post(
            "/auth/register",
            json={"email": "user5@example.com", "password": "strongpassword123"},
        )
        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "RATE_LIMITED"

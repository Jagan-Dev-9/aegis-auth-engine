import pytest
from httpx import ASGITransport, AsyncClient

from aegis.auth import _users_by_email, _users_by_id
from aegis.config import settings
from aegis.jwt import create_access_token
from aegis.main import app
from aegis.ratelimit import _buckets
from aegis.refresh import _token_by_hash


@pytest.fixture(autouse=True)
def reset_in_memory_stores() -> None:
    _users_by_email.clear()
    _users_by_id.clear()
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
        assert "refresh_token" not in tokens
        assert client.cookies.get("refresh_token") is not None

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
        assert login.status_code == 200
        r1 = client.cookies.get("refresh_token")
        assert r1 is not None

        # Normal rotation: client sends r1 cookie and receives new r2 cookie
        rot = await client.post("/auth/refresh")
        assert rot.status_code == 200
        assert "access_token" in rot.json()
        r2 = client.cookies.get("refresh_token")
        assert r2 is not None and r2 != r1

        # Replay r1 -> revokes entire token family and sends cookie deletion header
        client.cookies.clear()
        client.cookies.set("refresh_token", r1)
        replay_r1 = await client.post("/auth/refresh")
        assert replay_r1.status_code == 401
        assert replay_r1.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"
        assert "Max-Age=0" in replay_r1.headers.get("set-cookie", "")

        # Legitimate token r2 from the same family is now revoked too
        client.cookies.clear()
        client.cookies.set("refresh_token", r2)
        blocked_r2 = await client.post("/auth/refresh")
        assert blocked_r2.status_code == 401
        assert blocked_r2.json()["error"]["code"] == "TOKEN_REUSE_DETECTED"


async def test_logout_revokes_refresh_family() -> None:
    async with _client() as client:
        await client.post(
            "/auth/register",
            json={"email": "out@example.com", "password": "strongpassword123"},
        )
        await client.post(
            "/auth/login",
            json={"email": "out@example.com", "password": "strongpassword123"},
        )
        r1 = client.cookies.get("refresh_token")
        assert r1 is not None

        logout = await client.post("/auth/logout")
        assert logout.status_code == 204
        assert "Max-Age=0" in logout.headers.get("set-cookie", "")

        # Replaying r1 after logout fails
        client.cookies.clear()
        client.cookies.set("refresh_token", r1)
        after_logout = await client.post("/auth/refresh")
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


async def test_rate_limiter_blocks_excess_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_now = 1000.0
    monkeypatch.setattr("aegis.ratelimit.time.monotonic", lambda: fake_now)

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
        assert blocked.headers["Retry-After"] == "60"
        assert blocked.headers["X-RateLimit-Limit"] == "5"
        assert blocked.headers["X-RateLimit-Remaining"] == "0"

        # Advance time by 10s (< 60s window): still blocked (verifies window_seconds fix)
        fake_now += 10.0
        still_blocked = await client.post(
            "/auth/register",
            json={"email": "user5@example.com", "password": "strongpassword123"},
        )
        assert still_blocked.status_code == 429

        # Advance past the 60s window: allowed again
        fake_now += 51.0
        allowed = await client.post(
            "/auth/register",
            json={"email": "user5@example.com", "password": "strongpassword123"},
        )
        assert allowed.status_code == 201

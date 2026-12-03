# Aegis Auth Engine

An authentication service built from scratch in Python using **FastAPI**, **Argon2id**, **HS256 JWTs**, and **refresh-token family rotation**.

Built to understand how auth works under the hood without black-box wrappers, covering password hashing, short-lived access tokens, single-use refresh token rotation, and sliding-window rate limiting.


## Features

* **Password Security:** Argon2id hashing (`argon2-cffi`) with timing-equalized login checks so attackers can't enumerate valid emails via response latency.

* **Access & Refresh Tokens:** Stateless 15-minute `HS256` JWT access tokens paired with stateful, SHA-256 hashed refresh tokens.

* **Replay Detection:** Refresh tokens rotate on every use inside a `family_id`. Replaying an already-used token immediately revokes the entire session family (`401 TOKEN_REUSE_DETECTED`).

* **Rate Limiting:** In-memory `collections.deque` sliding-window limiter on `/auth/register` and `/auth/login`.

* **Validation & Error Contract:** Strict Pydantic schemas (`extra="forbid"`) and a consistent JSON error envelope across all `4xx`/`5xx` responses.


## Quickstart

```bash
# 1. Install dependencies
uv sync

# 2. Set up environment variables
cp .env.example .env  # set JWT_ACCESS_SECRET (32+ chars)

# 3. Run the server
uv run uvicorn aegis.main:app --reload

# 4. Run tests
uv run pytest -v
```
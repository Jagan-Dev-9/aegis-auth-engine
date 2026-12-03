from collections import deque
import math, time
from fastapi import Request
from aegis.errors import AppError

_buckets: dict[str, deque[float]] = {}


def check_rate_limit(key: str, max_requests: int, window_seconds: int) -> None:
    dq = _buckets.setdefault(key, deque())
    now = time.monotonic()
    while dq and (now - dq[0]) >= max_requests:
        dq.popleft()
    if len(dq) >= max_requests:
        retry_after = max(1, math.ceil(window_seconds - (now - dq[0])))
        raise AppError(
            429, "RATE_LIMITED", f"Too many requests. Try again in {retry_after}s"
        )
    dq.append(now)


def rate_limit(scope: str, max_requests: int, window_seconds: int):
    async def _dependency(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        check_rate_limit(f"{scope}:{client_ip}", max_requests, window_seconds)

    return _dependency

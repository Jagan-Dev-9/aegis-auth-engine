from collections import deque
import math, time
from fastapi import Request
from aegis.errors import AppError

_buckets: dict[str, deque[float]] = {}
_last_sweep: float = 0.0
_SWEEP_INTERVAL_SEC = 60.0


def _evict_stale_buckets(now: float, max_age: float) -> None:
    stale_keys = [
        k for k, dq in _buckets.items() if not dq or (now - dq[-1]) >= max_age
    ]
    for k in stale_keys:
        del _buckets[k]


def check_rate_limit(key: str, max_requests: int, window_seconds: int) -> None:
    global _last_sweep
    now = time.monotonic()

    if (now - _last_sweep) >= _SWEEP_INTERVAL_SEC:
        _evict_stale_buckets(now, window_seconds)
        _last_sweep = now

    dq = _buckets.setdefault(key, deque())
    while dq and (now - dq[0]) >= window_seconds:
        dq.popleft()

    if len(dq) >= max_requests:
        retry_after = max(1, math.ceil(window_seconds - (now - dq[0])))
        raise AppError(
            status_code=429,
            code="RATE_LIMITED",
            message=f"Too many requests. Try again in {retry_after}s",
            headers={
                "Retry-After": str(retry_after),
                "X-RateLimit-Limit": str(max_requests),
                "X-RateLimit-Remaining": "0",
            },
        )
    dq.append(now)


def rate_limit(scope: str, max_requests: int, window_seconds: int):
    async def _dependency(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        check_rate_limit(f"{scope}:{client_ip}", max_requests, window_seconds)

    return _dependency

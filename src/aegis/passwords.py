import asyncio
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

_hasher = PasswordHasher(
    memory_cost=19456,  # 19 MiB
    time_cost=2,
    parallelism=1,
)


def hash_password_sync(plain_password: str) -> str:
    return _hasher.hash(plain_password)


def _verify_sync(plain_password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


async def hash_password(plain_password: str) -> str:
    return await asyncio.to_thread(_hasher.hash, plain_password)


async def verify_password(plain_password: str, password_hash: str) -> bool:
    return await asyncio.to_thread(_verify_sync, plain_password, password_hash)

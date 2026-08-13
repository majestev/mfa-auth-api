from dataclasses import dataclass

from redis.asyncio import Redis

_COUNTER_PREFIX = "rl:count:"
_BLOCK_PREFIX = "rl:block:"


@dataclass(frozen=True, slots=True)
class RateLimitDecision:
    allowed: bool
    retry_after: int


class RateLimiter:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def hit(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: int,
        block_seconds: int | None = None,
    ) -> RateLimitDecision:
        block_key = _BLOCK_PREFIX + key
        block_ttl = int(await self._redis.ttl(block_key))
        if block_ttl > 0:
            return RateLimitDecision(allowed=False, retry_after=block_ttl)

        counter_key = _COUNTER_PREFIX + key
        count = int(await self._redis.incr(counter_key))
        if count == 1:
            await self._redis.expire(counter_key, window_seconds)
        if count <= limit:
            return RateLimitDecision(allowed=True, retry_after=0)

        if block_seconds is not None:
            await self._redis.set(block_key, "1", ex=block_seconds, nx=True)
            return RateLimitDecision(allowed=False, retry_after=block_seconds)
        window_ttl = int(await self._redis.ttl(counter_key))
        return RateLimitDecision(allowed=False, retry_after=max(window_ttl, 1))

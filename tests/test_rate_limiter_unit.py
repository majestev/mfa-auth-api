from fakeredis.aioredis import FakeRedis

from app.core.rate_limit import RateLimiter


async def test_allows_until_limit(redis_client: FakeRedis) -> None:
    limiter = RateLimiter(redis_client)
    for _ in range(3):
        decision = await limiter.hit("k", limit=3, window_seconds=60)
        assert decision.allowed
        assert decision.retry_after == 0


async def test_denies_over_limit_with_retry_after(redis_client: FakeRedis) -> None:
    limiter = RateLimiter(redis_client)
    for _ in range(2):
        await limiter.hit("k", limit=2, window_seconds=60)
    decision = await limiter.hit("k", limit=2, window_seconds=60)
    assert not decision.allowed
    assert 0 < decision.retry_after <= 60


async def test_block_seconds_creates_dedicated_block(redis_client: FakeRedis) -> None:
    limiter = RateLimiter(redis_client)
    for _ in range(2):
        await limiter.hit("k", limit=2, window_seconds=60, block_seconds=900)
    denied = await limiter.hit("k", limit=2, window_seconds=60, block_seconds=900)
    assert not denied.allowed
    assert denied.retry_after == 900
    blocked = await limiter.hit("k", limit=2, window_seconds=60, block_seconds=900)
    assert not blocked.allowed
    assert 0 < blocked.retry_after <= 900


async def test_keys_are_independent(redis_client: FakeRedis) -> None:
    limiter = RateLimiter(redis_client)
    for _ in range(3):
        await limiter.hit("a", limit=2, window_seconds=60)
    decision = await limiter.hit("b", limit=2, window_seconds=60)
    assert decision.allowed

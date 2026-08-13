import os
from pathlib import Path

from cryptography.fernet import Fernet

TEST_FERNET_KEY = Fernet.generate_key().decode()
TEST_SECRET_KEY = "test-secret-key-0123456789abcdefghijklmnopqrstuv"
TEST_JWT_SECRET = "test-jwt-access-0123456789abcdefghijklmnopqrstuv"
TEST_JWT_REFRESH_SECRET = "test-jwt-refresh-0123456789abcdefghijklmnopqrst"

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite://")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("SECRET_KEY", TEST_SECRET_KEY)
os.environ.setdefault("JWT_SECRET", TEST_JWT_SECRET)
os.environ.setdefault("JWT_REFRESH_SECRET", TEST_JWT_REFRESH_SECRET)
os.environ.setdefault("FERNET_KEYS", TEST_FERNET_KEY)

from collections.abc import AsyncIterator
from typing import cast

import pytest
from fakeredis.aioredis import FakeRedis
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.database.base import Base
from app.database.connection import create_engine, create_session_factory
from app.main import create_app


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    database_url = os.environ.get("TEST_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/test.db")
    return Settings(
        app_name="MFA Auth API",
        app_env="test",
        debug=False,
        database_url=database_url,
        redis_url="redis://localhost:6379/0",
        secret_key=TEST_SECRET_KEY,
        jwt_secret=TEST_JWT_SECRET,
        jwt_refresh_secret=TEST_JWT_REFRESH_SECRET,
        fernet_keys=TEST_FERNET_KEY,
        cors_origins="",
        log_level="WARNING",
    )


@pytest.fixture
async def engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    test_engine = create_engine(settings.database_url)
    async with test_engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)
    yield test_engine
    async with test_engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
    await test_engine.dispose()


@pytest.fixture
async def redis_client() -> AsyncIterator[FakeRedis]:
    client = FakeRedis(decode_responses=True)
    yield client
    await client.aclose()


@pytest.fixture
def app(settings: Settings, engine: AsyncEngine, redis_client: FakeRedis) -> FastAPI:
    application = create_app(settings)
    application.state.engine = engine
    application.state.session_factory = create_session_factory(engine)
    application.state.redis = redis_client
    return application


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[AsyncClient]:
    transport = ASGITransport(app=app, raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http_client:
        yield http_client


@pytest.fixture
async def db_session(app: FastAPI) -> AsyncIterator[AsyncSession]:
    factory = cast(async_sessionmaker[AsyncSession], app.state.session_factory)
    async with factory() as session:
        yield session

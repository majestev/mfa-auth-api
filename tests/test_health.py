from fastapi import FastAPI
from httpx import AsyncClient

from app.database.connection import create_engine, create_session_factory
from tests.helpers import HEALTH_URL, as_dict


async def test_health_ok(client: AsyncClient) -> None:
    response = await client.get(HEALTH_URL)
    assert response.status_code == 200
    assert as_dict(response) == {"status": "ok", "database": "ok", "redis": "ok"}


async def test_health_also_mounted_at_root_for_docker(client: AsyncClient) -> None:
    response = await client.get("/health")
    assert response.status_code == 200
    assert as_dict(response)["status"] == "ok"


async def test_health_degraded_when_database_is_down(app: FastAPI, client: AsyncClient) -> None:
    broken_engine = create_engine("sqlite+aiosqlite:////caminho/inexistente/banco.db")
    app.state.session_factory = create_session_factory(broken_engine)
    response = await client.get(HEALTH_URL)
    assert response.status_code == 503
    body = as_dict(response)
    assert body["status"] == "degraded"
    assert body["database"] == "error"
    assert body["redis"] == "ok"
    await broken_engine.dispose()


class _BrokenRedis:
    async def ping(self) -> None:
        raise ConnectionError("redis fora do ar")


async def test_health_degraded_when_redis_is_down(app: FastAPI, client: AsyncClient) -> None:
    app.state.redis = _BrokenRedis()
    response = await client.get(HEALTH_URL)
    assert response.status_code == 503
    body = as_dict(response)
    assert body["status"] == "degraded"
    assert body["database"] == "ok"
    assert body["redis"] == "error"

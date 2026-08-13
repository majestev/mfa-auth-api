from typing import Any

import pytest
from fakeredis.aioredis import FakeRedis
from starlette.requests import Request

import app.main as app_main
from app.api.deps import get_client_ip, get_user_agent
from app.core.config import Settings
from app.main import create_app


async def test_lifespan_initializes_and_disposes_state(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_redis = FakeRedis(decode_responses=True)
    monkeypatch.setattr(app_main, "create_redis_client", lambda _url: fake_redis)

    application = create_app(settings)
    async with application.router.lifespan_context(application):
        assert application.state.session_factory is not None
        assert await application.state.redis.ping()


def _make_request(headers: list[tuple[bytes, bytes]], client: Any) -> Request:
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": headers,
        "client": client,
    }
    return Request(scope)


def test_get_client_ip_without_socket_info() -> None:
    request = _make_request([], client=None)
    assert get_client_ip(request) == "unknown"


def test_get_client_ip_with_socket_info() -> None:
    request = _make_request([], client=("203.0.113.10", 4242))
    assert get_client_ip(request) == "203.0.113.10"


def test_get_user_agent_truncates_long_values() -> None:
    request = _make_request([(b"user-agent", b"x" * 600)], client=None)
    user_agent = get_user_agent(request)
    assert user_agent is not None
    assert len(user_agent) == 512


def test_get_user_agent_absent() -> None:
    request = _make_request([], client=None)
    assert get_user_agent(request) is None

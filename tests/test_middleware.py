import uuid

from fastapi import FastAPI
from httpx import AsyncClient

from tests.helpers import HEALTH_URL, LOGIN_URL, ME_URL, as_dict, error_code


async def test_security_headers_present_on_all_responses(client: AsyncClient) -> None:
    response = await client.get(HEALTH_URL)
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "no-referrer"


async def test_cache_control_no_store_only_on_auth_routes(client: AsyncClient) -> None:
    auth_response = await client.post(
        LOGIN_URL, json={"email": "x@example.com", "password": "senha-qualquer-1"}
    )
    assert auth_response.headers["Cache-Control"] == "no-store"

    mfa_response = await client.get("/api/v1/mfa/status")
    assert mfa_response.headers["Cache-Control"] == "no-store"

    health_response = await client.get(HEALTH_URL)
    assert health_response.headers.get("Cache-Control") != "no-store"


async def test_request_id_is_generated(client: AsyncClient) -> None:
    response = await client.get(HEALTH_URL)
    request_id = response.headers["X-Request-ID"]
    uuid.UUID(request_id)


async def test_valid_incoming_request_id_is_echoed(client: AsyncClient) -> None:
    response = await client.get(HEALTH_URL, headers={"X-Request-ID": "meu-id-123"})
    assert response.headers["X-Request-ID"] == "meu-id-123"


async def test_invalid_incoming_request_id_is_replaced(client: AsyncClient) -> None:
    response = await client.get(HEALTH_URL, headers={"X-Request-ID": "id invalido!!"})
    assert response.headers["X-Request-ID"] != "id invalido!!"
    uuid.UUID(response.headers["X-Request-ID"])


async def test_error_envelope_includes_request_id(client: AsyncClient) -> None:
    response = await client.get(ME_URL)
    assert response.status_code == 401
    body = as_dict(response)
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert body["error"]["code"] == "invalid_token"
    assert "message" in body["error"]


async def test_not_found_uses_standard_envelope(client: AsyncClient) -> None:
    response = await client.get("/api/v1/rota-inexistente")
    assert response.status_code == 404
    assert error_code(response) == "not_found"


async def test_method_not_allowed_uses_standard_envelope(client: AsyncClient) -> None:
    response = await client.get(LOGIN_URL)
    assert response.status_code == 405
    assert error_code(response) == "method_not_allowed"


async def test_validation_error_uses_standard_envelope(client: AsyncClient) -> None:
    response = await client.post(LOGIN_URL, json={"email": "sem-senha@example.com"})
    assert response.status_code == 422
    body = as_dict(response)
    assert body["error"]["code"] == "validation_error"
    assert body["request_id"]


async def test_unhandled_exception_returns_500_envelope(app: FastAPI, client: AsyncClient) -> None:
    @app.get("/api/v1/boom", include_in_schema=False)
    async def boom() -> None:
        raise RuntimeError("explosão proposital do teste")

    response = await client.get("/api/v1/boom")
    assert response.status_code == 500
    body = as_dict(response)
    assert body["error"]["code"] == "internal_error"
    assert "explosão" not in body["error"]["message"]
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert response.headers["X-Content-Type-Options"] == "nosniff"

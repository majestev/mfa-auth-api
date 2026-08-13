from httpx import AsyncClient

from tests.helpers import (
    DEFAULT_EMAIL,
    EVENTS_URL,
    LOGIN_URL,
    ME_URL,
    as_dict,
    bearer,
    error_code,
    login_tokens,
    register_user,
)


async def test_me_requires_token(client: AsyncClient) -> None:
    response = await client.get(ME_URL)
    assert response.status_code == 401
    assert error_code(response) == "invalid_token"


async def test_me_rejects_garbage_token(client: AsyncClient) -> None:
    response = await client.get(ME_URL, headers=bearer("nao-e-um-token"))
    assert response.status_code == 401
    assert error_code(response) == "invalid_token"


async def test_security_events_records_and_paginates(client: AsyncClient) -> None:
    await register_user(client)
    await client.post(LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": "senha-errada-123"})
    tokens = await login_tokens(client)
    headers = bearer(str(tokens["access_token"]))

    response = await client.get(EVENTS_URL, headers=headers)
    assert response.status_code == 200
    body = as_dict(response)
    events = [str(item["event"]) for item in body["items"]]
    assert "user.registered" in events
    assert "auth.login.failed" in events
    assert "auth.login.success" in events
    assert body["total"] >= 3
    assert body["page"] == 1
    assert body["size"] == 20

    failed = next(item for item in body["items"] if item["event"] == "auth.login.failed")
    assert failed["metadata"] == {"reason": "wrong_password"}
    assert failed["ip_address"] is not None

    paged = await client.get(EVENTS_URL, params={"page": 1, "size": 2}, headers=headers)
    paged_body = as_dict(paged)
    assert len(paged_body["items"]) == 2
    assert paged_body["size"] == 2
    assert paged_body["pages"] >= 2

    beyond = await client.get(EVENTS_URL, params={"page": 99, "size": 20}, headers=headers)
    assert as_dict(beyond)["items"] == []


async def test_security_events_validates_pagination_params(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    response = await client.get(
        EVENTS_URL, params={"page": 0, "size": 20}, headers=bearer(str(tokens["access_token"]))
    )
    assert response.status_code == 422
    assert error_code(response) == "validation_error"

from httpx import AsyncClient

from tests.helpers import (
    DEFAULT_EMAIL,
    DEFAULT_PASSWORD,
    EVENTS_URL,
    LOGIN_URL,
    ME_URL,
    REFRESH_URL,
    as_dict,
    bearer,
    error_code,
    login_tokens,
    register_user,
)

PASSWORD_URL = "/api/v1/users/me/password"
NEW_PASSWORD = "an-even-longer-passphrase-42"


async def test_change_password_revokes_all_tokens(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    access = str(tokens["access_token"])
    refresh = str(tokens["refresh_token"])

    response = await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": NEW_PASSWORD},
        headers=bearer(access),
    )
    assert response.status_code == 204

    me = await client.get(ME_URL, headers=bearer(access))
    assert me.status_code == 401
    reuse = await client.post(REFRESH_URL, json={"refresh_token": refresh})
    assert reuse.status_code == 401

    old_login = await client.post(
        LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD}
    )
    assert old_login.status_code == 401
    assert error_code(old_login) == "invalid_credentials"
    new_tokens = await login_tokens(client, password=NEW_PASSWORD)
    assert "access_token" in new_tokens


async def test_change_password_is_audited(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": NEW_PASSWORD},
        headers=bearer(str(tokens["access_token"])),
    )
    fresh = await login_tokens(client, password=NEW_PASSWORD)
    events_response = await client.get(EVENTS_URL, headers=bearer(str(fresh["access_token"])))
    events = [str(item["event"]) for item in as_dict(events_response)["items"]]
    assert "user.password_changed" in events


async def test_wrong_current_password_rejected(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    access = str(tokens["access_token"])

    response = await client.post(
        PASSWORD_URL,
        json={"current_password": "senha-errada-123", "new_password": NEW_PASSWORD},
        headers=bearer(access),
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_credentials"

    me = await client.get(ME_URL, headers=bearer(access))
    assert me.status_code == 200


async def test_weak_new_password_rejected(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    access = str(tokens["access_token"])

    short = await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": "curta"},
        headers=bearer(access),
    )
    assert short.status_code == 422
    assert error_code(short) == "weak_password"

    same_as_email = await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": DEFAULT_EMAIL},
        headers=bearer(access),
    )
    assert same_as_email.status_code == 422
    assert error_code(same_as_email) == "weak_password"

    me = await client.get(ME_URL, headers=bearer(access))
    assert me.status_code == 200


async def test_change_password_requires_authentication(client: AsyncClient) -> None:
    response = await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_token"


async def test_change_password_rate_limited_per_user(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    access = str(tokens["access_token"])

    for _ in range(5):
        response = await client.post(
            PASSWORD_URL,
            json={"current_password": "senha-errada-123", "new_password": NEW_PASSWORD},
            headers=bearer(access),
        )
        assert response.status_code == 401

    denied = await client.post(
        PASSWORD_URL,
        json={"current_password": DEFAULT_PASSWORD, "new_password": NEW_PASSWORD},
        headers=bearer(access),
    )
    assert denied.status_code == 429
    assert error_code(denied) == "rate_limit_exceeded"
    assert int(denied.headers["Retry-After"]) > 0

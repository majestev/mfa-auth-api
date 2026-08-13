from datetime import UTC, datetime

from freezegun import freeze_time
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import User
from tests.helpers import (
    DEFAULT_EMAIL,
    DEFAULT_PASSWORD,
    LOGIN_URL,
    ME_URL,
    as_dict,
    bearer,
    error_code,
    login_tokens,
    register_user,
    setup_confirmed_mfa,
)


async def test_login_success_returns_token_pair(client: AsyncClient) -> None:
    await register_user(client)
    body = await login_tokens(client)
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == 15 * 60
    assert body["access_token"] != body["refresh_token"]

    me = await client.get(ME_URL, headers=bearer(str(body["access_token"])))
    assert me.status_code == 200
    assert as_dict(me)["email"] == DEFAULT_EMAIL


async def test_login_wrong_password_is_generic_401(client: AsyncClient) -> None:
    await register_user(client)
    response = await client.post(
        LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": "senha-errada-123"}
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_credentials"


async def test_login_unknown_user_same_generic_401(client: AsyncClient) -> None:
    response = await client.post(
        LOGIN_URL, json={"email": "fantasma@example.com", "password": "qualquer-senha-1"}
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_credentials"


async def test_login_inactive_user_same_generic_401(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await register_user(client)
    user = (await db_session.execute(select(User).where(User.email == DEFAULT_EMAIL))).scalar_one()
    user.is_active = False
    await db_session.commit()

    response = await client.post(
        LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD}
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_credentials"


async def test_login_with_mfa_returns_challenge_without_jwt(client: AsyncClient) -> None:
    with freeze_time(datetime(2026, 7, 11, 12, 0, 0, tzinfo=UTC)):
        await register_user(client)
        tokens = await login_tokens(client)
        await setup_confirmed_mfa(client, str(tokens["access_token"]))

        response = await client.post(
            LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD}
        )
        assert response.status_code == 200
        body = as_dict(response)
        assert body["mfa_required"] is True
        assert body["expires_in"] == 300
        assert isinstance(body["session_token"], str)
        assert "access_token" not in body
        assert "refresh_token" not in body


async def test_login_rate_limit_blocks_and_sets_retry_after(client: AsyncClient) -> None:
    await register_user(client)
    for _ in range(5):
        response = await client.post(
            LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": "senha-errada-123"}
        )
        assert response.status_code == 401

    denied = await client.post(
        LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": "senha-errada-123"}
    )
    assert denied.status_code == 429
    assert error_code(denied) == "rate_limit_exceeded"
    assert int(denied.headers["Retry-After"]) == 900

    blocked = await client.post(
        LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": DEFAULT_PASSWORD}
    )
    assert blocked.status_code == 429


async def test_login_rate_limit_is_scoped_by_email(client: AsyncClient) -> None:
    await register_user(client)
    await register_user(client, email="outra@example.com", username="outra_pessoa")
    for _ in range(6):
        await client.post(LOGIN_URL, json={"email": DEFAULT_EMAIL, "password": "senha-errada-1"})
    ok = await client.post(
        LOGIN_URL, json={"email": "outra@example.com", "password": DEFAULT_PASSWORD}
    )
    assert ok.status_code == 200

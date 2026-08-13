from datetime import UTC, datetime, timedelta

from freezegun import freeze_time
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import User
from tests.helpers import (
    DEFAULT_EMAIL,
    EVENTS_URL,
    LOGOUT_URL,
    ME_URL,
    REFRESH_URL,
    as_dict,
    bearer,
    error_code,
    login_tokens,
    register_user,
)


async def test_refresh_rotates_the_pair(client: AsyncClient) -> None:
    await register_user(client)
    first = await login_tokens(client)
    response = await client.post(REFRESH_URL, json={"refresh_token": str(first["refresh_token"])})
    assert response.status_code == 200
    second = as_dict(response)
    assert second["access_token"] != first["access_token"]
    assert second["refresh_token"] != first["refresh_token"]

    me = await client.get(ME_URL, headers=bearer(str(second["access_token"])))
    assert me.status_code == 200


async def test_refresh_reuse_detection_revokes_everything(client: AsyncClient) -> None:
    await register_user(client)
    first = await login_tokens(client)
    old_refresh = str(first["refresh_token"])

    rotated = as_dict(await client.post(REFRESH_URL, json={"refresh_token": old_refresh}))

    reuse = await client.post(REFRESH_URL, json={"refresh_token": old_refresh})
    assert reuse.status_code == 401
    assert error_code(reuse) == "invalid_token"

    newest = await client.post(REFRESH_URL, json={"refresh_token": str(rotated["refresh_token"])})
    assert newest.status_code == 401

    me = await client.get(ME_URL, headers=bearer(str(rotated["access_token"])))
    assert me.status_code == 401

    fresh = await login_tokens(client)
    events_response = await client.get(EVENTS_URL, headers=bearer(str(fresh["access_token"])))
    events = [str(item["event"]) for item in as_dict(events_response)["items"]]
    assert "token.reuse_detected" in events
    assert "token.refreshed" in events


async def test_expired_refresh_rejected(client: AsyncClient) -> None:
    with freeze_time(datetime(2026, 7, 11, 12, 0, 0, tzinfo=UTC)) as frozen:
        await register_user(client)
        tokens = await login_tokens(client)
        frozen.tick(timedelta(days=8))
        response = await client.post(
            REFRESH_URL, json={"refresh_token": str(tokens["refresh_token"])}
        )
        assert response.status_code == 401
        assert error_code(response) == "invalid_token"


async def test_access_token_cannot_be_used_as_refresh(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    response = await client.post(REFRESH_URL, json={"refresh_token": str(tokens["access_token"])})
    assert response.status_code == 401
    assert error_code(response) == "invalid_token"


async def test_garbage_refresh_rejected(client: AsyncClient) -> None:
    response = await client.post(REFRESH_URL, json={"refresh_token": "lixo"})
    assert response.status_code == 401
    assert error_code(response) == "invalid_token"


async def test_logout_blacklists_both_tokens(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    access = str(tokens["access_token"])
    refresh = str(tokens["refresh_token"])

    response = await client.post(
        LOGOUT_URL, json={"refresh_token": refresh}, headers=bearer(access)
    )
    assert response.status_code == 204

    me = await client.get(ME_URL, headers=bearer(access))
    assert me.status_code == 401
    assert error_code(me) == "invalid_token"

    reuse = await client.post(REFRESH_URL, json={"refresh_token": refresh})
    assert reuse.status_code == 401


async def test_logout_requires_authentication(client: AsyncClient) -> None:
    response = await client.post(LOGOUT_URL, json={"refresh_token": "qualquer"})
    assert response.status_code == 401


async def test_logout_rejects_refresh_of_another_user(client: AsyncClient) -> None:
    await register_user(client)
    await register_user(client, email="outra@example.com", username="outra_pessoa")
    tokens_a = await login_tokens(client)
    tokens_b = await login_tokens(client, email="outra@example.com")

    response = await client.post(
        LOGOUT_URL,
        json={"refresh_token": str(tokens_b["refresh_token"])},
        headers=bearer(str(tokens_a["access_token"])),
    )
    assert response.status_code == 401

    me = await client.get(ME_URL, headers=bearer(str(tokens_a["access_token"])))
    assert me.status_code == 200


async def test_token_version_mismatch_invalidates_tokens(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    await register_user(client)
    tokens = await login_tokens(client)

    user = (await db_session.execute(select(User).where(User.email == DEFAULT_EMAIL))).scalar_one()
    user.token_version += 1
    await db_session.commit()

    me = await client.get(ME_URL, headers=bearer(str(tokens["access_token"])))
    assert me.status_code == 401
    assert error_code(me) == "invalid_token"

    refresh = await client.post(REFRESH_URL, json={"refresh_token": str(tokens["refresh_token"])})
    assert refresh.status_code == 401


async def test_inactive_user_token_rejected(client: AsyncClient, db_session: AsyncSession) -> None:
    await register_user(client)
    tokens = await login_tokens(client)

    user = (await db_session.execute(select(User).where(User.email == DEFAULT_EMAIL))).scalar_one()
    user.is_active = False
    await db_session.commit()

    me = await client.get(ME_URL, headers=bearer(str(tokens["access_token"])))
    assert me.status_code == 401
    assert error_code(me) == "inactive_user"

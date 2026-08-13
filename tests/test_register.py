import pytest
from httpx import AsyncClient

from app.database.models import User
from app.repositories.user_repository import UserRepository
from tests.helpers import (
    DEFAULT_EMAIL,
    DEFAULT_PASSWORD,
    DEFAULT_USERNAME,
    REGISTER_URL,
    as_dict,
    error_code,
    register_user,
)


async def _pretend_email_is_free(self: UserRepository, email: str) -> User | None:
    return None


async def test_register_success_returns_public_data(client: AsyncClient) -> None:
    body = await register_user(client)
    assert body["email"] == "ada@example.com"
    assert body["username"] == "ada_lovelace"
    assert body["is_active"] is True
    assert body["mfa_enabled"] is False
    assert "uuid" in body
    assert "password" not in body
    assert "password_hash" not in body


async def test_register_normalizes_email_to_lowercase(client: AsyncClient) -> None:
    body = await register_user(client, email="Ada@EXAMPLE.com")
    assert body["email"] == "ada@example.com"


async def test_register_duplicate_email_conflicts(client: AsyncClient) -> None:
    await register_user(client)
    response = await client.post(
        REGISTER_URL,
        json={
            "email": "ada@example.com",
            "username": "outro_username",
            "password": DEFAULT_PASSWORD,
        },
    )
    assert response.status_code == 409
    assert error_code(response) == "already_registered"


async def test_register_duplicate_username_conflicts(client: AsyncClient) -> None:
    await register_user(client)
    response = await client.post(
        REGISTER_URL,
        json={
            "email": "outra@example.com",
            "username": "ada_lovelace",
            "password": DEFAULT_PASSWORD,
        },
    )
    assert response.status_code == 409
    assert error_code(response) == "already_registered"


async def test_register_conflict_decided_by_constraint_when_check_races(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    await register_user(client)
    monkeypatch.setattr(UserRepository, "get_by_email", _pretend_email_is_free)

    response = await client.post(
        REGISTER_URL,
        json={
            "email": DEFAULT_EMAIL,
            "username": "outro_username",
            "password": DEFAULT_PASSWORD,
        },
    )
    assert response.status_code == 409
    assert error_code(response) == "already_registered"

    monkeypatch.undo()
    duplicate = await client.post(
        REGISTER_URL,
        json={
            "email": "terceira@example.com",
            "username": DEFAULT_USERNAME,
            "password": DEFAULT_PASSWORD,
        },
    )
    assert duplicate.status_code == 409


async def test_register_short_password_rejected(client: AsyncClient) -> None:
    response = await client.post(
        REGISTER_URL,
        json={"email": "ada@example.com", "username": "ada_lovelace", "password": "curta"},
    )
    assert response.status_code == 422
    assert error_code(response) == "weak_password"


async def test_register_password_equal_to_email_rejected(client: AsyncClient) -> None:
    response = await client.post(
        REGISTER_URL,
        json={
            "email": "ada@example.com",
            "username": "ada_lovelace",
            "password": "ada@example.com",
        },
    )
    assert response.status_code == 422
    assert error_code(response) == "weak_password"


async def test_register_invalid_email_rejected(client: AsyncClient) -> None:
    response = await client.post(
        REGISTER_URL,
        json={"email": "nao-e-email", "username": "ada_lovelace", "password": DEFAULT_PASSWORD},
    )
    assert response.status_code == 422
    assert error_code(response) == "validation_error"


async def test_register_invalid_username_rejected(client: AsyncClient) -> None:
    response = await client.post(
        REGISTER_URL,
        json={"email": "ada@example.com", "username": "ab", "password": DEFAULT_PASSWORD},
    )
    assert response.status_code == 422
    assert error_code(response) == "validation_error"


async def test_register_rate_limited_by_ip(client: AsyncClient) -> None:
    for index in range(3):
        await register_user(
            client, email=f"user{index}@example.com", username=f"user_numero_{index}"
        )
    response = await client.post(
        REGISTER_URL,
        json={
            "email": "excedente@example.com",
            "username": "user_excedente",
            "password": DEFAULT_PASSWORD,
        },
    )
    assert response.status_code == 429
    assert error_code(response) == "rate_limit_exceeded"
    assert int(response.headers["Retry-After"]) > 0
    assert "request_id" in as_dict(response)

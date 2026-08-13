from typing import Any

import pytest
from pydantic import ValidationError

from app.core.config import Settings, get_settings
from tests.conftest import (
    TEST_FERNET_KEY,
    TEST_JWT_REFRESH_SECRET,
    TEST_JWT_SECRET,
    TEST_SECRET_KEY,
)


def _base_kwargs() -> dict[str, Any]:
    return {
        "database_url": "postgresql+asyncpg://user:pass@localhost:5432/db",
        "redis_url": "redis://localhost:6379/0",
        "secret_key": TEST_SECRET_KEY,
        "jwt_secret": TEST_JWT_SECRET,
        "jwt_refresh_secret": TEST_JWT_REFRESH_SECRET,
        "fernet_keys": TEST_FERNET_KEY,
    }


def test_valid_settings_load() -> None:
    settings = Settings(**_base_kwargs())
    assert settings.jwt_access_expire_minutes == 15
    assert settings.jwt_refresh_expire_days == 7
    assert settings.mfa_session_ttl_seconds == 300


def test_database_url_rejects_unsupported_drivers() -> None:
    kwargs = _base_kwargs() | {"database_url": "mysql://user:pass@localhost/db"}
    with pytest.raises(ValidationError, match="asyncpg"):
        Settings(**kwargs)


def test_database_url_normalizes_paas_schemes() -> None:
    for scheme in ("postgres://", "postgresql://"):
        kwargs = _base_kwargs() | {"database_url": f"{scheme}user:pass@host:5432/db"}
        settings = Settings(**kwargs)
        assert settings.database_url == "postgresql+asyncpg://user:pass@host:5432/db"


def test_invalid_fernet_key_fails_fast() -> None:
    kwargs = _base_kwargs() | {"fernet_keys": "nao-e-uma-chave-fernet"}
    with pytest.raises(ValidationError, match="FERNET_KEYS"):
        Settings(**kwargs)


def test_empty_fernet_keys_fails_fast() -> None:
    kwargs = _base_kwargs() | {"fernet_keys": " , "}
    with pytest.raises(ValidationError, match="ao menos uma chave"):
        Settings(**kwargs)


def test_jwt_secrets_must_differ() -> None:
    kwargs = _base_kwargs() | {"jwt_refresh_secret": TEST_JWT_SECRET}
    with pytest.raises(ValidationError, match="distintos"):
        Settings(**kwargs)


def test_short_secret_key_rejected() -> None:
    kwargs = _base_kwargs() | {"secret_key": "curta"}
    with pytest.raises(ValidationError):
        Settings(**kwargs)


def test_fernet_key_list_splits_and_strips() -> None:
    kwargs = _base_kwargs() | {"fernet_keys": f" {TEST_FERNET_KEY} , {TEST_FERNET_KEY}"}
    settings = Settings(**kwargs)
    assert settings.fernet_key_list == [TEST_FERNET_KEY, TEST_FERNET_KEY]


def test_cors_origin_list_parses_csv() -> None:
    kwargs = _base_kwargs()
    settings = Settings(cors_origins="http://a.com, http://b.com ,", **kwargs)
    assert settings.cors_origin_list == ["http://a.com", "http://b.com"]


def test_get_settings_is_cached() -> None:
    assert get_settings() is get_settings()

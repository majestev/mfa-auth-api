from functools import lru_cache
from typing import Literal, Self

from cryptography.fernet import Fernet
from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = Field(default="MFA Auth API", min_length=1)
    app_env: Literal["dev", "test", "prod"] = "dev"
    debug: bool = False

    database_url: str
    redis_url: str

    secret_key: str = Field(min_length=32)
    jwt_secret: str = Field(min_length=32)
    jwt_refresh_secret: str = Field(min_length=32)
    jwt_access_expire_minutes: int = Field(default=15, gt=0)
    jwt_refresh_expire_days: int = Field(default=7, gt=0)

    fernet_keys: str

    cors_origins: str = ""
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    mfa_session_ttl_seconds: int = Field(default=300, gt=0)
    mfa_session_max_attempts: int = Field(default=5, gt=0)

    rate_limit_register_limit: int = Field(default=3, gt=0)
    rate_limit_register_window_seconds: int = Field(default=3600, gt=0)
    rate_limit_login_limit: int = Field(default=5, gt=0)
    rate_limit_login_window_seconds: int = Field(default=900, gt=0)
    rate_limit_login_block_seconds: int = Field(default=900, gt=0)
    rate_limit_mfa_login_ip_limit: int = Field(default=10, gt=0)
    rate_limit_mfa_login_ip_window_seconds: int = Field(default=60, gt=0)
    rate_limit_enable_limit: int = Field(default=5, gt=0)
    rate_limit_enable_window_seconds: int = Field(default=900, gt=0)
    rate_limit_verify_enable_limit: int = Field(default=5, gt=0)
    rate_limit_verify_enable_window_seconds: int = Field(default=900, gt=0)
    rate_limit_recovery_limit: int = Field(default=3, gt=0)
    rate_limit_recovery_window_seconds: int = Field(default=3600, gt=0)
    rate_limit_disable_limit: int = Field(default=5, gt=0)
    rate_limit_disable_window_seconds: int = Field(default=900, gt=0)
    rate_limit_regenerate_limit: int = Field(default=5, gt=0)
    rate_limit_regenerate_window_seconds: int = Field(default=900, gt=0)
    rate_limit_password_change_limit: int = Field(default=5, gt=0)
    rate_limit_password_change_window_seconds: int = Field(default=900, gt=0)

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        if value.startswith("postgres://"):
            value = value.replace("postgres://", "postgresql+asyncpg://", 1)
        elif value.startswith("postgresql://"):
            value = value.replace("postgresql://", "postgresql+asyncpg://", 1)
        allowed = ("postgresql+asyncpg://", "sqlite+aiosqlite://")
        if not value.startswith(allowed):
            msg = (
                "DATABASE_URL deve usar o driver postgresql+asyncpg "
                "(ou sqlite+aiosqlite, apenas em testes)."
            )
            raise ValueError(msg)
        return value

    @field_validator("fernet_keys")
    @classmethod
    def _validate_fernet_keys(cls, value: str) -> str:
        keys = [key.strip() for key in value.split(",") if key.strip()]
        if not keys:
            msg = "FERNET_KEYS deve conter ao menos uma chave Fernet."
            raise ValueError(msg)
        for key in keys:
            try:
                Fernet(key.encode("utf-8"))
            except (ValueError, TypeError) as exc:
                msg = (
                    "FERNET_KEYS contém chave inválida; gere com "
                    '`python -c "from cryptography.fernet import Fernet; '
                    'print(Fernet.generate_key().decode())"`.'
                )
                raise ValueError(msg) from exc
        return value

    @model_validator(mode="after")
    def _validate_distinct_secrets(self) -> Self:
        if self.jwt_secret == self.jwt_refresh_secret:
            msg = "JWT_SECRET e JWT_REFRESH_SECRET devem ser distintos."
            raise ValueError(msg)
        return self

    @property
    def fernet_key_list(self) -> list[str]:
        return [key.strip() for key in self.fernet_keys.split(",") if key.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]

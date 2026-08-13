import uuid as uuid_lib
from datetime import datetime
from typing import Any

from pydantic import AliasChoices, BaseModel, ConfigDict, EmailStr, Field


class UserPublic(BaseModel):
    """Dados públicos do usuário; nunca inclui campos sensíveis."""

    uuid: uuid_lib.UUID
    email: EmailStr
    username: str
    is_active: bool
    mfa_enabled: bool
    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True,
        json_schema_extra={
            "examples": [
                {
                    "uuid": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                    "email": "ada@example.com",
                    "username": "ada_lovelace",
                    "is_active": True,
                    "mfa_enabled": False,
                    "created_at": "2026-07-10T12:00:00Z",
                }
            ]
        },
    )


class PasswordChangeRequest(BaseModel):
    """Troca de senha: exige a senha atual; a nova passa pela mesma política do registro."""

    current_password: str
    new_password: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "current_password": "correct-horse-battery-staple",
                    "new_password": "an-even-longer-passphrase-42",
                }
            ]
        }
    )


class SecurityEventOut(BaseModel):
    """Evento da trilha de auditoria do próprio usuário."""

    event: str
    ip_address: str | None = None
    user_agent: str | None = None
    metadata: dict[str, Any] | None = Field(
        default=None, validation_alias=AliasChoices("event_metadata", "metadata")
    )
    created_at: datetime

    model_config = ConfigDict(
        from_attributes=True,
        populate_by_name=True,
        json_schema_extra={
            "examples": [
                {
                    "event": "auth.login.success",
                    "ip_address": "203.0.113.10",
                    "user_agent": "curl/8.5.0",
                    "metadata": None,
                    "created_at": "2026-07-10T12:00:00Z",
                }
            ]
        },
    )

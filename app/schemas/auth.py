from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterRequest(BaseModel):
    """Payload de criação de conta; a política de senha é validada no serviço."""

    email: EmailStr
    username: str = Field(pattern=r"^[a-zA-Z0-9_]{3,50}$")
    password: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "email": "ada@example.com",
                    "username": "ada_lovelace",
                    "password": "correct-horse-battery-staple",
                }
            ]
        }
    )


class LoginRequest(BaseModel):
    """Credenciais de login."""

    email: EmailStr
    password: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"email": "ada@example.com", "password": "correct-horse-battery-staple"}]
        }
    )


class TokenPairResponse(BaseModel):
    """Par de JWTs emitido; `expires_in` é a vida do access token em segundos."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105 (esquema OAuth2, não é senha)
    expires_in: int

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.access.example",
                    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.refresh.example",
                    "token_type": "bearer",
                    "expires_in": 900,
                }
            ]
        }
    )


class MFAChallengeResponse(BaseModel):
    """Resposta do login quando o MFA está habilitado: nenhum JWT é emitido."""

    mfa_required: Literal[True] = True
    session_token: str
    expires_in: int

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "mfa_required": True,
                    "session_token": "5wLc3S3H1s1V0K3n0p4c0Ex3mpl0Aleat0ri0Urlsafe",
                    "expires_in": 300,
                }
            ]
        }
    )


class RefreshRequest(BaseModel):
    """Payload da rotação de refresh token."""

    refresh_token: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.refresh.example"}]
        }
    )


class LogoutRequest(BaseModel):
    """Payload do logout: o refresh token atual é revogado junto com o access."""

    refresh_token: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.refresh.example"}]
        }
    )

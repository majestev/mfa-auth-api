from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.totp import TotpAlgorithm
from app.schemas.auth import TokenPairResponse

_CODE_PATTERN = r"^\d{6,8}$"


class MFAEnableRequest(BaseModel):
    """Parâmetros opcionais do TOTP; o default SHA1/6/30 maximiza compatibilidade."""

    algorithm: TotpAlgorithm = TotpAlgorithm.SHA1
    digits: Literal[6, 8] = 6
    period: Literal[30, 60] = 30

    model_config = ConfigDict(
        json_schema_extra={"examples": [{"algorithm": "SHA1", "digits": 6, "period": 30}]}
    )


class MFAEnableResponse(BaseModel):
    """Dados de adesão; única resposta em que o secret aparece em claro."""

    secret: str
    otpauth_uri: str
    qr_code_base64: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                    "otpauth_uri": (
                        "otpauth://totp/MFA%20Auth%20API%3Aada%40example.com"
                        "?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=MFA%20Auth%20API"
                        "&algorithm=SHA1&digits=6&period=30"
                    ),
                    "qr_code_base64": "iVBORw0KGgoAAAANSUhEUgAA...",
                }
            ]
        }
    )


class MFAVerifyEnableRequest(BaseModel):
    """Código TOTP para confirmar a adesão."""

    code: str = Field(pattern=_CODE_PATTERN)

    model_config = ConfigDict(json_schema_extra={"examples": [{"code": "123456"}]})


class RecoveryCodesResponse(BaseModel):
    """Recovery codes em claro, exibidos uma única vez."""

    recovery_codes: list[str]

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "recovery_codes": [
                        "A1B2-C3D4-E5F6-A7B8",
                        "0F9E-8D7C-6B5A-4938",
                        "1122-3344-5566-7788",
                    ]
                }
            ]
        }
    )


class MFALoginRequest(BaseModel):
    """Conclusão do login MFA com código TOTP."""

    session_token: str
    code: str = Field(pattern=_CODE_PATTERN)

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "session_token": "5wLc3S3H1s1V0K3n0p4c0Ex3mpl0Aleat0ri0Urlsafe",
                    "code": "123456",
                }
            ]
        }
    )


class MFARecoveryRequest(BaseModel):
    """Conclusão do login MFA com recovery code."""

    session_token: str
    recovery_code: str = Field(min_length=8, max_length=32)

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "session_token": "5wLc3S3H1s1V0K3n0p4c0Ex3mpl0Aleat0ri0Urlsafe",
                    "recovery_code": "A1B2-C3D4-E5F6-A7B8",
                }
            ]
        }
    )


class MFARecoveryLoginResponse(TokenPairResponse):
    """JWTs emitidos via recovery code, com o total de códigos restantes."""

    recovery_codes_remaining: int

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.access.example",
                    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.refresh.example",
                    "token_type": "bearer",
                    "expires_in": 900,
                    "recovery_codes_remaining": 9,
                }
            ]
        }
    )


class MFADisableRequest(BaseModel):
    """Desabilitação do MFA: exige senha e código TOTP válidos."""

    password: str
    code: str = Field(pattern=_CODE_PATTERN)

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"password": "correct-horse-battery-staple", "code": "123456"}]
        }
    )


class MFARegenerateRequest(BaseModel):
    """Regeneração de recovery codes: exige senha e código TOTP válidos."""

    password: str
    code: str = Field(pattern=_CODE_PATTERN)

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"password": "correct-horse-battery-staple", "code": "123456"}]
        }
    )


class MFAStatusResponse(BaseModel):
    """Estado atual do MFA do usuário autenticado."""

    enabled: bool
    algorithm: TotpAlgorithm | None = None
    digits: int | None = None
    period: int | None = None
    recovery_codes_remaining: int
    confirmed_at: datetime | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "enabled": True,
                    "algorithm": "SHA1",
                    "digits": 6,
                    "period": 30,
                    "recovery_codes_remaining": 10,
                    "confirmed_at": "2026-07-10T12:00:00Z",
                }
            ]
        }
    )

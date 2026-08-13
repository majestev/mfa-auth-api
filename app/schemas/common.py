import math
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    """Status da API e das dependências (banco e Redis)."""

    status: Literal["ok", "degraded"]
    database: Literal["ok", "error"]
    redis: Literal["ok", "error"]

    model_config = ConfigDict(
        json_schema_extra={"examples": [{"status": "ok", "database": "ok", "redis": "ok"}]}
    )


class ErrorDetail(BaseModel):
    """Corpo do erro no envelope padrão."""

    code: str = Field(description="Código estável do erro, em snake_case.")
    message: str = Field(description="Descrição legível do erro.")

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"code": "invalid_credentials", "message": "Credenciais inválidas."}]
        }
    )


class ErrorEnvelope(BaseModel):
    """Envelope de erro padrão de todas as rotas."""

    error: ErrorDetail
    request_id: str

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "error": {
                        "code": "invalid_credentials",
                        "message": "Credenciais inválidas.",
                    },
                    "request_id": "3fa85f64-5717-4562-b3fc-2c963f66afa6",
                }
            ]
        }
    )


class Page[ItemT](BaseModel):
    items: list[ItemT]
    total: int
    page: int
    size: int
    pages: int

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [{"items": [], "total": 42, "page": 1, "size": 20, "pages": 3}]
        }
    )

    @classmethod
    def build(cls, *, items: list[ItemT], total: int, page: int, size: int) -> "Page[ItemT]":
        return cls(
            items=items,
            total=total,
            page=page,
            size=size,
            pages=math.ceil(total / size) if total else 0,
        )

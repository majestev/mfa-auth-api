from typing import Literal, cast

import structlog
from fastapi import APIRouter, Request, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.deps import RedisDep
from app.schemas.common import HealthResponse

logger = structlog.get_logger(__name__)

router = APIRouter(tags=["infra"])


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={503: {"model": HealthResponse, "description": "Alguma dependência indisponível."}},
    summary="Health check da API e dependências",
)
async def health(request: Request, response: Response, redis: RedisDep) -> HealthResponse:
    """Retorna 200 com tudo saudável ou 503 se banco ou Redis estiverem fora."""
    database_status: Literal["ok", "error"] = "ok"
    redis_status: Literal["ok", "error"] = "ok"

    session_factory = cast(async_sessionmaker[AsyncSession], request.app.state.session_factory)
    try:
        async with session_factory() as session:
            await session.execute(text("SELECT 1"))
    except Exception as exc:
        logger.warning("health.database_error", error_type=type(exc).__name__)
        database_status = "error"

    try:
        await redis.ping()
    except Exception as exc:
        logger.warning("health.redis_error", error_type=type(exc).__name__)
        redis_status = "error"

    overall: Literal["ok", "degraded"] = (
        "ok" if database_status == "ok" and redis_status == "ok" else "degraded"
    )
    if overall != "ok":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return HealthResponse(status=overall, database=database_status, redis=redis_status)

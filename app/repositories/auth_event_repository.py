from typing import Any

import structlog
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import AuthEvent

logger = structlog.get_logger(__name__)


class AuthEventRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def record(
        self,
        *,
        event: str,
        user_id: int | None = None,
        ip_address: str | None = None,
        user_agent: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self._session.add(
            AuthEvent(
                event=event,
                user_id=user_id,
                ip_address=ip_address,
                user_agent=user_agent,
                event_metadata=metadata,
            )
        )
        await self._session.commit()
        logger.info(event, user_id=user_id, ip_address=ip_address, metadata=metadata)

    async def list_for_user(
        self, user_id: int, *, page: int, size: int
    ) -> tuple[list[AuthEvent], int]:
        total_result = await self._session.execute(
            select(func.count()).select_from(AuthEvent).where(AuthEvent.user_id == user_id)
        )
        total = int(total_result.scalar_one())
        items_result = await self._session.execute(
            select(AuthEvent)
            .where(AuthEvent.user_id == user_id)
            .order_by(AuthEvent.created_at.desc(), AuthEvent.id.desc())
            .offset((page - 1) * size)
            .limit(size)
        )
        return list(items_result.scalars().all()), total

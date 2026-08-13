from datetime import UTC, datetime

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.totp import TotpAlgorithm
from app.database.models import MfaConfig, MfaRecoveryCode


class MfaRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_config(self, user_id: int) -> MfaConfig | None:
        result = await self._session.execute(select(MfaConfig).where(MfaConfig.user_id == user_id))
        return result.scalar_one_or_none()

    async def upsert_pending_config(
        self,
        *,
        user_id: int,
        encrypted_secret: str,
        algorithm: TotpAlgorithm,
        digits: int,
        period: int,
    ) -> MfaConfig:
        config = await self.get_config(user_id)
        if config is None:
            config = MfaConfig(
                user_id=user_id,
                encrypted_secret=encrypted_secret,
                algorithm=algorithm,
                digits=digits,
                period=period,
            )
            self._session.add(config)
        else:
            config.encrypted_secret = encrypted_secret
            config.algorithm = algorithm
            config.digits = digits
            config.period = period
            config.confirmed_at = None
            config.last_used_timestep = None
        await self._session.flush()
        return config

    async def delete_config(self, user_id: int) -> None:
        await self._session.execute(delete(MfaConfig).where(MfaConfig.user_id == user_id))

    async def add_recovery_codes(self, user_id: int, digests: list[str]) -> None:
        self._session.add_all(
            [MfaRecoveryCode(user_id=user_id, code_digest=digest) for digest in digests]
        )
        await self._session.flush()

    async def delete_recovery_codes(self, user_id: int) -> None:
        await self._session.execute(
            delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id)
        )

    async def get_unused_recovery_code(self, user_id: int, digest: str) -> MfaRecoveryCode | None:
        result = await self._session.execute(
            select(MfaRecoveryCode).where(
                MfaRecoveryCode.user_id == user_id,
                MfaRecoveryCode.code_digest == digest,
                MfaRecoveryCode.used_at.is_(None),
            )
        )
        return result.scalar_one_or_none()

    async def mark_recovery_code_used(self, code: MfaRecoveryCode) -> None:
        code.used_at = datetime.now(UTC)
        await self._session.flush()

    async def count_unused_recovery_codes(self, user_id: int) -> int:
        result = await self._session.execute(
            select(func.count())
            .select_from(MfaRecoveryCode)
            .where(MfaRecoveryCode.user_id == user_id, MfaRecoveryCode.used_at.is_(None))
        )
        return int(result.scalar_one())

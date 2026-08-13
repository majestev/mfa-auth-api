import uuid as uuid_lib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis

from app.core.config import Settings
from app.core.exceptions import InactiveUserError, InvalidTokenError
from app.core.jwt import TokenPayload, TokenType, create_token, decode_token
from app.database.models import User
from app.repositories.auth_event_repository import AuthEventRepository
from app.repositories.user_repository import UserRepository

_BLACKLIST_PREFIX = "jwt:blacklist:"


@dataclass(frozen=True, slots=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


class TokenService:
    def __init__(
        self,
        settings: Settings,
        redis: Redis,
        users: UserRepository,
        events: AuthEventRepository,
    ) -> None:
        self._settings = settings
        self._redis = redis
        self._users = users
        self._events = events

    def _secret_for(self, token_type: TokenType) -> str:
        if token_type == "access":  # noqa: S105 (tipo do token, não é senha)
            return self._settings.jwt_secret
        return self._settings.jwt_refresh_secret

    def create_pair(self, user: User) -> TokenPair:
        access, _ = create_token(
            subject=str(user.uuid),
            token_type="access",  # noqa: S106 (tipo do token, não é senha)
            secret=self._settings.jwt_secret,
            token_version=user.token_version,
            expires_delta=timedelta(minutes=self._settings.jwt_access_expire_minutes),
        )
        refresh, _ = create_token(
            subject=str(user.uuid),
            token_type="refresh",  # noqa: S106 (tipo do token, não é senha)
            secret=self._settings.jwt_refresh_secret,
            token_version=user.token_version,
            expires_delta=timedelta(days=self._settings.jwt_refresh_expire_days),
        )
        return TokenPair(
            access_token=access,
            refresh_token=refresh,
            expires_in=self._settings.jwt_access_expire_minutes * 60,
        )

    def decode(self, token: str, expected_type: TokenType) -> TokenPayload:
        return decode_token(
            token, secret=self._secret_for(expected_type), expected_type=expected_type
        )

    async def is_blacklisted(self, jti: str) -> bool:
        return bool(await self._redis.exists(_BLACKLIST_PREFIX + jti))

    async def blacklist(self, payload: TokenPayload) -> None:
        ttl = payload.exp - int(datetime.now(UTC).timestamp())
        if ttl > 0:
            await self._redis.set(_BLACKLIST_PREFIX + payload.jti, "1", ex=ttl)

    async def resolve_user(self, payload: TokenPayload) -> User:
        try:
            user_uuid = uuid_lib.UUID(payload.sub)
        except ValueError as exc:
            raise InvalidTokenError() from exc
        user = await self._users.get_by_uuid(user_uuid)
        if user is None:
            raise InvalidTokenError()
        if not user.is_active:
            raise InactiveUserError()
        if payload.token_version != user.token_version:
            raise InvalidTokenError()
        return user

    async def validate_access_token(self, token: str) -> tuple[User, TokenPayload]:
        payload = self.decode(token, "access")
        if await self.is_blacklisted(payload.jti):
            raise InvalidTokenError()
        user = await self.resolve_user(payload)
        return user, payload

    async def rotate_refresh_token(
        self, refresh_token: str, *, ip_address: str | None, user_agent: str | None
    ) -> TokenPair:
        payload = self.decode(refresh_token, "refresh")
        if await self.is_blacklisted(payload.jti):
            user = await self._resolve_user_silently(payload.sub)
            if user is not None:
                user.token_version += 1
                await self._events.record(
                    event="token.reuse_detected",
                    user_id=user.id,
                    ip_address=ip_address,
                    user_agent=user_agent,
                    metadata={"jti_prefix": payload.jti[:8]},
                )
            raise InvalidTokenError()
        user = await self.resolve_user(payload)
        await self.blacklist(payload)
        pair = self.create_pair(user)
        await self._events.record(
            event="token.refreshed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"jti_prefix": payload.jti[:8]},
        )
        return pair

    async def logout(
        self,
        *,
        user: User,
        access_payload: TokenPayload,
        refresh_token: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        refresh_payload = self.decode(refresh_token, "refresh")
        if refresh_payload.sub != str(user.uuid):
            raise InvalidTokenError()
        await self.blacklist(access_payload)
        await self.blacklist(refresh_payload)
        await self._events.record(
            event="auth.logout",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"jti_prefix": access_payload.jti[:8]},
        )

    async def _resolve_user_silently(self, subject: str) -> User | None:
        try:
            user_uuid = uuid_lib.UUID(subject)
        except ValueError:
            return None
        return await self._users.get_by_uuid(user_uuid)

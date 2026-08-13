from collections.abc import AsyncIterator, Callable, Coroutine
from dataclasses import dataclass
from typing import Annotated, Any, cast

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.core.crypto import SecretCipher
from app.core.exceptions import InvalidTokenError, RateLimitExceededError
from app.core.jwt import TokenPayload
from app.core.rate_limit import RateLimiter
from app.database.models import User
from app.repositories.auth_event_repository import AuthEventRepository
from app.repositories.mfa_repository import MfaRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import AuthService
from app.services.mfa_service import MfaService
from app.services.token_service import TokenService

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    return cast(Settings, request.app.state.settings)


def get_redis(request: Request) -> Redis:
    return cast(Redis, request.app.state.redis)


def get_cipher(request: Request) -> SecretCipher:
    return cast(SecretCipher, request.app.state.cipher)


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory = cast(async_sessionmaker[AsyncSession], request.app.state.session_factory)
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def get_user_agent(request: Request) -> str | None:
    user_agent = request.headers.get("User-Agent")
    return user_agent[:512] if user_agent else None


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
RedisDep = Annotated[Redis, Depends(get_redis)]
CipherDep = Annotated[SecretCipher, Depends(get_cipher)]
DbDep = Annotated[AsyncSession, Depends(get_db)]
ClientIpDep = Annotated[str, Depends(get_client_ip)]
UserAgentDep = Annotated[str | None, Depends(get_user_agent)]


def get_limiter(redis: RedisDep) -> RateLimiter:
    return RateLimiter(redis)


def get_event_repository(db: DbDep) -> AuthEventRepository:
    return AuthEventRepository(db)


LimiterDep = Annotated[RateLimiter, Depends(get_limiter)]
EventRepoDep = Annotated[AuthEventRepository, Depends(get_event_repository)]


def get_token_service(
    settings: SettingsDep, redis: RedisDep, db: DbDep, events: EventRepoDep
) -> TokenService:
    return TokenService(settings, redis, UserRepository(db), events)


TokenServiceDep = Annotated[TokenService, Depends(get_token_service)]


def get_auth_service(
    settings: SettingsDep,
    redis: RedisDep,
    limiter: LimiterDep,
    db: DbDep,
    events: EventRepoDep,
    tokens: TokenServiceDep,
) -> AuthService:
    return AuthService(settings, redis, limiter, UserRepository(db), events, tokens)


def get_mfa_service(
    settings: SettingsDep,
    redis: RedisDep,
    limiter: LimiterDep,
    cipher: CipherDep,
    db: DbDep,
    events: EventRepoDep,
    tokens: TokenServiceDep,
) -> MfaService:
    return MfaService(
        settings, redis, limiter, cipher, UserRepository(db), MfaRepository(db), events, tokens
    )


AuthServiceDep = Annotated[AuthService, Depends(get_auth_service)]
MfaServiceDep = Annotated[MfaService, Depends(get_mfa_service)]


@dataclass(frozen=True, slots=True)
class AuthContext:
    user: User
    payload: TokenPayload


async def get_auth_context(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    tokens: TokenServiceDep,
) -> AuthContext:
    if credentials is None:
        raise InvalidTokenError("Credenciais de autenticação ausentes.")
    user, payload = await tokens.validate_access_token(credentials.credentials)
    return AuthContext(user=user, payload=payload)


AuthContextDep = Annotated[AuthContext, Depends(get_auth_context)]


async def get_current_user(context: AuthContextDep) -> User:
    return context.user


CurrentUserDep = Annotated[User, Depends(get_current_user)]


def rate_limit_by_ip(
    scope: str,
    get_limit: Callable[[Settings], int],
    get_window: Callable[[Settings], int],
) -> Callable[..., Coroutine[Any, Any, None]]:

    async def dependency(
        settings: SettingsDep,
        limiter: LimiterDep,
        events: EventRepoDep,
        ip_address: ClientIpDep,
        user_agent: UserAgentDep,
    ) -> None:
        decision = await limiter.hit(
            f"{scope}:ip:{ip_address}",
            limit=get_limit(settings),
            window_seconds=get_window(settings),
        )
        if not decision.allowed:
            await events.record(
                event="rate_limit.exceeded",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"scope": scope},
            )
            raise RateLimitExceededError(decision.retry_after)

    return dependency

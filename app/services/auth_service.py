import secrets
from dataclasses import dataclass

from redis.asyncio import Redis
from sqlalchemy.exc import IntegrityError

from app.core.config import Settings
from app.core.exceptions import (
    InvalidCredentialsError,
    RateLimitExceededError,
    RegistrationConflictError,
)
from app.core.rate_limit import RateLimiter
from app.core.security import (
    hash_password,
    run_dummy_verification,
    validate_password_policy,
    verify_password,
)
from app.database.models import User
from app.repositories.auth_event_repository import AuthEventRepository
from app.repositories.user_repository import UserRepository
from app.services.token_service import TokenPair, TokenService

MFA_SESSION_PREFIX = "mfa:session:"


@dataclass(frozen=True, slots=True)
class MfaChallenge:
    session_token: str
    expires_in: int


type LoginResult = TokenPair | MfaChallenge


class AuthService:
    def __init__(
        self,
        settings: Settings,
        redis: Redis,
        limiter: RateLimiter,
        users: UserRepository,
        events: AuthEventRepository,
        tokens: TokenService,
    ) -> None:
        self._settings = settings
        self._redis = redis
        self._limiter = limiter
        self._users = users
        self._events = events
        self._tokens = tokens

    async def register(
        self,
        *,
        email: str,
        username: str,
        password: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> User:
        email = email.lower()
        validate_password_policy(password, email=email, username=username)
        if (
            await self._users.get_by_email(email) is not None
            or await self._users.get_by_username(username) is not None
        ):
            raise RegistrationConflictError()
        try:
            user = await self._users.create(
                email=email, username=username, password_hash=hash_password(password)
            )
        except IntegrityError as exc:
            raise RegistrationConflictError() from exc
        await self._events.record(
            event="user.registered",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"username": username},
        )
        return user

    async def login(
        self,
        *,
        email: str,
        password: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> LoginResult:
        email = email.lower()
        decision = await self._limiter.hit(
            f"auth:login:{ip_address}:{email}",
            limit=self._settings.rate_limit_login_limit,
            window_seconds=self._settings.rate_limit_login_window_seconds,
            block_seconds=self._settings.rate_limit_login_block_seconds,
        )
        if not decision.allowed:
            await self._events.record(
                event="rate_limit.exceeded",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"scope": "auth.login"},
            )
            raise RateLimitExceededError(decision.retry_after)

        user = await self._users.get_by_email(email)
        if user is None:
            run_dummy_verification()
            await self._events.record(
                event="auth.login.failed",
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "unknown_user"},
            )
            raise InvalidCredentialsError()
        if not verify_password(password, user.password_hash):
            await self._events.record(
                event="auth.login.failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "wrong_password"},
            )
            raise InvalidCredentialsError()
        if not user.is_active:
            await self._events.record(
                event="auth.login.failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "inactive_user"},
            )
            raise InvalidCredentialsError()

        if user.mfa_enabled:
            challenge = await self._issue_mfa_challenge(user)
            await self._events.record(
                event="auth.mfa.challenge_issued",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            return challenge

        pair = self._tokens.create_pair(user)
        await self._events.record(
            event="auth.login.success",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return pair

    async def change_password(
        self,
        user: User,
        *,
        current_password: str,
        new_password: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        decision = await self._limiter.hit(
            f"auth:password-change:user:{user.id}",
            limit=self._settings.rate_limit_password_change_limit,
            window_seconds=self._settings.rate_limit_password_change_window_seconds,
        )
        if not decision.allowed:
            await self._events.record(
                event="rate_limit.exceeded",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"scope": "auth.password_change"},
            )
            raise RateLimitExceededError(decision.retry_after)
        if not verify_password(current_password, user.password_hash):
            await self._events.record(
                event="auth.password_change.failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"reason": "wrong_password"},
            )
            raise InvalidCredentialsError("Senha atual incorreta.")
        validate_password_policy(new_password, email=user.email, username=user.username)
        user.password_hash = hash_password(new_password)
        user.token_version += 1
        await self._events.record(
            event="user.password_changed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def _issue_mfa_challenge(self, user: User) -> MfaChallenge:
        session_token = secrets.token_urlsafe(32)
        key = MFA_SESSION_PREFIX + session_token
        await self._redis.hset(key, mapping={"user_id": str(user.id), "attempts": "0"})
        await self._redis.expire(key, self._settings.mfa_session_ttl_seconds)
        return MfaChallenge(
            session_token=session_token,
            expires_in=self._settings.mfa_session_ttl_seconds,
        )

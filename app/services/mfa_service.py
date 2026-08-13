import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from redis.asyncio import Redis

from app.core.config import Settings
from app.core.crypto import SecretCipher
from app.core.exceptions import (
    InvalidCredentialsError,
    InvalidMFACodeError,
    InvalidRecoveryCodeError,
    InvalidSessionError,
    MFAAlreadyEnabledError,
    MFANotEnabledError,
    MFANotPendingError,
    RateLimitExceededError,
)
from app.core.rate_limit import RateLimiter
from app.core.security import verify_password
from app.core.totp import (
    TotpAlgorithm,
    build_otpauth_uri,
    generate_secret,
    match_timestep,
    qr_code_png_base64,
)
from app.database.models import MfaConfig, User
from app.repositories.auth_event_repository import AuthEventRepository
from app.repositories.mfa_repository import MfaRepository
from app.repositories.user_repository import UserRepository
from app.services.auth_service import MFA_SESSION_PREFIX
from app.services.token_service import TokenPair, TokenService

RECOVERY_CODE_COUNT = 10


@dataclass(frozen=True, slots=True)
class MfaEnrollment:
    secret: str
    otpauth_uri: str
    qr_code_base64: str


@dataclass(frozen=True, slots=True)
class MfaStatus:
    enabled: bool
    algorithm: TotpAlgorithm | None
    digits: int | None
    period: int | None
    recovery_codes_remaining: int
    confirmed_at: datetime | None


class MfaService:
    def __init__(
        self,
        settings: Settings,
        redis: Redis,
        limiter: RateLimiter,
        cipher: SecretCipher,
        users: UserRepository,
        mfa: MfaRepository,
        events: AuthEventRepository,
        tokens: TokenService,
    ) -> None:
        self._settings = settings
        self._redis = redis
        self._limiter = limiter
        self._cipher = cipher
        self._users = users
        self._mfa = mfa
        self._events = events
        self._tokens = tokens

    async def enable(
        self,
        user: User,
        *,
        algorithm: TotpAlgorithm,
        digits: int,
        period: int,
        ip_address: str | None,
        user_agent: str | None,
    ) -> MfaEnrollment:
        await self._enforce_user_rate_limit(
            user,
            scope="mfa:enable",
            limit=self._settings.rate_limit_enable_limit,
            window_seconds=self._settings.rate_limit_enable_window_seconds,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        config = await self._mfa.get_config(user.id)
        if user.mfa_enabled or (config is not None and config.confirmed_at is not None):
            raise MFAAlreadyEnabledError()
        secret = generate_secret()
        await self._mfa.upsert_pending_config(
            user_id=user.id,
            encrypted_secret=self._cipher.encrypt(secret),
            algorithm=algorithm,
            digits=digits,
            period=period,
        )
        uri = build_otpauth_uri(
            secret=secret,
            email=user.email,
            issuer=self._settings.app_name,
            algorithm=algorithm,
            digits=digits,
            period=period,
        )
        return MfaEnrollment(secret=secret, otpauth_uri=uri, qr_code_base64=qr_code_png_base64(uri))

    async def verify_enable(
        self, user: User, *, code: str, ip_address: str | None, user_agent: str | None
    ) -> list[str]:
        await self._enforce_user_rate_limit(
            user,
            scope="mfa:verify-enable",
            limit=self._settings.rate_limit_verify_enable_limit,
            window_seconds=self._settings.rate_limit_verify_enable_window_seconds,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        config = await self._mfa.get_config(user.id)
        if user.mfa_enabled or (config is not None and config.confirmed_at is not None):
            raise MFAAlreadyEnabledError()
        if config is None:
            raise MFANotPendingError()
        await self._validate_totp_or_fail(
            user, config, code, stage="verify_enable", ip_address=ip_address, user_agent=user_agent
        )
        config.confirmed_at = datetime.now(UTC)
        user.mfa_enabled = True
        codes = self._generate_recovery_codes()
        await self._mfa.delete_recovery_codes(user.id)
        await self._mfa.add_recovery_codes(user.id, [self._recovery_digest(c) for c in codes])
        await self._events.record(
            event="mfa.enabled", user_id=user.id, ip_address=ip_address, user_agent=user_agent
        )
        return codes

    async def login_with_totp(
        self, *, session_token: str, code: str, ip_address: str | None, user_agent: str | None
    ) -> TokenPair:
        session_key, user, config = await self._load_session(session_token)
        await self._validate_totp_or_fail(
            user,
            config,
            code,
            stage="login",
            ip_address=ip_address,
            user_agent=user_agent,
            session_key=session_key,
        )
        await self._redis.delete(session_key)
        pair = self._tokens.create_pair(user)
        await self._events.record(
            event="auth.mfa.success", user_id=user.id, ip_address=ip_address, user_agent=user_agent
        )
        return pair

    async def login_with_recovery_code(
        self,
        *,
        session_token: str,
        recovery_code: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> tuple[TokenPair, int]:
        session_key, user, _config = await self._load_session(session_token)
        decision = await self._limiter.hit(
            f"mfa:recovery:{ip_address}:{user.email}",
            limit=self._settings.rate_limit_recovery_limit,
            window_seconds=self._settings.rate_limit_recovery_window_seconds,
        )
        if not decision.allowed:
            await self._events.record(
                event="rate_limit.exceeded",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"scope": "mfa.recovery"},
            )
            raise RateLimitExceededError(decision.retry_after)
        row = await self._mfa.get_unused_recovery_code(
            user.id, self._recovery_digest(recovery_code)
        )
        if row is None:
            await self._register_failed_session_attempt(session_key)
            await self._events.record(
                event="auth.mfa.failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"stage": "recovery"},
            )
            raise InvalidRecoveryCodeError()
        await self._mfa.mark_recovery_code_used(row)
        await self._redis.delete(session_key)
        pair = self._tokens.create_pair(user)
        remaining = await self._mfa.count_unused_recovery_codes(user.id)
        await self._events.record(
            event="mfa.recovery.used",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"recovery_codes_remaining": remaining},
        )
        return pair, remaining

    async def disable(
        self,
        user: User,
        *,
        password: str,
        code: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        await self._enforce_user_rate_limit(
            user,
            scope="mfa:disable",
            limit=self._settings.rate_limit_disable_limit,
            window_seconds=self._settings.rate_limit_disable_window_seconds,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        config = await self._require_enabled_config(user)
        await self._verify_password_or_fail(
            user, password, stage="disable", ip_address=ip_address, user_agent=user_agent
        )
        await self._validate_totp_or_fail(
            user, config, code, stage="disable", ip_address=ip_address, user_agent=user_agent
        )
        await self._mfa.delete_recovery_codes(user.id)
        await self._mfa.delete_config(user.id)
        user.mfa_enabled = False
        await self._events.record(
            event="mfa.disabled", user_id=user.id, ip_address=ip_address, user_agent=user_agent
        )

    async def regenerate_recovery_codes(
        self,
        user: User,
        *,
        password: str,
        code: str,
        ip_address: str | None,
        user_agent: str | None,
    ) -> list[str]:
        await self._enforce_user_rate_limit(
            user,
            scope="mfa:recovery-regenerate",
            limit=self._settings.rate_limit_regenerate_limit,
            window_seconds=self._settings.rate_limit_regenerate_window_seconds,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        config = await self._require_enabled_config(user)
        await self._verify_password_or_fail(
            user,
            password,
            stage="recovery_regenerate",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await self._validate_totp_or_fail(
            user,
            config,
            code,
            stage="recovery_regenerate",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        codes = self._generate_recovery_codes()
        await self._mfa.delete_recovery_codes(user.id)
        await self._mfa.add_recovery_codes(user.id, [self._recovery_digest(c) for c in codes])
        await self._events.record(
            event="mfa.recovery.regenerated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return codes

    async def status(self, user: User) -> MfaStatus:
        config = await self._mfa.get_config(user.id)
        remaining = await self._mfa.count_unused_recovery_codes(user.id)
        if config is None:
            return MfaStatus(
                enabled=False,
                algorithm=None,
                digits=None,
                period=None,
                recovery_codes_remaining=remaining,
                confirmed_at=None,
            )
        return MfaStatus(
            enabled=user.mfa_enabled and config.confirmed_at is not None,
            algorithm=config.algorithm,
            digits=config.digits,
            period=config.period,
            recovery_codes_remaining=remaining,
            confirmed_at=config.confirmed_at,
        )

    async def _load_session(self, session_token: str) -> tuple[str, User, MfaConfig]:
        key = MFA_SESSION_PREFIX + session_token
        data = await self._redis.hgetall(key)
        if not data:
            raise InvalidSessionError()
        attempts = int(data.get("attempts", "0"))
        if attempts >= self._settings.mfa_session_max_attempts:
            await self._redis.delete(key)
            raise InvalidSessionError()
        user = await self._users.get_by_id(int(data["user_id"]))
        config = None if user is None else await self._mfa.get_config(user.id)
        if (
            user is None
            or not user.is_active
            or not user.mfa_enabled
            or config is None
            or config.confirmed_at is None
        ):
            await self._redis.delete(key)
            raise InvalidSessionError()
        return key, user, config

    async def _register_failed_session_attempt(self, session_key: str) -> None:
        attempts = int(await self._redis.hincrby(session_key, "attempts", 1))
        if attempts >= self._settings.mfa_session_max_attempts:
            await self._redis.delete(session_key)

    def _match_code(self, config: MfaConfig, code: str) -> int | None:
        secret = self._cipher.decrypt(config.encrypted_secret)
        return match_timestep(
            secret,
            code,
            algorithm=config.algorithm,
            digits=config.digits,
            period=config.period,
            at=datetime.now(UTC),
        )

    async def _validate_totp_or_fail(
        self,
        user: User,
        config: MfaConfig,
        code: str,
        *,
        stage: Literal["verify_enable", "login", "disable", "recovery_regenerate"],
        ip_address: str | None,
        user_agent: str | None,
        session_key: str | None = None,
    ) -> None:
        matched = self._match_code(config, code)
        if matched is not None and (
            config.last_used_timestep is None or matched > config.last_used_timestep
        ):
            config.last_used_timestep = matched
            return
        if session_key is not None:
            await self._register_failed_session_attempt(session_key)
        event = "auth.mfa.failed" if matched is None else "auth.mfa.replay_detected"
        await self._events.record(
            event=event,
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"stage": stage},
        )
        raise InvalidMFACodeError()

    async def _verify_password_or_fail(
        self,
        user: User,
        password: str,
        *,
        stage: Literal["disable", "recovery_regenerate"],
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        if verify_password(password, user.password_hash):
            return
        await self._events.record(
            event="auth.mfa.failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata={"stage": stage, "reason": "wrong_password"},
        )
        raise InvalidCredentialsError("Senha incorreta.")

    async def _require_enabled_config(self, user: User) -> MfaConfig:
        config = await self._mfa.get_config(user.id)
        if not user.mfa_enabled or config is None or config.confirmed_at is None:
            raise MFANotEnabledError()
        return config

    async def _enforce_user_rate_limit(
        self,
        user: User,
        *,
        scope: str,
        limit: int,
        window_seconds: int,
        ip_address: str | None,
        user_agent: str | None,
    ) -> None:
        decision = await self._limiter.hit(
            f"{scope}:user:{user.id}", limit=limit, window_seconds=window_seconds
        )
        if not decision.allowed:
            await self._events.record(
                event="rate_limit.exceeded",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                metadata={"scope": scope},
            )
            raise RateLimitExceededError(decision.retry_after)

    def _generate_recovery_codes(self) -> list[str]:
        codes: list[str] = []
        for _ in range(RECOVERY_CODE_COUNT):
            raw = secrets.token_hex(8).upper()
            codes.append("-".join(raw[i : i + 4] for i in range(0, 16, 4)))
        return codes

    def _recovery_digest(self, code: str) -> str:
        normalized = code.replace("-", "").replace(" ", "").strip().upper()
        pepper = hmac.new(
            self._settings.secret_key.encode("utf-8"), b"mfa-recovery-pepper", hashlib.sha256
        ).digest()
        return hmac.new(pepper, normalized.encode("utf-8"), hashlib.sha256).hexdigest()

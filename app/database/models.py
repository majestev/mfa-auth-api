import uuid as uuid_lib
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    SmallInteger,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import JSON

from app.core.totp import TotpAlgorithm
from app.database.base import Base, TimestampMixin

BIGINT_VARIANT = BigInteger().with_variant(Integer(), "sqlite")
JSON_VARIANT = JSON().with_variant(JSONB(), "postgresql")

TOTP_ALGORITHM_ENUM = Enum(
    TotpAlgorithm,
    name="totp_algorithm",
    values_callable=lambda enum_cls: [member.value for member in enum_cls],
)


class User(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(BIGINT_VARIANT, primary_key=True)
    uuid: Mapped[uuid_lib.UUID] = mapped_column(
        Uuid(), unique=True, nullable=False, default=uuid_lib.uuid4
    )
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(Text(), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=True)
    mfa_enabled: Mapped[bool] = mapped_column(Boolean(), nullable=False, default=False)
    token_version: Mapped[int] = mapped_column(Integer(), nullable=False, default=0)


class MfaConfig(TimestampMixin, Base):
    __tablename__ = "mfa_configs"

    id: Mapped[int] = mapped_column(BIGINT_VARIANT, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        BIGINT_VARIANT, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    encrypted_secret: Mapped[str] = mapped_column(Text(), nullable=False)
    algorithm: Mapped[TotpAlgorithm] = mapped_column(
        TOTP_ALGORITHM_ENUM, nullable=False, default=TotpAlgorithm.SHA1
    )
    digits: Mapped[int] = mapped_column(SmallInteger(), nullable=False, default=6)
    period: Mapped[int] = mapped_column(SmallInteger(), nullable=False, default=30)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_timestep: Mapped[int | None] = mapped_column(BigInteger(), nullable=True)


class MfaRecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[int] = mapped_column(BIGINT_VARIANT, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        BIGINT_VARIANT, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code_digest: Mapped[str] = mapped_column(Text(), unique=True, nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class AuthEvent(Base):
    __tablename__ = "auth_events"

    id: Mapped[int] = mapped_column(BIGINT_VARIANT, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(
        BIGINT_VARIANT, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    event: Mapped[str] = mapped_column(String(100), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    event_metadata: Mapped[dict[str, Any] | None] = mapped_column(
        "metadata", JSON_VARIANT, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), index=True
    )

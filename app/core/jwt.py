import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import jwt

from app.core.exceptions import InvalidTokenError

type TokenType = Literal["access", "refresh"]

ALGORITHM = "HS256"
_REQUIRED_CLAIMS = ["sub", "jti", "iat", "exp"]


@dataclass(frozen=True, slots=True)
class TokenPayload:
    sub: str
    jti: str
    iat: int
    exp: int
    token_type: TokenType
    token_version: int


def create_token(
    *,
    subject: str,
    token_type: TokenType,
    secret: str,
    token_version: int,
    expires_delta: timedelta,
) -> tuple[str, TokenPayload]:
    issued_at = datetime.now(UTC)
    payload = TokenPayload(
        sub=subject,
        jti=uuid.uuid4().hex,
        iat=int(issued_at.timestamp()),
        exp=int((issued_at + expires_delta).timestamp()),
        token_type=token_type,
        token_version=token_version,
    )
    claims: dict[str, Any] = {
        "sub": payload.sub,
        "jti": payload.jti,
        "iat": payload.iat,
        "exp": payload.exp,
        "type": payload.token_type,
        "token_version": payload.token_version,
    }
    return jwt.encode(claims, secret, algorithm=ALGORITHM), payload


def decode_token(token: str, *, secret: str, expected_type: TokenType) -> TokenPayload:
    try:
        claims = jwt.decode(
            token, secret, algorithms=[ALGORITHM], options={"require": _REQUIRED_CLAIMS}
        )
    except jwt.InvalidTokenError as exc:
        raise InvalidTokenError() from exc
    if claims.get("type") != expected_type:
        raise InvalidTokenError()
    token_version = claims.get("token_version")
    if not isinstance(token_version, int) or isinstance(token_version, bool):
        raise InvalidTokenError()
    return TokenPayload(
        sub=str(claims["sub"]),
        jti=str(claims["jti"]),
        iat=int(claims["iat"]),
        exp=int(claims["exp"]),
        token_type=expected_type,
        token_version=token_version,
    )

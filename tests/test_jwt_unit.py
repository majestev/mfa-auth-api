from datetime import timedelta

import jwt as pyjwt
import pytest
from freezegun import freeze_time

from app.core.exceptions import InvalidTokenError
from app.core.jwt import ALGORITHM, create_token, decode_token

SECRET = "unit-test-jwt-secret-0123456789abcdefghijklmn"
OTHER_SECRET = "unit-test-other-secret-0123456789abcdefghijkl"
SUBJECT = "3fa85f64-5717-4562-b3fc-2c963f66afa6"


def _make_token(**overrides: object) -> str:
    claims: dict[str, object] = {
        "sub": SUBJECT,
        "jti": "a" * 32,
        "iat": 1_700_000_000,
        "exp": 33_000_000_000,
        "type": "access",
        "token_version": 0,
    }
    claims.update(overrides)
    return pyjwt.encode(claims, SECRET, algorithm=ALGORITHM)


def test_create_and_decode_roundtrip() -> None:
    token, payload = create_token(
        subject=SUBJECT,
        token_type="access",
        secret=SECRET,
        token_version=3,
        expires_delta=timedelta(minutes=15),
    )
    decoded = decode_token(token, secret=SECRET, expected_type="access")
    assert decoded == payload
    assert decoded.token_version == 3
    assert decoded.exp - decoded.iat == 15 * 60


def test_wrong_secret_rejected() -> None:
    token, _ = create_token(
        subject=SUBJECT,
        token_type="access",
        secret=SECRET,
        token_version=0,
        expires_delta=timedelta(minutes=15),
    )
    with pytest.raises(InvalidTokenError):
        decode_token(token, secret=OTHER_SECRET, expected_type="access")


def test_wrong_type_rejected() -> None:
    token, _ = create_token(
        subject=SUBJECT,
        token_type="refresh",
        secret=SECRET,
        token_version=0,
        expires_delta=timedelta(days=7),
    )
    with pytest.raises(InvalidTokenError):
        decode_token(token, secret=SECRET, expected_type="access")


def test_expired_token_rejected() -> None:
    with freeze_time("2026-07-11 12:00:00+00:00") as frozen:
        token, _ = create_token(
            subject=SUBJECT,
            token_type="access",
            secret=SECRET,
            token_version=0,
            expires_delta=timedelta(minutes=15),
        )
        frozen.tick(timedelta(minutes=16))
        with pytest.raises(InvalidTokenError):
            decode_token(token, secret=SECRET, expected_type="access")


def test_missing_required_claim_rejected() -> None:
    claims = {"sub": SUBJECT, "iat": 1, "exp": 33_000_000_000, "type": "access"}
    token = pyjwt.encode(claims, SECRET, algorithm=ALGORITHM)
    with pytest.raises(InvalidTokenError):
        decode_token(token, secret=SECRET, expected_type="access")


def test_non_integer_token_version_rejected() -> None:
    with pytest.raises(InvalidTokenError):
        decode_token(_make_token(token_version="0"), secret=SECRET, expected_type="access")
    with pytest.raises(InvalidTokenError):
        decode_token(_make_token(token_version=True), secret=SECRET, expected_type="access")


def test_garbage_token_rejected() -> None:
    with pytest.raises(InvalidTokenError):
        decode_token("nao-e-um-jwt", secret=SECRET, expected_type="access")

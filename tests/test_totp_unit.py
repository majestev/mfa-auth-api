import base64
from datetime import UTC, datetime, timedelta

import pyotp

from app.core.totp import (
    TotpAlgorithm,
    build_otpauth_uri,
    generate_code,
    generate_secret,
    match_timestep,
    qr_code_png_base64,
)

FROZEN_AT = datetime(2026, 7, 11, 12, 0, 0, tzinfo=UTC)


def test_generate_secret_is_base32() -> None:
    secret = generate_secret()
    assert len(secret) == 32
    assert set(secret) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


def test_match_timestep_accepts_current_window() -> None:
    secret = generate_secret()
    code = generate_code(secret, at=FROZEN_AT)
    matched = match_timestep(
        secret, code, algorithm=TotpAlgorithm.SHA1, digits=6, period=30, at=FROZEN_AT
    )
    assert matched == int(FROZEN_AT.timestamp()) // 30


def test_match_timestep_accepts_adjacent_windows() -> None:
    secret = generate_secret()
    current = int(FROZEN_AT.timestamp()) // 30
    for offset in (-1, 1):
        code = generate_code(secret, at=FROZEN_AT + timedelta(seconds=30 * offset))
        matched = match_timestep(
            secret, code, algorithm=TotpAlgorithm.SHA1, digits=6, period=30, at=FROZEN_AT
        )
        assert matched == current + offset


def test_match_timestep_rejects_outside_window() -> None:
    secret = generate_secret()
    for offset in (-2, 2):
        code = generate_code(secret, at=FROZEN_AT + timedelta(seconds=30 * offset))
        assert (
            match_timestep(
                secret, code, algorithm=TotpAlgorithm.SHA1, digits=6, period=30, at=FROZEN_AT
            )
            is None
        )


def test_match_timestep_rejects_wrong_code() -> None:
    secret = generate_secret()
    assert (
        match_timestep(
            secret, "000000", algorithm=TotpAlgorithm.SHA1, digits=6, period=30, at=FROZEN_AT
        )
        is None
        or generate_code(secret, at=FROZEN_AT) == "000000"
    )


def test_match_timestep_skips_negative_timesteps() -> None:
    secret = generate_secret()
    epoch_start = datetime(1970, 1, 1, 0, 0, 10, tzinfo=UTC)
    code = generate_code(secret, at=epoch_start)
    matched = match_timestep(
        secret, code, algorithm=TotpAlgorithm.SHA1, digits=6, period=30, at=epoch_start
    )
    assert matched == 0


def test_custom_algorithm_digits_and_period() -> None:
    secret = generate_secret()
    code = generate_code(secret, algorithm=TotpAlgorithm.SHA256, digits=8, period=60, at=FROZEN_AT)
    assert len(code) == 8
    matched = match_timestep(
        secret, code, algorithm=TotpAlgorithm.SHA256, digits=8, period=60, at=FROZEN_AT
    )
    assert matched == int(FROZEN_AT.timestamp()) // 60


def test_generated_code_matches_pyotp_reference() -> None:
    secret = generate_secret()
    ours = generate_code(secret, at=FROZEN_AT)
    reference = pyotp.TOTP(secret).at(FROZEN_AT)
    assert ours == reference


def test_build_otpauth_uri_format() -> None:
    uri = build_otpauth_uri(
        secret="JBSWY3DPEHPK3PXP",
        email="ada@example.com",
        issuer="MFA Auth API",
        algorithm=TotpAlgorithm.SHA1,
        digits=6,
        period=30,
    )
    assert uri.startswith("otpauth://totp/MFA%20Auth%20API%3Aada%40example.com?")
    assert "secret=JBSWY3DPEHPK3PXP" in uri
    assert "issuer=MFA%20Auth%20API" in uri
    assert "algorithm=SHA1" in uri
    assert "digits=6" in uri
    assert "period=30" in uri


def test_qr_code_is_valid_png() -> None:
    uri = build_otpauth_uri(
        secret=generate_secret(),
        email="ada@example.com",
        issuer="MFA Auth API",
        algorithm=TotpAlgorithm.SHA1,
        digits=6,
        period=30,
    )
    png_bytes = base64.b64decode(qr_code_png_base64(uri))
    assert png_bytes.startswith(b"\x89PNG\r\n\x1a\n")

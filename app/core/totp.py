import base64
import hashlib
import hmac
import io
from datetime import datetime
from enum import StrEnum
from typing import Any
from urllib.parse import quote

import pyotp
import qrcode

DEFAULT_DIGITS = 6
DEFAULT_PERIOD = 30
VALID_WINDOW = 1


class TotpAlgorithm(StrEnum):
    """Algoritmos de hash suportados; SHA1 é o default de máxima compatibilidade."""

    SHA1 = "SHA1"
    SHA256 = "SHA256"
    SHA512 = "SHA512"


_DIGESTS: dict[TotpAlgorithm, Any] = {
    TotpAlgorithm.SHA1: hashlib.sha1,
    TotpAlgorithm.SHA256: hashlib.sha256,
    TotpAlgorithm.SHA512: hashlib.sha512,
}


def generate_secret() -> str:
    return pyotp.random_base32()


def _totp(secret: str, algorithm: TotpAlgorithm, digits: int, period: int) -> pyotp.TOTP:
    return pyotp.TOTP(secret, digits=digits, digest=_DIGESTS[algorithm], interval=period)


def generate_code(
    secret: str,
    *,
    algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    digits: int = DEFAULT_DIGITS,
    period: int = DEFAULT_PERIOD,
    at: datetime,
) -> str:
    return _totp(secret, algorithm, digits, period).at(at)


def match_timestep(
    secret: str,
    code: str,
    *,
    algorithm: TotpAlgorithm,
    digits: int,
    period: int,
    at: datetime,
    valid_window: int = VALID_WINDOW,
) -> int | None:
    totp = _totp(secret, algorithm, digits, period)
    current = int(at.timestamp()) // period
    for offset in range(-valid_window, valid_window + 1):
        timestep = current + offset
        if timestep < 0:
            continue
        if hmac.compare_digest(totp.generate_otp(timestep), code):
            return timestep
    return None


def build_otpauth_uri(
    *,
    secret: str,
    email: str,
    issuer: str,
    algorithm: TotpAlgorithm,
    digits: int,
    period: int,
) -> str:
    label = quote(f"{issuer}:{email}")
    return (
        f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}"
        f"&algorithm={algorithm.value}&digits={digits}&period={period}"
    )


def qr_code_png_base64(uri: str) -> str:
    image = qrcode.make(uri)
    buffer = io.BytesIO()
    image.save(buffer)
    return base64.b64encode(buffer.getvalue()).decode("ascii")

from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import AsyncClient, Response

from app.core.totp import TotpAlgorithm, generate_code

DEFAULT_PASSWORD = "correct-horse-battery-staple"
DEFAULT_EMAIL = "ada@example.com"
DEFAULT_USERNAME = "ada_lovelace"

REGISTER_URL = "/api/v1/auth/register"
LOGIN_URL = "/api/v1/auth/login"
REFRESH_URL = "/api/v1/auth/refresh"
LOGOUT_URL = "/api/v1/auth/logout"
ME_URL = "/api/v1/users/me"
EVENTS_URL = "/api/v1/users/me/security-events"
MFA_ENABLE_URL = "/api/v1/mfa/enable"
MFA_VERIFY_URL = "/api/v1/mfa/verify-enable"
MFA_LOGIN_URL = "/api/v1/mfa/login"
MFA_RECOVERY_URL = "/api/v1/mfa/recovery"
MFA_DISABLE_URL = "/api/v1/mfa/disable"
MFA_REGENERATE_URL = "/api/v1/mfa/recovery/regenerate"
MFA_STATUS_URL = "/api/v1/mfa/status"
HEALTH_URL = "/api/v1/health"


def as_dict(response: Response) -> dict[str, Any]:
    data = response.json()
    assert isinstance(data, dict), data
    return data


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def error_code(response: Response) -> str:
    body = as_dict(response)
    assert "error" in body, body
    assert "request_id" in body, body
    return str(body["error"]["code"])


def totp_code(
    secret: str,
    *,
    algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    digits: int = 6,
    period: int = 30,
    offset_steps: int = 0,
) -> str:
    moment = datetime.now(UTC) + timedelta(seconds=offset_steps * period)
    return generate_code(secret, algorithm=algorithm, digits=digits, period=period, at=moment)


async def register_user(
    client: AsyncClient,
    *,
    email: str = DEFAULT_EMAIL,
    username: str = DEFAULT_USERNAME,
    password: str = DEFAULT_PASSWORD,
) -> dict[str, Any]:
    response = await client.post(
        REGISTER_URL, json={"email": email, "username": username, "password": password}
    )
    assert response.status_code == 201, response.text
    return as_dict(response)


async def login_tokens(
    client: AsyncClient, *, email: str = DEFAULT_EMAIL, password: str = DEFAULT_PASSWORD
) -> dict[str, Any]:
    response = await client.post(LOGIN_URL, json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    body = as_dict(response)
    assert "access_token" in body, body
    return body


async def login_challenge(
    client: AsyncClient, *, email: str = DEFAULT_EMAIL, password: str = DEFAULT_PASSWORD
) -> dict[str, Any]:
    response = await client.post(LOGIN_URL, json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    body = as_dict(response)
    assert body.get("mfa_required") is True, body
    return body


async def setup_confirmed_mfa(
    client: AsyncClient,
    access_token: str,
    *,
    algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    digits: int = 6,
    period: int = 30,
) -> tuple[str, list[str]]:
    enable_response = await client.post(
        MFA_ENABLE_URL,
        json={"algorithm": algorithm.value, "digits": digits, "period": period},
        headers=bearer(access_token),
    )
    assert enable_response.status_code == 200, enable_response.text
    secret = str(as_dict(enable_response)["secret"])
    code = totp_code(secret, algorithm=algorithm, digits=digits, period=period)
    verify_response = await client.post(
        MFA_VERIFY_URL, json={"code": code}, headers=bearer(access_token)
    )
    assert verify_response.status_code == 200, verify_response.text
    codes_raw = as_dict(verify_response)["recovery_codes"]
    assert isinstance(codes_raw, list)
    return secret, [str(item) for item in codes_raw]

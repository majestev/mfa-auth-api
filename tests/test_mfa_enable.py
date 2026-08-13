import base64
from datetime import UTC, datetime, timedelta

from freezegun import freeze_time
from httpx import AsyncClient

from app.core.totp import TotpAlgorithm
from tests.helpers import (
    MFA_ENABLE_URL,
    MFA_STATUS_URL,
    MFA_VERIFY_URL,
    as_dict,
    bearer,
    error_code,
    login_tokens,
    register_user,
    setup_confirmed_mfa,
    totp_code,
)

FROZEN = datetime(2026, 7, 11, 12, 0, 0, tzinfo=UTC)


async def _registered_headers(client: AsyncClient) -> dict[str, str]:
    await register_user(client)
    tokens = await login_tokens(client)
    return bearer(str(tokens["access_token"]))


async def test_enable_requires_token(client: AsyncClient) -> None:
    response = await client.post(MFA_ENABLE_URL, json={})
    assert response.status_code == 401


async def test_enable_returns_secret_uri_and_qr(client: AsyncClient) -> None:
    headers = await _registered_headers(client)
    response = await client.post(MFA_ENABLE_URL, headers=headers)
    assert response.status_code == 200
    body = as_dict(response)
    secret = str(body["secret"])
    assert set(secret) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    uri = str(body["otpauth_uri"])
    assert uri.startswith("otpauth://totp/MFA%20Auth%20API%3Aada%40example.com?")
    assert f"secret={secret}" in uri
    assert "algorithm=SHA1" in uri and "digits=6" in uri and "period=30" in uri
    png = base64.b64decode(str(body["qr_code_base64"]))
    assert png.startswith(b"\x89PNG\r\n\x1a\n")


async def test_enable_pending_overwrites_previous_secret(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        first = as_dict(await client.post(MFA_ENABLE_URL, headers=headers))
        second = as_dict(await client.post(MFA_ENABLE_URL, headers=headers))
        assert first["secret"] != second["secret"]

        old_code = totp_code(str(first["secret"]))
        new_code = totp_code(str(second["secret"]))
        if old_code != new_code:
            failed = await client.post(MFA_VERIFY_URL, json={"code": old_code}, headers=headers)
            assert failed.status_code == 401
        confirmed = await client.post(MFA_VERIFY_URL, json={"code": new_code}, headers=headers)
        assert confirmed.status_code == 200


async def test_verify_enable_without_pending_config(client: AsyncClient) -> None:
    headers = await _registered_headers(client)
    response = await client.post(MFA_VERIFY_URL, json={"code": "123456"}, headers=headers)
    assert response.status_code == 400
    assert error_code(response) == "mfa_not_pending"


async def test_verify_enable_wrong_code_rejected(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        body = as_dict(await client.post(MFA_ENABLE_URL, headers=headers))
        wrong = totp_code(str(body["secret"]), offset_steps=5)
        response = await client.post(MFA_VERIFY_URL, json={"code": wrong}, headers=headers)
        assert response.status_code == 401
        assert error_code(response) == "invalid_mfa_code"

        status = as_dict(await client.get(MFA_STATUS_URL, headers=headers))
        assert status["enabled"] is False


async def test_verify_enable_expired_code_rejected(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        headers = await _registered_headers(client)
        body = as_dict(await client.post(MFA_ENABLE_URL, headers=headers))
        code = totp_code(str(body["secret"]))
        frozen.tick(timedelta(seconds=120))
        response = await client.post(MFA_VERIFY_URL, json={"code": code}, headers=headers)
        assert response.status_code == 401
        assert error_code(response) == "invalid_mfa_code"


async def test_verify_enable_success_returns_ten_recovery_codes(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        _, codes = await setup_confirmed_mfa(
            client, headers["Authorization"].removeprefix("Bearer ")
        )
        assert len(codes) == 10
        assert len(set(codes)) == 10
        for code in codes:
            parts = code.split("-")
            assert len(parts) == 4
            assert all(len(part) == 4 for part in parts)

        status = as_dict(await client.get(MFA_STATUS_URL, headers=headers))
        assert status["enabled"] is True
        assert status["algorithm"] == "SHA1"
        assert status["digits"] == 6
        assert status["period"] == 30
        assert status["recovery_codes_remaining"] == 10
        assert status["confirmed_at"] is not None


async def test_enable_after_confirmed_conflicts(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        await setup_confirmed_mfa(client, headers["Authorization"].removeprefix("Bearer "))
        response = await client.post(MFA_ENABLE_URL, headers=headers)
        assert response.status_code == 409
        assert error_code(response) == "mfa_already_enabled"

        verify_again = await client.post(MFA_VERIFY_URL, json={"code": "123456"}, headers=headers)
        assert verify_again.status_code == 409


async def test_enable_with_custom_parameters_end_to_end(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        response = await client.post(
            MFA_ENABLE_URL,
            json={"algorithm": "SHA256", "digits": 8, "period": 60},
            headers=headers,
        )
        body = as_dict(response)
        uri = str(body["otpauth_uri"])
        assert "algorithm=SHA256" in uri and "digits=8" in uri and "period=60" in uri

        code = totp_code(str(body["secret"]), algorithm=TotpAlgorithm.SHA256, digits=8, period=60)
        assert len(code) == 8
        confirmed = await client.post(MFA_VERIFY_URL, json={"code": code}, headers=headers)
        assert confirmed.status_code == 200

        status = as_dict(await client.get(MFA_STATUS_URL, headers=headers))
        assert status["algorithm"] == "SHA256"
        assert status["digits"] == 8
        assert status["period"] == 60


async def test_enable_rejects_invalid_parameters(client: AsyncClient) -> None:
    headers = await _registered_headers(client)
    response = await client.post(
        MFA_ENABLE_URL, json={"algorithm": "MD5", "digits": 6, "period": 30}, headers=headers
    )
    assert response.status_code == 422
    assert error_code(response) == "validation_error"

    response = await client.post(
        MFA_ENABLE_URL, json={"algorithm": "SHA1", "digits": 7, "period": 30}, headers=headers
    )
    assert response.status_code == 422


async def test_enable_rate_limited_per_user(client: AsyncClient) -> None:
    headers = await _registered_headers(client)
    for _ in range(5):
        response = await client.post(MFA_ENABLE_URL, headers=headers)
        assert response.status_code == 200
    denied = await client.post(MFA_ENABLE_URL, headers=headers)
    assert denied.status_code == 429
    assert error_code(denied) == "rate_limit_exceeded"
    assert int(denied.headers["Retry-After"]) > 0


async def test_verify_enable_rate_limited_per_user(client: AsyncClient) -> None:
    with freeze_time(FROZEN):
        headers = await _registered_headers(client)
        body = as_dict(await client.post(MFA_ENABLE_URL, headers=headers))
        wrong = totp_code(str(body["secret"]), offset_steps=10)
        for _ in range(5):
            response = await client.post(MFA_VERIFY_URL, json={"code": wrong}, headers=headers)
            assert response.status_code == 401
        denied = await client.post(MFA_VERIFY_URL, json={"code": wrong}, headers=headers)
        assert denied.status_code == 429
        assert error_code(denied) == "rate_limit_exceeded"
        assert int(denied.headers["Retry-After"]) > 0


async def test_status_before_any_enrollment(client: AsyncClient) -> None:
    headers = await _registered_headers(client)
    status = as_dict(await client.get(MFA_STATUS_URL, headers=headers))
    assert status == {
        "enabled": False,
        "algorithm": None,
        "digits": None,
        "period": None,
        "recovery_codes_remaining": 0,
        "confirmed_at": None,
    }

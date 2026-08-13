from datetime import UTC, datetime, timedelta

from freezegun import freeze_time
from httpx import AsyncClient

from tests.helpers import (
    DEFAULT_PASSWORD,
    EVENTS_URL,
    LOGIN_URL,
    MFA_DISABLE_URL,
    MFA_RECOVERY_URL,
    MFA_REGENERATE_URL,
    MFA_STATUS_URL,
    as_dict,
    bearer,
    error_code,
    login_challenge,
    login_tokens,
    register_user,
    setup_confirmed_mfa,
    totp_code,
)

FROZEN = datetime(2026, 7, 11, 12, 0, 0, tzinfo=UTC)


async def _mfa_user(client: AsyncClient) -> tuple[str, str, list[str]]:
    await register_user(client)
    tokens = await login_tokens(client)
    access_token = str(tokens["access_token"])
    secret, codes = await setup_confirmed_mfa(client, access_token)
    return access_token, secret, codes


async def test_recovery_login_consumes_code(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, _, codes = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        response = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge["session_token"]), "recovery_code": codes[0]},
        )
        assert response.status_code == 200, response.text
        body = as_dict(response)
        assert body["recovery_codes_remaining"] == 9
        assert "access_token" in body and "refresh_token" in body


async def test_recovery_code_is_single_use(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, _, codes = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        challenge = await login_challenge(client)
        first = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge["session_token"]), "recovery_code": codes[0]},
        )
        assert first.status_code == 200

        challenge2 = await login_challenge(client)
        reused = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge2["session_token"]), "recovery_code": codes[0]},
        )
        assert reused.status_code == 401
        assert error_code(reused) == "invalid_recovery_code"


async def test_recovery_code_normalization(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, _, codes = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        sloppy = codes[1].replace("-", "").lower()
        response = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge["session_token"]), "recovery_code": sloppy},
        )
        assert response.status_code == 200


async def test_invalid_recovery_code_rejected(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        response = await client.post(
            MFA_RECOVERY_URL,
            json={
                "session_token": str(challenge["session_token"]),
                "recovery_code": "0000-0000-0000-0000",
            },
        )
        assert response.status_code == 401
        assert error_code(response) == "invalid_recovery_code"


async def test_recovery_rate_limited(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        session_token = str(challenge["session_token"])
        for _ in range(3):
            response = await client.post(
                MFA_RECOVERY_URL,
                json={"session_token": session_token, "recovery_code": "0000-0000-0000-0000"},
            )
            assert response.status_code == 401
        denied = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": session_token, "recovery_code": "0000-0000-0000-0000"},
        )
        assert denied.status_code == 429
        assert int(denied.headers["Retry-After"]) > 0


async def test_regenerate_invalidates_old_codes(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, old_codes = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        response = await client.post(
            MFA_REGENERATE_URL,
            json={"password": DEFAULT_PASSWORD, "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert response.status_code == 200, response.text
        new_codes_raw = as_dict(response)["recovery_codes"]
        assert isinstance(new_codes_raw, list)
        new_codes = [str(code) for code in new_codes_raw]
        assert len(new_codes) == 10
        assert set(new_codes).isdisjoint(set(old_codes))

        status = as_dict(await client.get(MFA_STATUS_URL, headers=bearer(access_token)))
        assert status["recovery_codes_remaining"] == 10

        challenge = await login_challenge(client)
        dead = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge["session_token"]), "recovery_code": old_codes[0]},
        )
        assert dead.status_code == 401

        challenge2 = await login_challenge(client)
        alive = await client.post(
            MFA_RECOVERY_URL,
            json={
                "session_token": str(challenge2["session_token"]),
                "recovery_code": new_codes[0],
            },
        )
        assert alive.status_code == 200


async def test_regenerate_requires_valid_password_and_code(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        wrong_password = await client.post(
            MFA_REGENERATE_URL,
            json={"password": "senha-errada-123", "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert wrong_password.status_code == 401
        assert error_code(wrong_password) == "invalid_credentials"

        wrong_code = await client.post(
            MFA_REGENERATE_URL,
            json={"password": DEFAULT_PASSWORD, "code": totp_code(secret, offset_steps=10)},
            headers=bearer(access_token),
        )
        assert wrong_code.status_code == 401
        assert error_code(wrong_code) == "invalid_mfa_code"


async def test_regenerate_rate_limited_per_user(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        attempt = {"password": "senha-errada-123", "code": totp_code(secret)}
        for _ in range(5):
            response = await client.post(
                MFA_REGENERATE_URL, json=attempt, headers=bearer(access_token)
            )
            assert response.status_code == 401
        denied = await client.post(MFA_REGENERATE_URL, json=attempt, headers=bearer(access_token))
        assert denied.status_code == 429
        assert error_code(denied) == "rate_limit_exceeded"


async def test_disable_requires_valid_password_and_code(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        wrong_password = await client.post(
            MFA_DISABLE_URL,
            json={"password": "senha-errada-123", "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert wrong_password.status_code == 401
        assert error_code(wrong_password) == "invalid_credentials"

        wrong_code = await client.post(
            MFA_DISABLE_URL,
            json={"password": DEFAULT_PASSWORD, "code": totp_code(secret, offset_steps=10)},
            headers=bearer(access_token),
        )
        assert wrong_code.status_code == 401
        assert error_code(wrong_code) == "invalid_mfa_code"

        status = as_dict(await client.get(MFA_STATUS_URL, headers=bearer(access_token)))
        assert status["enabled"] is True


async def test_wrong_password_on_disable_is_audited(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        response = await client.post(
            MFA_DISABLE_URL,
            json={"password": "senha-errada-123", "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert response.status_code == 401

        events_response = await client.get(EVENTS_URL, headers=bearer(access_token))
        failures = [
            item for item in as_dict(events_response)["items"] if item["event"] == "auth.mfa.failed"
        ]
        assert len(failures) == 1
        assert failures[0]["metadata"] == {"stage": "disable", "reason": "wrong_password"}


async def test_disable_success_removes_config_and_codes(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))

        response = await client.post(
            MFA_DISABLE_URL,
            json={"password": DEFAULT_PASSWORD, "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert response.status_code == 204

        status = as_dict(await client.get(MFA_STATUS_URL, headers=bearer(access_token)))
        assert status["enabled"] is False
        assert status["recovery_codes_remaining"] == 0
        assert status["algorithm"] is None

        tokens = await login_tokens(client)
        assert "access_token" in tokens


async def test_disable_without_mfa_enabled(client: AsyncClient) -> None:
    await register_user(client)
    tokens = await login_tokens(client)
    response = await client.post(
        MFA_DISABLE_URL,
        json={"password": DEFAULT_PASSWORD, "code": "123456"},
        headers=bearer(str(tokens["access_token"])),
    )
    assert response.status_code == 400
    assert error_code(response) == "mfa_not_enabled"


async def test_disable_rate_limited_per_user(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        access_token, secret, _ = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        for _ in range(5):
            response = await client.post(
                MFA_DISABLE_URL,
                json={"password": "senha-errada-123", "code": totp_code(secret)},
                headers=bearer(access_token),
            )
            assert response.status_code == 401
        denied = await client.post(
            MFA_DISABLE_URL,
            json={"password": DEFAULT_PASSWORD, "code": totp_code(secret)},
            headers=bearer(access_token),
        )
        assert denied.status_code == 429
        assert error_code(denied) == "rate_limit_exceeded"


async def test_login_after_recovery_still_requires_mfa(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, _, codes = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        response = await client.post(
            MFA_RECOVERY_URL,
            json={"session_token": str(challenge["session_token"]), "recovery_code": codes[0]},
        )
        assert response.status_code == 200
        again = await client.post(
            LOGIN_URL, json={"email": "ada@example.com", "password": DEFAULT_PASSWORD}
        )
        assert as_dict(again).get("mfa_required") is True

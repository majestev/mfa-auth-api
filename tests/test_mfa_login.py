from datetime import UTC, datetime, timedelta

from freezegun import freeze_time
from httpx import AsyncClient

from tests.helpers import (
    EVENTS_URL,
    ME_URL,
    MFA_LOGIN_URL,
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


async def _mfa_user(client: AsyncClient) -> tuple[str, str]:
    await register_user(client)
    tokens = await login_tokens(client)
    access_token = str(tokens["access_token"])
    secret, _ = await setup_confirmed_mfa(client, access_token)
    return access_token, secret


async def test_mfa_login_full_flow(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        response = await client.post(
            MFA_LOGIN_URL,
            json={"session_token": str(challenge["session_token"]), "code": totp_code(secret)},
        )
        assert response.status_code == 200, response.text
        body = as_dict(response)
        assert body["token_type"] == "bearer"

        me = await client.get(ME_URL, headers=bearer(str(body["access_token"])))
        assert me.status_code == 200
        assert as_dict(me)["mfa_enabled"] is True


async def test_session_is_single_use(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        session_token = str(challenge["session_token"])

        first = await client.post(
            MFA_LOGIN_URL, json={"session_token": session_token, "code": totp_code(secret)}
        )
        assert first.status_code == 200

        frozen.tick(timedelta(seconds=30))
        second = await client.post(
            MFA_LOGIN_URL, json={"session_token": session_token, "code": totp_code(secret)}
        )
        assert second.status_code == 401
        assert error_code(second) == "invalid_session"


async def test_wrong_code_does_not_burn_session(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        session_token = str(challenge["session_token"])

        wrong = await client.post(
            MFA_LOGIN_URL,
            json={"session_token": session_token, "code": totp_code(secret, offset_steps=10)},
        )
        assert wrong.status_code == 401
        assert error_code(wrong) == "invalid_mfa_code"

        ok = await client.post(
            MFA_LOGIN_URL, json={"session_token": session_token, "code": totp_code(secret)}
        )
        assert ok.status_code == 200


async def test_five_wrong_codes_invalidate_session(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        session_token = str(challenge["session_token"])

        for _ in range(5):
            response = await client.post(
                MFA_LOGIN_URL,
                json={
                    "session_token": session_token,
                    "code": totp_code(secret, offset_steps=10),
                },
            )
            assert response.status_code == 401
            assert error_code(response) == "invalid_mfa_code"

        denied = await client.post(
            MFA_LOGIN_URL, json={"session_token": session_token, "code": totp_code(secret)}
        )
        assert denied.status_code == 401
        assert error_code(denied) == "invalid_session"


async def test_session_expires_after_ttl(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        _, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        challenge = await login_challenge(client)
        frozen.tick(timedelta(seconds=301))
        response = await client.post(
            MFA_LOGIN_URL,
            json={"session_token": str(challenge["session_token"]), "code": totp_code(secret)},
        )
        assert response.status_code == 401
        assert error_code(response) == "invalid_session"


async def test_unknown_session_token_rejected(client: AsyncClient) -> None:
    response = await client.post(
        MFA_LOGIN_URL, json={"session_token": "sessao-inexistente", "code": "123456"}
    )
    assert response.status_code == 401
    assert error_code(response) == "invalid_session"


async def test_totp_replay_is_rejected_and_audited(client: AsyncClient) -> None:
    with freeze_time(FROZEN) as frozen:
        initial_access, secret = await _mfa_user(client)
        frozen.tick(timedelta(seconds=30))
        code = totp_code(secret)

        challenge = await login_challenge(client)
        first = await client.post(
            MFA_LOGIN_URL, json={"session_token": str(challenge["session_token"]), "code": code}
        )
        assert first.status_code == 200

        challenge2 = await login_challenge(client)
        replay = await client.post(
            MFA_LOGIN_URL, json={"session_token": str(challenge2["session_token"]), "code": code}
        )
        assert replay.status_code == 401
        assert error_code(replay) == "invalid_mfa_code"

        frozen.tick(timedelta(seconds=30))
        recovered = await client.post(
            MFA_LOGIN_URL,
            json={"session_token": str(challenge2["session_token"]), "code": totp_code(secret)},
        )
        assert recovered.status_code == 200

        events_response = await client.get(EVENTS_URL, headers=bearer(initial_access))
        events = [str(item["event"]) for item in as_dict(events_response)["items"]]
        assert "auth.mfa.replay_detected" in events
        assert "auth.mfa.success" in events
        assert "auth.mfa.challenge_issued" in events


async def test_mfa_login_rate_limited_by_ip(client: AsyncClient) -> None:
    for _ in range(10):
        response = await client.post(
            MFA_LOGIN_URL, json={"session_token": "sessao-inexistente", "code": "123456"}
        )
        assert response.status_code == 401
    denied = await client.post(
        MFA_LOGIN_URL, json={"session_token": "sessao-inexistente", "code": "123456"}
    )
    assert denied.status_code == 429
    assert error_code(denied) == "rate_limit_exceeded"
    assert int(denied.headers["Retry-After"]) > 0


async def test_mfa_login_validates_code_format(client: AsyncClient) -> None:
    response = await client.post(MFA_LOGIN_URL, json={"session_token": "qualquer", "code": "12345"})
    assert response.status_code == 422
    assert error_code(response) == "validation_error"

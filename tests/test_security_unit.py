import pytest

from app.core.exceptions import WeakPasswordError
from app.core.security import (
    hash_password,
    run_dummy_verification,
    validate_password_policy,
    verify_password,
)


def test_hash_and_verify_roundtrip() -> None:
    digest = hash_password("uma-senha-bem-longa")
    assert digest.startswith("$argon2id$")
    assert verify_password("uma-senha-bem-longa", digest)
    assert not verify_password("outra-senha-qualquer", digest)


def test_dummy_verification_runs_without_error() -> None:
    run_dummy_verification()


def test_policy_rejects_short_password() -> None:
    with pytest.raises(WeakPasswordError, match="mínimo"):
        validate_password_policy("curta", email="a@b.com", username="user_x")


def test_policy_rejects_long_password() -> None:
    with pytest.raises(WeakPasswordError, match="máximo"):
        validate_password_policy("x" * 129, email="a@b.com", username="user_x")


def test_policy_rejects_password_equal_to_email() -> None:
    with pytest.raises(WeakPasswordError, match="igual"):
        validate_password_policy(
            "Ada@Example.com", email="ada@example.com", username="ada_lovelace"
        )


def test_policy_rejects_password_equal_to_username() -> None:
    with pytest.raises(WeakPasswordError, match="igual"):
        validate_password_policy(
            "ada_lovelace_x", email="ada@example.com", username="ADA_LOVELACE_X"
        )


def test_policy_accepts_strong_password() -> None:
    validate_password_policy(
        "correct-horse-battery-staple", email="ada@example.com", username="ada_lovelace"
    )

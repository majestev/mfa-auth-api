import secrets

from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.exceptions import WeakPasswordError

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128

_password_hash = PasswordHash((Argon2Hasher(),))

_DUMMY_HASH = _password_hash.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return _password_hash.verify(password, password_hash)


def run_dummy_verification() -> None:
    _password_hash.verify("dummy-password-for-timing", _DUMMY_HASH)


def validate_password_policy(password: str, *, email: str, username: str) -> None:
    if len(password) < PASSWORD_MIN_LENGTH:
        msg = f"A senha deve ter no mínimo {PASSWORD_MIN_LENGTH} caracteres."
        raise WeakPasswordError(msg)
    if len(password) > PASSWORD_MAX_LENGTH:
        msg = f"A senha deve ter no máximo {PASSWORD_MAX_LENGTH} caracteres."
        raise WeakPasswordError(msg)
    if password.casefold() in (email.casefold(), username.casefold()):
        msg = "A senha não pode ser igual ao email ou ao username."
        raise WeakPasswordError(msg)

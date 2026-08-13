import pytest
from cryptography.fernet import Fernet

from app.core.crypto import InvalidToken, SecretCipher


def test_encrypt_decrypt_roundtrip() -> None:
    cipher = SecretCipher([Fernet.generate_key().decode()])
    ciphertext = cipher.encrypt("JBSWY3DPEHPK3PXP")
    assert ciphertext != "JBSWY3DPEHPK3PXP"
    assert cipher.decrypt(ciphertext) == "JBSWY3DPEHPK3PXP"


def test_multifernet_key_rotation_decrypts_old_ciphertext() -> None:
    old_key = Fernet.generate_key().decode()
    new_key = Fernet.generate_key().decode()
    old_cipher = SecretCipher([old_key])
    ciphertext = old_cipher.encrypt("segredo-antigo")

    rotated_cipher = SecretCipher([new_key, old_key])
    assert rotated_cipher.decrypt(ciphertext) == "segredo-antigo"

    new_ciphertext = rotated_cipher.encrypt("segredo-novo")
    assert SecretCipher([new_key]).decrypt(new_ciphertext) == "segredo-novo"


def test_decrypt_fails_without_matching_key() -> None:
    ciphertext = SecretCipher([Fernet.generate_key().decode()]).encrypt("dado")
    other_cipher = SecretCipher([Fernet.generate_key().decode()])
    with pytest.raises(InvalidToken):
        other_cipher.decrypt(ciphertext)


def test_empty_key_list_rejected() -> None:
    with pytest.raises(ValueError, match="menos uma chave"):
        SecretCipher([])


def test_invalid_key_material_rejected() -> None:
    with pytest.raises(ValueError):
        SecretCipher(["chave-invalida"])

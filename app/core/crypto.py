from cryptography.fernet import Fernet, InvalidToken, MultiFernet

__all__ = ["InvalidToken", "SecretCipher"]


class SecretCipher:
    def __init__(self, keys: list[str]) -> None:
        if not keys:
            msg = "Ao menos uma chave Fernet é necessária."
            raise ValueError(msg)
        self._fernet = MultiFernet([Fernet(key.encode("utf-8")) for key in keys])

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("utf-8")

    def decrypt(self, ciphertext: str) -> str:
        return self._fernet.decrypt(ciphertext.encode("utf-8")).decode("utf-8")

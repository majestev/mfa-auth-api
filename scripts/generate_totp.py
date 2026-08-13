import argparse
import hashlib
from typing import Any

import pyotp

_DIGESTS: dict[str, Any] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Gera o código TOTP atual a partir de um secret base32."
    )
    parser.add_argument("secret", help="Secret TOTP em base32 (retornado por /mfa/enable).")
    parser.add_argument("--algorithm", choices=sorted(_DIGESTS), default="SHA1")
    parser.add_argument("--digits", type=int, choices=[6, 8], default=6)
    parser.add_argument("--period", type=int, choices=[30, 60], default=30)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    totp = pyotp.TOTP(
        args.secret,
        digits=args.digits,
        digest=_DIGESTS[args.algorithm],
        interval=args.period,
    )
    print(totp.now())


if __name__ == "__main__":
    main()

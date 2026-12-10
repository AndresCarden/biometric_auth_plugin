#!/usr/bin/env python3

import base64
import binascii
import getpass
import subprocess
import tempfile
from pathlib import Path


def decode(value, minimum, maximum):
    if len(value) > 4 * ((maximum + 2) // 3):
        raise ValueError("Encoded input too large")

    data = base64.b64decode(value, validate=True)

    if not minimum <= len(data) <= maximum:
        raise ValueError("Invalid input length")

    if base64.b64encode(data).decode() != value:
        raise ValueError("Non-canonical Base64")

    return data


def verify(public_key, challenge, signature):
    key = decode(public_key, 91, 91)
    message = decode(challenge, 32, 512)
    sig = decode(signature, 8, 72)

    prefix = bytes.fromhex(
        "3059301306072a8648ce3d020106082a8648ce3d"
        "03010703420004"
    )

    if not key.startswith(prefix):
        raise ValueError("Expected P-256 SPKI public key")

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)

        (root / "public.der").write_bytes(key)
        (root / "challenge.bin").write_bytes(message)
        (root / "signature.der").write_bytes(sig)

        subprocess.run(
            [
                "openssl", "pkey",
                "-pubin",
                "-inform", "DER",
                "-in", str(root / "public.der"),
                "-pubout",
                "-out", str(root / "public.pem"),
            ],
            check=True,
            capture_output=True,
        )

        result = subprocess.run(
            [
                "openssl", "dgst", "-sha256",
                "-verify", str(root / "public.pem"),
                "-signature", str(root / "signature.der"),
                str(root / "challenge.bin"),
            ],
            capture_output=True,
            text=True,
        )

        return result.returncode == 0


def main():
    try:
        public_key = getpass.getpass("Public key Base64: ")
        challenge = getpass.getpass("Challenge Base64: ")
        signature = getpass.getpass("Signature Base64: ")

        valid = verify(public_key, challenge, signature)

        print("SIGNATURE:", "VALID" if valid else "INVALID")

        return 0 if valid else 1

    except (
        ValueError,
        binascii.Error,
        OSError,
        subprocess.SubprocessError,
    ):
        print("SIGNATURE: VERIFICATION FAILED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

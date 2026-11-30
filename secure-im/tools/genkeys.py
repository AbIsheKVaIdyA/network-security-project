"""Offline RSA key generation for Alice, Bob, Trudy and the server.

Run this before the protocol, not during a handshake. The cryptography
library draws the key material from the OS. Gap G14 allows that draw
inside key generation and inside RSA-PSS. Protocol nonces, exponents
and handles still come from common.rng.Rng.

Private keys are written as unencrypted PKCS#8 PEM. They are test keys.
The server registry in config/users.json lists public keys only. A client
loads its own private key from keys/<name-in-lowercase>_priv.pem.
"""

from __future__ import annotations

import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
KEYS = ROOT / "keys"

# Names match the design report. The server key is generated because the
# milestone asks for it. Section 3 does not require the server to sign.
NAMES = ("alice", "bob", "trudy", "server")


def write_pair(name: str) -> None:
    """Write keys/<name>_priv.pem and keys/<name>_pub.pem (2048-bit RSA)."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    (KEYS / f"{name}_priv.pem").write_bytes(priv_pem)
    (KEYS / f"{name}_pub.pem").write_bytes(pub_pem)


def main() -> int:
    KEYS.mkdir(parents=True, exist_ok=True)
    for name in NAMES:
        write_pair(name)
        print(f"wrote keys/{name}_priv.pem and keys/{name}_pub.pem")
    return 0


if __name__ == "__main__":
    sys.exit(main())

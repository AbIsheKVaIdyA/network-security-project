"""Signatures, Diffie-Hellman, KDF and the HMAC keystream (Section 4).

RSA-PSS is for signatures only. It never encrypts a secret.
Diffie-Hellman uses RFC 3526 group 14 and 256-bit exponents.
After setup, confidentiality is the HMAC keystream and integrity is a
separate HMAC tag under a different key.
"""

from __future__ import annotations

import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from common.codec import enc
from common.errors import ProtocolError
from config.dh_group14 import G, P

# RSA-PSS over SHA-256, salt length equal to the digest (Section 4).
# The PSS salt is drawn inside cryptography. Gap G14: that draw stays
# inside the allowed signature primitive. Protocol values come from Rng.
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def sign(priv: RSAPrivateKey, transcript: bytes) -> bytes:
    """RSA-PSS signature over an already-canonical transcript.

    The caller builds the transcript (label, names, nonces, DH values)
    so this key signs a fixed layout, never arbitrary text (Section 6).
    """
    return priv.sign(transcript, PSS, hashes.SHA256())


def verify(pub: RSAPublicKey, sig: bytes, transcript: bytes) -> bool:
    """True only when sig is pub's PSS signature over transcript.

    A wrong key, a flipped bit, or a signature over a different challenge
    returns False. Login failure stays a boolean so the server can close
    without an error oracle (Section 6).
    """
    try:
        pub.verify(sig, transcript, PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def dh_keypair(rng) -> tuple[int, int]:
    """Return (x, g^x mod p). The exponent comes from the HMAC-wrapped RNG."""
    x = rng.dh_exponent()
    return x, pow(G, x, P)


def dh_check(y: int) -> None:
    """Reject y unless 1 < y < p-1 (Section 4).

    0, 1 and p-1 make the shared secret trivial and can leak the low bit
    of the exponent. y >= p is not an element of the group.
    """
    if not (1 < y < P - 1):
        raise ProtocolError("bad DH value")


def dh_shared(y: int, x: int) -> bytes:
    """Shared secret g^(x*y) mod p, as exactly 256 big-endian bytes.

    y is checked before the exponentiation. Fixed width means a small
    secret is still the same length inside every KDF input.
    """
    dh_check(y)
    return pow(y, x, P).to_bytes(256, "big")


def int256(v: int) -> bytes:
    """Encode a group element as exactly 256 bytes, big-endian.

    Transcripts and KDF inputs use this for every DH value so both sides
    sign and hash the same bytes. Leading zeros are kept on purpose.
    """
    if v < 0 or v.bit_length() > 2048:
        raise ProtocolError("DH integer does not fit in 256 bytes")
    return v.to_bytes(256, "big")


def kdf(key: bytes, label: str, *parts: bytes) -> bytes:
    """One HMAC-SHA256 output: HMAC(key, enc(label, *parts)).

    Distinct labels (enc-A2B, mac-A2B, migrate, ...) keep one purpose's
    key from being usable for another (Section 4).
    """
    return hmac.new(key, enc(label.encode(), *parts), hashlib.sha256).digest()


def keystream(k_enc: bytes, seq: int, n: int) -> bytes:
    """n bytes of HMAC keystream for sequence number seq (Section 4).

    Block i = HMAC(K_enc, Seq || i). The plaintext is XORed with this.
    The triple (K_enc, Seq, i) changes for every block, so the keystream
    is never reused. A separate K_enc per direction stops a reflected
    frame from decrypting under the sender's own key.

    # DESIGN CHOICE: the width of block counter i is unspecified. It is
    # 4 bytes, big-endian, as suggested in BUILD_GUIDE. Seq is 8 bytes.
    """
    if n < 0:
        raise ValueError("n must be non-negative")
    if seq < 0 or seq >= 2**64:
        raise ValueError("seq must fit in 64 bits")
    out = bytearray()
    i = 0
    seq_b = seq.to_bytes(8, "big")
    while len(out) < n:
        out += hmac.new(k_enc, seq_b + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def tag_ok(expected: bytes, got: bytes) -> bool:
    """Compare two tags in constant time. Callers must use this, never ==."""
    return hmac.compare_digest(expected, got)

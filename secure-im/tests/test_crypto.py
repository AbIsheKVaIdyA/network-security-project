"""M0 checks for signatures, the DH range check, the KDF and the keystream."""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from common.crypto import (
    ProtocolError,
    dh_check,
    dh_keypair,
    dh_shared,
    enc,
    int256,
    kdf,
    keystream,
    sign,
    tag_ok,
    verify,
)
from common.rng import Rng
from config.dh_group14 import G, P, P_HEX

# SHA-256 of the 512 hex digits in RFC 3526 section 3 (group 14).
_RFC3526_GROUP14_SHA256 = "dcd8538e629d7b8bc0dabdcda6744e0542bfb801d50305b2f6acf823b3d4e7ba"


@pytest.fixture(scope="module")
def rsa_key():
    """One 2048-bit key for the signature tests. Generation is offline work."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_group14_is_the_rfc_prime():
    assert G == 2
    assert P.bit_length() == 2048
    assert P == int(P_HEX, 16)
    # The RFC prime begins and ends with 64 one-bits.
    assert P >> (2048 - 64) == (1 << 64) - 1
    assert P % (1 << 64) == (1 << 64) - 1
    assert hashlib.sha256(P_HEX.encode()).hexdigest() == _RFC3526_GROUP14_SHA256


def test_sign_verify_round_trip(rsa_key):
    transcript = enc(b"CS-AUTH", b"Alice", b"SERVER", b"\x01" * 16)
    signature = sign(rsa_key, transcript)
    assert verify(rsa_key.public_key(), signature, transcript)


def test_verify_rejects_one_bit_flip_in_transcript(rsa_key):
    transcript = enc(b"CS-AUTH", b"Alice", b"\x00" * 32)
    signature = sign(rsa_key, transcript)
    flipped = bytearray(transcript)
    flipped[0] ^= 0x01
    assert verify(rsa_key.public_key(), signature, bytes(flipped)) is False


def test_verify_rejects_one_bit_flip_in_signature(rsa_key):
    transcript = b"transcript-bytes"
    signature = bytearray(sign(rsa_key, transcript))
    signature[10] ^= 0x01
    assert verify(rsa_key.public_key(), bytes(signature), transcript) is False


def test_verify_rejects_wrong_key(rsa_key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    transcript = b"Alice-login"
    signature = sign(rsa_key, transcript)
    assert verify(other.public_key(), signature, transcript) is False


def test_dh_shared_matches_on_both_sides():
    rng = Rng()
    x, gx = dh_keypair(rng)
    y, gy = dh_keypair(rng)
    dh_check(gx)
    dh_check(gy)
    assert dh_shared(gy, x) == dh_shared(gx, y)
    assert len(dh_shared(gy, x)) == 256
    # The public values are the integers both sides will encode with int256.
    assert int256(gx) == gx.to_bytes(256, "big")
    assert pow(gy, x, P) == int.from_bytes(dh_shared(gy, x), "big")


@pytest.mark.parametrize("bad", [0, 1, "p-1", "p", "p+5", -1, 2**4096])
def test_dh_check_rejects_out_of_range(bad):
    if bad == "p-1":
        value = P - 1
    elif bad == "p":
        value = P
    elif bad == "p+5":
        value = P + 5
    else:
        value = bad
    with pytest.raises(ProtocolError, match="bad DH value"):
        dh_check(value)
    x, _gx = dh_keypair(Rng())
    with pytest.raises(ProtocolError, match="bad DH value"):
        dh_shared(value, x)


def test_dh_check_accepts_a_real_public_value():
    _x, gx = dh_keypair(Rng())
    dh_check(gx)
    dh_check(2)


def test_kdf_labels_do_not_collide():
    master = b"\x11" * 32
    enc_a = kdf(master, "enc-A2B")
    mac_a = kdf(master, "mac-A2B")
    enc_b = kdf(master, "enc-B2A")
    migrate = kdf(master, "migrate")
    assert len(enc_a) == 32
    assert len({enc_a, mac_a, enc_b, migrate}) == 4
    # Extra transcript fields change the output, which is what binds S1 and names.
    assert kdf(master, "P2P-MASTER", b"s1", b"Alice") != kdf(master, "P2P-MASTER", b"s1", b"Bob")


def test_keystream_is_hmac_counter_mode():
    key = b"\x22" * 32
    seq = 7
    first = hmac.new(key, seq.to_bytes(8, "big") + (0).to_bytes(4, "big"), hashlib.sha256).digest()
    second = hmac.new(key, seq.to_bytes(8, "big") + (1).to_bytes(4, "big"), hashlib.sha256).digest()
    assert keystream(key, seq, 32) == first
    assert keystream(key, seq, 64) == first + second
    # A short last block is truncated, so frames need not be a multiple of 32.
    assert keystream(key, seq, 40) == (first + second)[:40]
    assert keystream(key, seq, 32) != keystream(key, seq + 1, 32)
    assert keystream(key, seq, 0) == b""


def test_tag_ok_uses_constant_time_compare():
    tag = b"\xab" * 32
    assert tag_ok(tag, b"\xab" * 32) is True
    flipped = bytearray(tag)
    flipped[-1] ^= 0x01
    assert tag_ok(tag, bytes(flipped)) is False


def test_rng_lengths_and_exponent_range():
    rng = Rng()
    assert len(rng.nonce()) == 16
    assert len(rng.handle()) == 8
    assert len(rng.bytes32()) == 32
    exponent = rng.dh_exponent()
    assert 2 <= exponent < 2**256
    assert 0 <= rng.pick_index(8, b"planned") < 8
    drawn = {rng.bytes32() for _ in range(32)}
    assert len(drawn) == 32


def test_no_protocol_file_imports_random():
    """Section 4: raw random is confined to common/rng.py."""
    root = Path(__file__).resolve().parents[1]
    offenders = []
    for path in root.rglob("*.py"):
        if path.name == "rng.py" or "tests" in path.parts or ".venv" in path.parts:
            continue
        text = path.read_text()
        if "import random" in text or "random." in text:
            offenders.append(str(path.relative_to(root)))
    assert offenders == []

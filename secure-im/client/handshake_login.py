"""Client login, and the one transcript both sides must share (Section 6).

HELLO, CHALLENGE and AUTH are cleartext. They have no type byte: each
side knows which message comes next. Fin_S is the first protected frame
on the server channel (S2C, sequence 1).

The server imports login_transcript and derive_login_keys from here so
the signed bytes and the KDF labels cannot drift between the two programs.
"""

from __future__ import annotations

import argparse
import hashlib
import socket
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from common.codec import MsgType, dec, enc
from common.crypto import dh_keypair, dh_shared, int256, kdf, sign, tag_ok
from common.errors import ProtocolError
from common.record import C2S, S2C, DirKeys, RecordLayer
from common.rng import Rng
from common.timers import HANDSHAKE_TIMEOUT_S, SERVER_PORT
from common.transport import PeerClosed, recv_msg, send_msg

# The transcript names the server as this fixed string (Section 6). It is
# not a user, and it is not looked up from the source address.
SERVER_NAME = b"SERVER"

NONCE_LEN = 16
HANDLE_LEN = 8
DH_LEN = 256
FIN_LEN = 32


class LoginFailed(Exception):
    """The server closed the login. The wire carries no reason, so there is no oracle."""


@dataclass
class ServerChannel:
    """A logged-in client. record speaks C2S and accepts S2C."""

    name: str
    sock: socket.socket
    record: RecordLayer
    chan_id: bytes


@dataclass
class LoginKeys:
    """The four channel keys and the two finish values. Exponents are not kept."""

    fin_c: bytes
    fin_s: bytes
    client_record: RecordLayer
    server_record: RecordLayer


def login_transcript(
    name: bytes,
    chan_id: bytes,
    n_c: bytes,
    n_s: bytes,
    ga: int,
    gs: int,
) -> bytes:
    """T = CS-AUTH, name, SERVER, ChanID, N_C, N_S, g^a, g^s.

    The label and the fixed field order mean this key never signs arbitrary
    text. ChanID, N_S and g^s are inside T, so a recorded AUTH does not
    verify against the next challenge (Section 6).
    """
    return enc(
        b"CS-AUTH",
        name,
        SERVER_NAME,
        chan_id,
        n_c,
        n_s,
        int256(ga),
        int256(gs),
    )


def derive_login_keys(
    shared: bytes,
    chan_id: bytes,
    n_c: bytes,
    n_s: bytes,
    ga: int,
    gs: int,
    transcript: bytes,
) -> LoginKeys:
    """Four channel keys plus Fin_C and Fin_S.

    # DESIGN CHOICE: G2. The report says distinct labels and does not name
    # them. These are the BUILD_GUIDE labels. Finish values bind SHA-256(T)
    # so a signature over a different transcript cannot be paired with these keys.
    """
    master = kdf(shared, "CS-MASTER", chan_id, n_c, n_s, int256(ga), int256(gs))
    enc_c2s = kdf(master, "enc-C2S")
    mac_c2s = kdf(master, "mac-C2S")
    enc_s2c = kdf(master, "enc-S2C")
    mac_s2c = kdf(master, "mac-S2C")
    digest = hashlib.sha256(transcript).digest()
    fin_c = kdf(master, "fin-C", digest)
    fin_s = kdf(master, "fin-S", digest)
    c2s = DirKeys(enc_c2s, mac_c2s)
    s2c = DirKeys(enc_s2c, mac_s2c)
    return LoginKeys(
        fin_c=fin_c,
        fin_s=fin_s,
        client_record=RecordLayer(chan_id, C2S, S2C, c2s, s2c),
        server_record=RecordLayer(chan_id, S2C, C2S, s2c, c2s),
    )


def _fields(payload: bytes, count: int) -> tuple[bytes, ...]:
    fields = dec(payload)
    if len(fields) != count:
        raise ProtocolError("unexpected field count")
    return fields


def _as_dh(raw: bytes) -> int:
    if len(raw) != DH_LEN:
        raise ProtocolError("DH value must be 256 bytes")
    return int.from_bytes(raw, "big")


def login_on_socket(
    sock: socket.socket,
    name: str,
    private_key: RSAPrivateKey,
    rng: Rng,
    timeout: float = HANDSHAKE_TIMEOUT_S,
) -> ServerChannel:
    """Run HELLO, CHALLENGE, AUTH and check Fin_S on an open socket.

    On any failure the caller closes the socket. This function does not
    send an error string.
    """
    name_b = name.encode("utf-8")
    # a is the client's ephemeral exponent. It is deleted after the shared
    # secret is derived. Python cannot wipe the bytes, which we accept (G14).
    exponent, ga = dh_keypair(rng)
    n_c = rng.nonce()
    try:
        send_msg(sock, enc(name_b, n_c, int256(ga)), timeout)
        chan_id, n_s, gs_raw = _fields(recv_msg(sock, timeout), 3)
        if len(chan_id) != HANDLE_LEN or len(n_s) != NONCE_LEN:
            raise ProtocolError("bad challenge lengths")
        gs = _as_dh(gs_raw)
        transcript = login_transcript(name_b, chan_id, n_c, n_s, ga, gs)
        shared = dh_shared(gs, exponent)
        keys = derive_login_keys(shared, chan_id, n_c, n_s, ga, gs, transcript)
        del exponent, shared
        signature = sign(private_key, transcript)
        send_msg(sock, enc(signature, keys.fin_c), timeout)
        msg_type, body = _open_fin(keys.client_record, recv_msg(sock, timeout), keys.fin_s)
    except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
        raise LoginFailed("closed") from exc
    if msg_type != MsgType.FIN_S:
        raise LoginFailed("closed")
    return ServerChannel(name, sock, keys.client_record, chan_id)


def _open_fin(record: RecordLayer, frame: bytes, fin_s: bytes) -> tuple[int, bytes]:
    opened = record.open(frame)
    # A bad tag, a replay, or the wrong direction is a failed login.
    # compare_digest checks Fin_S; a plain == would leak the value through timing.
    if opened is None or not tag_ok(fin_s, opened[1]):
        raise ProtocolError("bad fin-s")
    return opened


def login(
    host: str,
    port: int,
    name: str,
    private_key: RSAPrivateKey,
    rng: Rng,
    timeout: float = HANDSHAKE_TIMEOUT_S,
) -> ServerChannel:
    """Open TCP to the server and log in. The socket is closed if login fails."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        return login_on_socket(sock, name, private_key, rng, timeout)
    except Exception:
        sock.close()
        raise


def _main() -> int:
    parser = argparse.ArgumentParser(description="Log in to the secure-im server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--name", default="Alice")
    parser.add_argument("--key", default="")
    args = parser.parse_args()
    key_path = Path(args.key) if args.key else Path("keys") / f"{args.name.lower()}_priv.pem"
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, RSAPrivateKey):
        raise SystemExit("private key is not RSA")
    channel = login(args.host, args.port, args.name, private_key, Rng())
    print(f"logged in as {channel.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())

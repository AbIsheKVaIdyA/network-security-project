"""Replay a recorded login exchange against this project's loopback server."""

from __future__ import annotations

import argparse
import socket
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from client.handshake_login import derive_login_keys, login_transcript
from common.codec import MsgType, dec, enc
from common.crypto import dh_keypair, dh_shared, int256, sign, tag_ok
from common.errors import ProtocolError
from common.rng import Rng
from common.timers import HANDSHAKE_TIMEOUT_S, SERVER_PORT
from common.transport import PeerClosed, recv_msg, send_msg

LOCAL = "127.0.0.1"


def _record_login(name: str, private_key: RSAPrivateKey) -> tuple[socket.socket, bytes, bytes, bytes]:
    """Make one valid login and retain only the public wire messages for replay."""
    rng = Rng()
    name_bytes = name.encode("utf-8")
    exponent, ga = dh_keypair(rng)
    n_c = rng.nonce()
    hello = enc(name_bytes, n_c, int256(ga))
    sock = socket.create_connection((LOCAL, SERVER_PORT), timeout=HANDSHAKE_TIMEOUT_S)
    completed = False
    try:
        send_msg(sock, hello, HANDSHAKE_TIMEOUT_S)
        challenge = recv_msg(sock, HANDSHAKE_TIMEOUT_S)
        chan_id, n_s, gs_raw = dec(challenge)
        gs = int.from_bytes(gs_raw, "big")
        transcript = login_transcript(name_bytes, chan_id, n_c, n_s, ga, gs)
        keys = derive_login_keys(
            dh_shared(gs, exponent), chan_id, n_c, n_s, ga, gs, transcript
        )
        auth = enc(sign(private_key, transcript), keys.fin_c)
        send_msg(sock, auth, HANDSHAKE_TIMEOUT_S)
        opened = keys.client_record.open(recv_msg(sock, HANDSHAKE_TIMEOUT_S))
        if opened is None or opened[0] != MsgType.FIN_S or not tag_ok(keys.fin_s, opened[1]):
            raise RuntimeError("local server did not complete the first login")
        completed = True
        return sock, hello, auth, challenge
    finally:
        del exponent
        if not completed:
            sock.close()


def replay_login(name: str, private_key: RSAPrivateKey) -> None:
    first, hello, auth, old_challenge = _record_login(name, private_key)
    first.close()
    time.sleep(0.1)

    replay = socket.create_connection((LOCAL, SERVER_PORT), timeout=HANDSHAKE_TIMEOUT_S)
    try:
        send_msg(replay, hello, HANDSHAKE_TIMEOUT_S)
        challenge = recv_msg(replay, HANDSHAKE_TIMEOUT_S)
        if challenge == old_challenge:
            raise RuntimeError("server reused the captured challenge")
        send_msg(replay, auth, HANDSHAKE_TIMEOUT_S)
        try:
            recv_msg(replay, HANDSHAKE_TIMEOUT_S)
        except (PeerClosed, ProtocolError, OSError):
            print("replayed AUTH rejected after a fresh challenge")
            return
        raise RuntimeError("server accepted the captured AUTH")
    finally:
        replay.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Demonstrate login replay rejection against 127.0.0.1:5000"
    )
    parser.add_argument("--name", choices=("Alice", "Bob", "Trudy"), default="Alice")
    parser.add_argument("--key", type=Path)
    args = parser.parse_args(argv)
    key_path = args.key or Path("keys") / f"{args.name.lower()}_priv.pem"
    private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, RSAPrivateKey):
        raise SystemExit("private key is not RSA")
    replay_login(args.name, private_key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

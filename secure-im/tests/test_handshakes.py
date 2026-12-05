"""M2: a good login, a wrong key, a replayed AUTH, and a second login."""

from __future__ import annotations

import logging
import socket
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client.handshake_login import (
    LoginFailed,
    derive_login_keys,
    login,
    login_transcript,
)
from common.codec import MsgType, dec, enc
from common.crypto import dh_check, dh_keypair, dh_shared, int256, sign
from common.errors import ProtocolError
from common.rng import Rng
from common.timers import MAX_FRAME
from common.transport import PeerClosed, recv_msg, send_msg
from server.server_app import ServerApp, load_registry
from server.session_broker import SessionBroker, UserState


def _wait_state(broker, name: str, state: UserState, timeout: float = 2.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if broker.state_of(name) == state:
            return
        time.sleep(0.01)
    raise AssertionError(f"{name} is {broker.state_of(name)}, expected {state}")


@pytest.fixture(scope="module")
def identities():
    def make():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    return {"Alice": make(), "Bob": make(), "Trudy": make()}


@pytest.fixture
def server(identities):
    registry = {name: identities[name].public_key() for name in ("Alice", "Bob")}
    app = ServerApp(registry, Rng(), host="127.0.0.1", port=0)
    app.start()
    yield app
    app.stop()


def test_transport_round_trip_and_rejects_a_huge_length():
    left, right = socket.socketpair()
    try:
        send_msg(left, b"hello", timeout=1)
        assert recv_msg(right, 1) == b"hello"
        left.sendall((MAX_FRAME + 1).to_bytes(4, "big"))
        with pytest.raises(ProtocolError, match="bad frame length"):
            recv_msg(right, 1)
    finally:
        left.close()
        right.close()


def test_both_sides_derive_the_same_channel(identities):
    rng = Rng()
    exponent_a, ga = dh_keypair(rng)
    exponent_s, gs = dh_keypair(rng)
    dh_check(ga)
    dh_check(gs)
    chan_id = rng.handle()
    n_c, n_s = rng.nonce(), rng.nonce()
    transcript = login_transcript(b"Alice", chan_id, n_c, n_s, ga, gs)
    client = derive_login_keys(dh_shared(gs, exponent_a), chan_id, n_c, n_s, ga, gs, transcript)
    server_keys = derive_login_keys(dh_shared(ga, exponent_s), chan_id, n_c, n_s, ga, gs, transcript)
    assert client.fin_c == server_keys.fin_c
    assert client.fin_s == server_keys.fin_s
    frame = server_keys.server_record.seal(MsgType.FIN_S, server_keys.fin_s)
    assert client.client_record.open(frame) == (MsgType.FIN_S, client.fin_s)


def test_login_then_protected_frame(server, identities, caplog):
    caplog.set_level(logging.INFO, logger="secureim.server")
    channel = login("127.0.0.1", server.port, "Alice", identities["Alice"], Rng())
    try:
        assert server.broker.state_of("Alice") == UserState.READY
        assert "AUTH ok: Alice" in caplog.text
        conn = server.broker.connection("Alice")
        send_msg(conn.sock, conn.record.seal(MsgType.USER_LIST, b"Bob"), timeout=2)
        opened = channel.record.open(recv_msg(channel.sock, 2))
        assert opened == (MsgType.USER_LIST, b"Bob")
        send_msg(channel.sock, channel.record.seal(MsgType.LIST, b""), timeout=2)
        listed = channel.record.open(recv_msg(channel.sock, 2))
        # Bob is not logged in, so the ready list is empty. LIST is handled.
        assert listed == (MsgType.USER_LIST, b"")
        assert "LIST: Alice sees (none)" in caplog.text
    finally:
        channel.sock.close()


def test_wrong_key_is_rejected_and_alice_stays_offline(server, identities, caplog):
    caplog.set_level(logging.INFO, logger="secureim.server")
    with pytest.raises(LoginFailed):
        login("127.0.0.1", server.port, "Alice", identities["Trudy"], Rng())
    assert server.broker.state_of("Alice") == UserState.OFFLINE
    assert "AUTH fail: bad signature for Alice" in caplog.text
    # The failure is a closed socket, not an error string the client could parse.
    assert "AUTH ok: Alice" not in caplog.text


def test_replayed_login_is_rejected(server, identities, caplog):
    caplog.set_level(logging.INFO, logger="secureim.server")
    rng = Rng()
    sock = socket.create_connection(("127.0.0.1", server.port), timeout=2)
    exponent, ga = dh_keypair(rng)
    n_c = rng.nonce()
    hello = enc(b"Alice", n_c, int256(ga))
    send_msg(sock, hello, timeout=2)
    challenge = recv_msg(sock, 2)
    chan_id, n_s, gs_raw = dec(challenge)
    gs = int.from_bytes(gs_raw, "big")
    transcript = login_transcript(b"Alice", chan_id, n_c, n_s, ga, gs)
    shared = dh_shared(gs, exponent)
    keys = derive_login_keys(shared, chan_id, n_c, n_s, ga, gs, transcript)
    auth = enc(sign(identities["Alice"], transcript), keys.fin_c)
    send_msg(sock, auth, timeout=2)
    assert keys.client_record.open(recv_msg(sock, 2))[0] == MsgType.FIN_S
    assert server.broker.state_of("Alice") == UserState.READY

    replay = socket.create_connection(("127.0.0.1", server.port), timeout=2)
    try:
        send_msg(replay, hello, timeout=2)
        fresh = recv_msg(replay, 2)
        # The server picked a new ChanID, nonce and g^s. The old signature
        # covers the previous ones, so it must not verify.
        assert fresh != challenge
        assert dec(fresh)[1] != n_s
        with pytest.raises((PeerClosed, ProtocolError, OSError)):
            send_msg(replay, auth, timeout=2)
            recv_msg(replay, 2)
        assert "AUTH fail: bad signature for Alice" in caplog.text
        # The recorded AUTH did not replace the live session.
        assert server.broker.state_of("Alice") == UserState.READY
    finally:
        replay.close()
        sock.close()


def test_replay_login_demo_script_uses_only_the_local_server(server, identities, monkeypatch, capsys):
    from attack import replay_login

    monkeypatch.setattr(replay_login, "SERVER_PORT", server.port)
    replay_login.replay_login("Alice", identities["Alice"])
    assert "replayed AUTH rejected after a fresh challenge" in capsys.readouterr().out


def test_duplicate_login_keeps_the_first_session(server, identities, caplog):
    caplog.set_level(logging.INFO, logger="secureim.server")
    first = login("127.0.0.1", server.port, "Alice", identities["Alice"], Rng())
    try:
        with pytest.raises(LoginFailed):
            login("127.0.0.1", server.port, "Alice", identities["Alice"], Rng())
        assert "AUTH fail: duplicate login for Alice" in caplog.text
        assert server.broker.state_of("Alice") == UserState.READY
        conn = server.broker.connection("Alice")
        send_msg(conn.sock, conn.record.seal(MsgType.USER_LIST, b"still"), timeout=2)
        assert first.record.open(recv_msg(first.sock, 2)) == (MsgType.USER_LIST, b"still")
    finally:
        first.sock.close()
    _wait_state(server.broker, "Alice", UserState.OFFLINE)
    again = login("127.0.0.1", server.port, "Alice", identities["Alice"], Rng())
    try:
        assert server.broker.state_of("Alice") == UserState.READY
    finally:
        again.sock.close()


def test_bad_dh_value_is_rejected(server, caplog):
    caplog.set_level(logging.INFO, logger="secureim.server")
    sock = socket.create_connection(("127.0.0.1", server.port), timeout=2)
    try:
        send_msg(sock, enc(b"Alice", b"\x02" * 16, int256(1)), timeout=2)
        with pytest.raises((PeerClosed, ProtocolError, OSError)):
            recv_msg(sock, 2)
    finally:
        sock.close()
    assert "DROP hello: bad DH value" in caplog.text
    assert server.broker.state_of("Alice") == UserState.OFFLINE


def test_two_users_can_be_ready(server, identities):
    alice = login("127.0.0.1", server.port, "Alice", identities["Alice"], Rng())
    bob = login("127.0.0.1", server.port, "Bob", identities["Bob"], Rng())
    try:
        assert server.broker.state_of("Alice") == UserState.READY
        assert server.broker.state_of("Bob") == UserState.READY
    finally:
        alice.sock.close()
        bob.sock.close()


def test_broker_rejects_a_second_login_without_a_socket():
    broker = SessionBroker(Rng(), ["Alice"])
    assert broker.login("Alice", object()) is True
    assert broker.state_of("Alice") == UserState.READY
    assert broker.login("Alice", object()) is False
    assert broker.state_of("Alice") == UserState.READY
    broker.disconnect("Alice")
    assert broker.state_of("Alice") == UserState.OFFLINE
    assert broker.login("Alice", object()) is True


def test_config_registry_loads_public_keys_only():
    from pathlib import Path

    registry = load_registry(Path("config/users.json"))
    assert list(registry) == ["Alice", "Bob", "Trudy"]

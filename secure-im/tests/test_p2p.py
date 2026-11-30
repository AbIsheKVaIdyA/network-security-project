"""M4: peer handshake M1–M6, chat in both directions, and /end."""

from __future__ import annotations

import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client.handshake_login import login
from client.handshake_p2p import (
    HandshakeRejected,
    S1Phase,
    S1Ticket,
    build_m1,
    initiator_handshake,
    open_listener,
    responder_handshake,
    screen_m1,
)
from common.codec import MsgType, dec, enc
from common.crypto import dh_keypair, int256
from common.messages import (
    body_accept,
    body_chat_req,
    body_session_end,
    parse_chat_ok,
    parse_notify,
    parse_session_end,
)
from common.rng import Rng
from common.transport import recv_msg, send_msg
from config.dh_group14 import P
from server.server_app import ServerApp
from server.session_broker import UserState


POOL = [("127.0.0.1", 9)]


def _wait_state(broker, name: str, state: UserState, timeout: float = 3.0) -> None:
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

    return {name: make() for name in ("Alice", "Bob", "Trudy", "Carol")}


def _flip(payload: bytes, field: int) -> bytes:
    fields = list(dec(payload))
    raw = bytearray(fields[field])
    raw[-1] ^= 0x01
    fields[field] = bytes(raw)
    return enc(*fields)


def _handshake(identities, s1: bytes | None = None, rng: Rng | None = None):
    """Run both sides on a socket pair. Bob listens to the bytes Alice sends."""
    rng = rng or Rng()
    s1 = s1 or rng.nonce()
    ticket = S1Ticket(s1, "Alice", "Bob")
    left, right = socket.socketpair()
    holder: dict = {}

    def bob() -> None:
        try:
            holder["bob"] = responder_handshake(
                right,
                ticket,
                identities["Bob"],
                identities["Alice"].public_key(),
                POOL,
                rng,
            )
        except Exception as exc:  # noqa: BLE001 - the test asserts the exact failure
            holder["err"] = exc

    thread = threading.Thread(target=bob)
    thread.start()
    try:
        alice = initiator_handshake(
            left,
            s1,
            "Alice",
            "Bob",
            identities["Alice"],
            identities["Bob"].public_key(),
            POOL,
            rng,
        )
    except Exception:
        thread.join(timeout=3)
        left.close()
        right.close()
        raise
    thread.join(timeout=3)
    holder["alice"] = alice
    holder["left"] = left
    holder["right"] = right
    holder["ticket"] = ticket
    holder["thread"] = thread
    return holder


def test_both_directions_and_end_drop_later_frames(identities):
    pair = _handshake(identities)
    alice, bob = pair["alice"], pair["bob"]
    left, right = pair["left"], pair["right"]
    try:
        assert alice.peer_endpoints == POOL
        assert bob.peer_endpoints == POOL
        assert alice.record.send_keys.enc != bob.record.send_keys.enc
        hello = alice.seal(MsgType.MSG, b"hello bob")
        send_msg(left, hello, timeout=2)
        opened = bob.open_frame(recv_msg(right, 2))
        assert opened == (MsgType.MSG, b"hello bob")
        send_msg(right, bob.seal(MsgType.MSG, b"hello alice"), timeout=2)
        assert alice.open_frame(recv_msg(left, 2)) == (MsgType.MSG, b"hello alice")
        send_msg(left, alice.seal(MsgType.END, b""), timeout=2)
        assert bob.open_frame(recv_msg(right, 2))[0] == MsgType.END
        send_msg(right, bob.seal(MsgType.END_ACK, b""), timeout=2)
        assert alice.open_frame(recv_msg(left, 2))[0] == MsgType.END_ACK
        alice.erase()
        bob.erase()
        assert alice.open_frame(hello) is None
        assert bob.open_frame(hello) is None
        assert alice.state == "ENDED"
        assert bob.state == "ENDED"
    finally:
        left.close()
        right.close()


def test_two_pairs_do_not_open_each_others_frames(identities):
    one = _handshake(identities)
    two = _handshake(identities)
    try:
        frame = one["alice"].seal(MsgType.MSG, b"only for bob")
        before = two["bob"].record.recv_seq
        assert two["bob"].open_frame(frame) is None
        assert two["bob"].record.recv_seq == before
        assert one["bob"].open_frame(frame) == (MsgType.MSG, b"only for bob")
    finally:
        for pair in (one, two):
            pair["left"].close()
            pair["right"].close()


def test_m1_rejects_are_cheap(identities):
    rng = Rng()
    s1 = rng.nonce()
    _x, gx = dh_keypair(rng)
    n_a = rng.nonce()
    good = build_m1(s1, gx, n_a)
    ticket = S1Ticket(s1, "Alice", "Bob")

    with pytest.raises(HandshakeRejected, match="bad MAC1") as flipped:
        screen_m1(ticket, _flip(good, 1))
    assert ticket.expensive == 0
    assert flipped.value.reason == "DROP M1: bad MAC1"

    with pytest.raises(HandshakeRejected, match="bad handle"):
        screen_m1(ticket, _flip(good, 0))
    with pytest.raises(HandshakeRejected, match="bad MAC1"):
        screen_m1(ticket, _flip(good, 3))
    assert ticket.expensive == 0
    assert ticket.phase == S1Phase.EXPECTED

    ticket.deadline = time.monotonic() - 1
    with pytest.raises(HandshakeRejected, match="S1 expired"):
        screen_m1(ticket, good)
    ticket.deadline = time.monotonic() + 30
    ticket.phase = S1Phase.USED
    with pytest.raises(HandshakeRejected, match="S1 used"):
        screen_m1(ticket, good)
    ticket.phase = S1Phase.IN_PROGRESS
    with pytest.raises(HandshakeRejected, match="S1 in progress"):
        screen_m1(ticket, good)
    assert ticket.expensive == 0

    fresh = S1Ticket(s1, "Alice", "Bob")
    with pytest.raises(HandshakeRejected, match="bad DH value"):
        screen_m1(fresh, build_m1(s1, 1, n_a))
    with pytest.raises(HandshakeRejected, match="bad DH value"):
        screen_m1(fresh, build_m1(s1, P - 1, n_a))
    assert fresh.expensive == 0
    assert fresh.phase == S1Phase.EXPECTED


def test_m2_bad_dh_does_not_verify(identities, monkeypatch):
    seen = {"verify": 0, "shared": 0}
    real_verify = __import__("client.handshake_p2p", fromlist=["verify"]).verify

    def count_verify(*args, **kwargs):
        seen["verify"] += 1
        return real_verify(*args, **kwargs)

    def count_shared(*_args, **_kwargs):
        seen["shared"] += 1
        raise AssertionError("dh_shared ran")

    monkeypatch.setattr("client.handshake_p2p.verify", count_verify)
    monkeypatch.setattr("client.handshake_p2p.dh_shared", count_shared)
    rng = Rng()
    s1 = rng.nonce()
    left, right = socket.socketpair()
    holder: dict = {}

    def alice() -> None:
        try:
            initiator_handshake(
                left, s1, "Alice", "Bob", identities["Alice"], identities["Bob"].public_key(), POOL, rng
            )
        except HandshakeRejected as exc:
            holder["err"] = exc

    thread = threading.Thread(target=alice)
    thread.start()
    try:
        recv_msg(right, 2)
        send_msg(right, enc(int256(1), rng.nonce(), b"\x00" * 256), timeout=2)
        thread.join(timeout=3)
        assert holder["err"].reason == "DROP M2: bad DH value"
        assert seen == {"verify": 0, "shared": 0}
    finally:
        left.close()
        right.close()


def test_m2_bad_signature_stops_before_the_shared_secret(identities, monkeypatch):
    seen = {"shared": 0}

    def count_shared(*_args, **_kwargs):
        seen["shared"] += 1
        raise AssertionError("dh_shared ran")

    monkeypatch.setattr("client.handshake_p2p.dh_shared", count_shared)
    rng = Rng()
    s1 = rng.nonce()
    _y, gy = dh_keypair(rng)
    left, right = socket.socketpair()
    holder: dict = {}

    def alice() -> None:
        try:
            initiator_handshake(
                left, s1, "Alice", "Bob", identities["Alice"], identities["Bob"].public_key(), POOL, rng
            )
        except HandshakeRejected as exc:
            holder["err"] = exc

    thread = threading.Thread(target=alice)
    thread.start()
    try:
        recv_msg(right, 2)
        send_msg(right, enc(int256(gy), rng.nonce(), b"\x00" * 256), timeout=2)
        thread.join(timeout=3)
        assert holder["err"].reason == "DROP M2: bad signature"
        assert seen["shared"] == 0
    finally:
        left.close()
        right.close()


def test_bad_m3_does_not_consume_s1_and_a_replay_is_cheap(identities):
    rng = Rng()
    s1 = rng.nonce()
    ticket = S1Ticket(s1, "Alice", "Bob")
    left, right = socket.socketpair()
    holder: dict = {}
    captured: dict = {}
    real_build = build_m1

    def remember(value, gx, n_a):
        payload = real_build(value, gx, n_a)
        captured["m1"] = payload
        return payload

    def bob() -> None:
        try:
            responder_handshake(
                right, ticket, identities["Bob"], identities["Alice"].public_key(), POOL, rng
            )
        except HandshakeRejected as exc:
            holder["err"] = exc

    import client.handshake_p2p as p2p

    p2p.build_m1 = remember
    thread = threading.Thread(target=bob)
    thread.start()
    try:
        x, gx = dh_keypair(rng)
        n_a = rng.nonce()
        send_msg(left, remember(s1, gx, n_a), timeout=2)
        gy_raw, n_b, _sig = dec(recv_msg(left, 2))
        gy = int.from_bytes(gy_raw, "big")
        from client.handshake_p2p import transcript_i
        from common.crypto import sign

        bad = bytearray(sign(identities["Alice"], transcript_i(s1, "Alice", "Bob", n_a, n_b, gx, gy)))
        bad[0] ^= 0x01
        send_msg(left, enc(bytes(bad), b"\x00" * 32), timeout=2)
        thread.join(timeout=3)
        assert holder["err"].reason == "DROP M3: bad signature"
        assert ticket.phase == S1Phase.EXPECTED
    finally:
        p2p.build_m1 = real_build
        left.close()
        right.close()

    pair = _handshake(identities, s1=s1, rng=rng)
    try:
        assert pair["ticket"].phase == S1Phase.USED
        spent = pair["ticket"].expensive
        with pytest.raises(HandshakeRejected, match="S1 used"):
            screen_m1(pair["ticket"], captured["m1"])
        assert pair["ticket"].expensive == spent
        replay_left, replay_right = socket.socketpair()
        try:
            def replay() -> None:
                try:
                    responder_handshake(
                        replay_right,
                        pair["ticket"],
                        identities["Bob"],
                        identities["Alice"].public_key(),
                        POOL,
                        rng,
                    )
                except HandshakeRejected as exc:
                    holder["replay"] = exc

            again = threading.Thread(target=replay)
            again.start()
            send_msg(replay_left, captured["m1"], timeout=2)
            again.join(timeout=3)
            assert holder["replay"].reason == "DROP M1: S1 used"
            assert pair["ticket"].expensive == spent
        finally:
            replay_left.close()
            replay_right.close()
    finally:
        pair["left"].close()
        pair["right"].close()


def test_chat_end_returns_both_users_to_ready(identities):
    registry = {name: identities[name].public_key() for name in ("Alice", "Bob")}
    app = ServerApp(registry, Rng(), host="127.0.0.1", port=0)
    app.start()
    alice = bob = None
    listener = None
    peer_a = peer_b = None
    try:
        alice = login("127.0.0.1", app.port, "Alice", identities["Alice"], Rng())
        bob = login("127.0.0.1", app.port, "Bob", identities["Bob"], Rng())
        # Bob's listener is up before ACCEPT, so Alice's dial has a backlog slot.
        listener, addr = open_listener([("127.0.0.1", 0)])
        send_msg(alice.sock, alice.record.seal(MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6100)), timeout=2)
        _typ, body = bob.record.open(recv_msg(bob.sock, 2))
        _name, req_id = parse_notify(body)
        send_msg(bob.sock, bob.record.seal(MsgType.ACCEPT, body_accept(req_id, addr[0], addr[1])), timeout=2)
        alice_ok = parse_chat_ok(alice.record.open(recv_msg(alice.sock, 2))[1])
        bob_ok = parse_chat_ok(bob.record.open(recv_msg(bob.sock, 2))[1])
        s1 = alice_ok[0]
        assert s1 == bob_ok[0]
        peer_a = socket.create_connection((alice_ok[2], alice_ok[3]), timeout=2)
        peer_b, _ignored = listener.accept()
        rng = Rng()
        ticket = S1Ticket(s1, "Alice", "Bob")
        holder: dict = {}

        def respond() -> None:
            holder["bob"] = responder_handshake(
                peer_b, ticket, identities["Bob"], identities["Alice"].public_key(), POOL, rng
            )

        thread = threading.Thread(target=respond)
        thread.start()
        session_a = initiator_handshake(
            peer_a, s1, "Alice", "Bob", identities["Alice"], identities["Bob"].public_key(), POOL, rng
        )
        thread.join(timeout=3)
        session_b = holder["bob"]
        send_msg(peer_a, session_a.seal(MsgType.MSG, b"from alice"), timeout=2)
        assert session_b.open_frame(recv_msg(peer_b, 2)) == (MsgType.MSG, b"from alice")
        send_msg(peer_b, session_b.seal(MsgType.MSG, b"from bob"), timeout=2)
        assert session_a.open_frame(recv_msg(peer_a, 2)) == (MsgType.MSG, b"from bob")
        send_msg(peer_a, session_a.seal(MsgType.END, b""), timeout=2)
        assert session_b.open_frame(recv_msg(peer_b, 2))[0] == MsgType.END
        send_msg(peer_b, session_b.seal(MsgType.END_ACK, b""), timeout=2)
        assert session_a.open_frame(recv_msg(peer_a, 2))[0] == MsgType.END_ACK
        session_a.erase()
        session_b.erase()
        send_msg(alice.sock, alice.record.seal(MsgType.SESSION_END, body_session_end(s1)), timeout=2)
        forwarded = bob.record.open(recv_msg(bob.sock, 2))
        assert parse_session_end(forwarded[1]) == s1
        _wait_state(app.broker, "Alice", UserState.READY)
        _wait_state(app.broker, "Bob", UserState.READY)
        send_msg(bob.sock, bob.record.seal(MsgType.SESSION_END, body_session_end(s1)), timeout=2)
        alice.sock.settimeout(0.4)
        with pytest.raises(socket.timeout):
            recv_msg(alice.sock)
        assert ticket.phase == S1Phase.USED
        spent = ticket.expensive
        with pytest.raises(HandshakeRejected, match="S1 used"):
            screen_m1(ticket, build_m1(s1, dh_keypair(rng)[1], rng.nonce()))
        assert ticket.expensive == spent
    finally:
        for sock in (peer_a, peer_b, listener):
            if sock is not None:
                sock.close()
        for channel in (alice, bob):
            if channel is not None:
                channel.sock.close()
        app.stop()

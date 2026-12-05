"""M5: a move keeps msg 1..200 in order, and a cut can be resumed."""

from __future__ import annotations

import socket
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client.handshake_p2p import initiator_handshake, responder_handshake
from client.migration import (
    RESUME_REQ_LEN,
    MigrationController,
    MigrationFailed,
    body_ack,
    build_resume_req,
    parse_notice,
    parse_resume_req,
)
from common.codec import MsgType
from common.rng import Rng
from common.transport import recv_msg, send_msg


def _reserve(count: int) -> list[tuple[str, int]]:
    held = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            held.append(sock)
        return [sock.getsockname()[:2] for sock in held]
    finally:
        for sock in held:
            sock.close()


@pytest.fixture(scope="module")
def identities():
    def make():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    return {name: make() for name in ("Alice", "Bob")}


def _pair(identities):
    rng = Rng()
    alice_pool = _reserve(4)
    bob_pool = _reserve(4)
    left, right = socket.socketpair()
    s1 = rng.nonce()
    holder: dict = {}

    def bob() -> None:
        from client.handshake_p2p import S1Ticket

        ticket = S1Ticket(s1, "Alice", "Bob")
        holder["bob"] = responder_handshake(
            right, ticket, identities["Bob"], identities["Alice"].public_key(), bob_pool, rng
        )

    thread = threading.Thread(target=bob)
    thread.start()
    alice = initiator_handshake(
        left, s1, "Alice", "Bob", identities["Alice"], identities["Bob"].public_key(), alice_pool, rng
    )
    thread.join(timeout=5)
    bob_session = holder["bob"]
    alice.live_endpoint = bob_pool[0]
    bob_session.live_endpoint = bob_pool[0]
    alice.exposed_owner = "Bob"
    bob_session.exposed_owner = "Bob"
    left.settimeout(None)
    right.settimeout(None)
    return alice, bob_session, left, right, MigrationController(alice, rng), MigrationController(bob_session, rng)


def _send_text(sock, session, text: str) -> bytes:
    frame = session.seal(MsgType.MSG, text.encode())
    assert frame is not None
    send_msg(sock, frame, timeout=2)
    return frame


def _expect_text(sock, session, text: str) -> None:
    opened = session.open_frame(recv_msg(sock, 2))
    assert opened == (MsgType.MSG, text.encode())


def test_resume_request_is_56_bytes():
    raw = build_resume_req(b"\x11" * 8, b"\x22" * 16, b"\x33" * 32)
    assert len(raw) == RESUME_REQ_LEN == 56
    handle, nonce, proof = parse_resume_req(raw)
    assert handle == b"\x11" * 8
    assert nonce == b"\x22" * 16
    assert proof == b"\x33" * 32


def test_scheduled_delay_stays_inside_the_jitter():
    from common.record import A2B, B2A, DirKeys, RecordLayer
    from client.chat_session import ChatSession

    record = RecordLayer(
        b"\x01" * 8,
        A2B,
        B2A,
        DirKeys(b"\x11" * 32, b"\x22" * 32),
        DirKeys(b"\x33" * 32, b"\x44" * 32),
    )
    session = ChatSession(
        s1=b"\x00" * 16,
        me="Alice",
        peer="Bob",
        role="initiator",
        master=b"\x05" * 32,
        k_mig=b"\x06" * 32,
        epoch=0,
        record=record,
        my_pool=[("127.0.0.1", 6100)],
    )
    controller = MigrationController(session, Rng())
    delays = [controller.next_delay() for _ in range(40)]
    assert all(100.0 <= delay <= 140.0 for delay in delays)
    short = [controller.next_delay(20.0) for _ in range(20)]
    assert all(10.0 <= delay <= 30.0 for delay in short)


def test_manual_move_delivers_200_messages_in_order(identities):
    alice, bob, left, right, alice_move, bob_move = _pair(identities)
    alice_got: list[bytes] = []
    bob_got: list[bytes] = []
    try:
        for number in range(1, 101):
            _send_text(left, alice, f"msg {number}")
            _expect_text(right, bob, f"msg {number}")
            bob_got.append(f"msg {number}".encode())
            _send_text(right, bob, f"msg {number}")
            _expect_text(left, alice, f"msg {number}")
            alice_got.append(f"msg {number}".encode())
        old = alice.record.frame_at(alice.record.send_seq, MsgType.MSG, b"msg 100")
        before_seq = alice.record.send_seq
        before_handle = alice.record.handle

        def dial() -> None:
            opened = bob.open_frame(recv_msg(right, 2))
            assert opened is not None and opened[0] == MsgType.MIGRATE_NOTICE
            epoch, host, port, _last = parse_notice(opened[1])
            assert bob_move.notice_action() == "follow"
            bob_move.prepare_follow()
            queued = bob.seal(MsgType.MSG, b"queued-b")
            assert queued is None
            ack = bob.seal(MsgType.MIGRATE_ACK, body_ack(bob.record.recv_seq))
            assert ack is not None
            send_msg(right, ack, timeout=2)
            moved[0] = bob_move.complete_as_dialer((host, port), epoch)
            for frame in bob.flush_out_queue():
                send_msg(moved[0], frame, timeout=2)

        moved: list = [None]
        thread = threading.Thread(target=dial)
        thread.start()
        notice = alice_move.begin("manual")
        queued = alice.seal(MsgType.MSG, b"queued-a")
        assert queued is None
        send_msg(left, notice, timeout=2)
        while True:
            opened = alice.open_frame(recv_msg(left, 2))
            assert opened is not None
            if opened[0] == MsgType.MIGRATE_ACK:
                break
        assert alice_move.listener is not None
        alice_move.listener.settimeout(2)
        new_left, _addr = alice_move.listener.accept()
        alice_move.complete_as_mover(new_left)
        thread.join(timeout=3)
        new_right = moved[0]
        assert new_right is not None
        for frame in alice.flush_out_queue():
            send_msg(new_left, frame, timeout=2)
        _expect_text(new_right, bob, "queued-a")
        _expect_text(new_left, alice, "queued-b")
        assert alice.epoch == bob.epoch == 1
        assert alice.record.handle == bob.record.handle
        assert alice.record.handle != before_handle
        assert alice.record.send_seq > before_seq
        seen = bob.record.recv_seq
        assert bob.open_frame(old) is None
        assert bob.record.recv_seq == seen
        for number in range(101, 201):
            _send_text(new_left, alice, f"msg {number}")
            _expect_text(new_right, bob, f"msg {number}")
            bob_got.append(f"msg {number}".encode())
            _send_text(new_right, bob, f"msg {number}")
            _expect_text(new_left, alice, f"msg {number}")
            alice_got.append(f"msg {number}".encode())
        assert bob_got == [f"msg {i}".encode() for i in range(1, 201)]
        assert alice_got == [f"msg {i}".encode() for i in range(1, 201)]
    finally:
        left.close()
        right.close()
        if alice_move.listener is not None:
            alice_move.listener.close()


def test_bad_proof_keeps_the_old_epoch(identities):
    alice, bob, left, right, alice_move, _bob_move = _pair(identities)
    try:
        notice = alice_move.begin("manual")
        send_msg(left, notice, timeout=2)
        opened = bob.open_frame(recv_msg(right, 2))
        assert opened is not None and opened[0] == MsgType.MIGRATE_NOTICE
        assert alice_move.listener is not None
        dialer = socket.create_connection(alice_move.new_addr, timeout=2)
        send_msg(dialer, b"\x00" * RESUME_REQ_LEN, timeout=2)
        accepted, _addr = alice_move.listener.accept()
        with pytest.raises(MigrationFailed, match="bad proof"):
            alice_move.complete_as_mover(accepted)
        dialer.close()
        assert alice.epoch == 0
        assert alice.state == "ACTIVE"
        _send_text(left, alice, "still here")
        _expect_text(right, bob, "still here")
    finally:
        left.close()
        right.close()


def test_dial_failure_before_rekey_restores_old_session_and_queue(identities):
    alice, bob, left, right, _alice_move, bob_move = _pair(identities)
    closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed.bind(("127.0.0.1", 0))
    unavailable = closed.getsockname()[:2]
    closed.close()
    try:
        bob.state = "MIGRATING"
        assert bob.seal(MsgType.MSG, b"queued before failed dial") is None
        with pytest.raises(MigrationFailed, match="DROP resume: closed"):
            bob_move.complete_as_dialer(unavailable, 1)
        assert bob.state == "ACTIVE"
        assert bob.epoch == 0
        for frame in bob.flush_out_queue():
            send_msg(right, frame, timeout=2)
        _expect_text(left, alice, "queued before failed dial")
        _send_text(left, alice, "old endpoint remains usable")
        _expect_text(right, bob, "old endpoint remains usable")
    finally:
        left.close()
        right.close()


def test_unused_listener_expires_without_an_ack(identities, monkeypatch):
    import time
    import client.migration as migration

    monkeypatch.setattr(migration, "UNUSED_LISTENER_TIMEOUT_S", 0.05)
    alice, bob, left, right, alice_move, _bob_move = _pair(identities)
    try:
        notice = alice_move.begin("manual")
        send_msg(left, notice, timeout=2)
        opened = bob.open_frame(recv_msg(right, 2))
        assert opened is not None and opened[0] == MsgType.MIGRATE_NOTICE
        listener = alice_move.listener
        assert listener is not None
        deadline = time.monotonic() + 1.0
        while alice.state == "MIGRATING" and time.monotonic() < deadline:
            time.sleep(0.01)
        assert alice.state == "ACTIVE"
        assert alice_move.listener is None
        assert alice_move.new_addr is None
        assert listener.fileno() == -1
        _send_text(left, alice, "old endpoint survived")
        _expect_text(right, bob, "old endpoint survived")
    finally:
        left.close()
        right.close()


def test_failure_after_rekey_restores_both_old_sessions_and_queued_data(identities, monkeypatch):
    alice, bob, left, right, alice_move, bob_move = _pair(identities)
    bob_result: dict = {}
    try:
        notice = alice_move.begin("manual")
        alice.seal(MsgType.MSG, b"queued-a")
        send_msg(left, notice, timeout=2)
        opened = bob.open_frame(recv_msg(right, 2))
        assert opened is not None and opened[0] == MsgType.MIGRATE_NOTICE
        bob_move.prepare_follow()
        bob.seal(MsgType.MSG, b"queued-b")
        ack = bob.seal(MsgType.MIGRATE_ACK, body_ack(bob.record.recv_seq))
        assert ack is not None
        send_msg(right, ack, timeout=2)
        opened_ack = alice.open_frame(recv_msg(left, 2))
        assert opened_ack is not None and opened_ack[0] == MsgType.MIGRATE_ACK

        old_alice = (
            alice.record.handle,
            alice.record.send_keys,
            alice.record.recv_keys,
            alice.record.send_seq,
            alice.record.recv_seq,
        )
        old_bob = (
            bob.record.handle,
            bob.record.send_keys,
            bob.record.recv_keys,
            bob.record.send_seq,
            bob.record.recv_seq,
        )

        def fail_after_rekey(_sock, _last):
            raise MigrationFailed("forced post-rekey failure")

        monkeypatch.setattr(alice_move, "_send_missing_and_done", fail_after_rekey)

        def dial() -> None:
            try:
                bob_result["sock"] = bob_move.complete_as_dialer(alice_move.new_addr, 1)
            except MigrationFailed as exc:
                bob_result["error"] = exc

        thread = threading.Thread(target=dial)
        thread.start()
        assert alice_move.listener is not None
        alice_move.listener.settimeout(2)
        accepted, _addr = alice_move.listener.accept()
        with pytest.raises(MigrationFailed, match="forced post-rekey failure"):
            alice_move.complete_as_mover(accepted)
        thread.join(timeout=3)

        assert not thread.is_alive()
        assert isinstance(bob_result.get("error"), MigrationFailed)
        assert alice.state == bob.state == "ACTIVE"
        assert alice.epoch == bob.epoch == 0
        assert (
            alice.record.handle,
            alice.record.send_keys,
            alice.record.recv_keys,
            alice.record.send_seq,
            alice.record.recv_seq,
        ) == old_alice
        assert (
            bob.record.handle,
            bob.record.send_keys,
            bob.record.recv_keys,
            bob.record.send_seq,
            bob.record.recv_seq,
        ) == old_bob

        for frame in alice.flush_out_queue():
            send_msg(left, frame, timeout=2)
        for frame in bob.flush_out_queue():
            send_msg(right, frame, timeout=2)
        _expect_text(right, bob, "queued-a")
        _expect_text(left, alice, "queued-b")
        _send_text(left, alice, "old stream remains usable")
        _expect_text(right, bob, "old stream remains usable")
    finally:
        left.close()
        right.close()
        for controller in (alice_move, bob_move):
            if controller.listener is not None:
                controller.listener.close()


def test_initiator_move_wins_when_both_start(identities):
    alice, bob, left, right, alice_move, bob_move = _pair(identities)
    try:
        alice_notice = alice_move.begin("manual")
        bob_notice = bob_move.begin("manual")
        send_msg(left, alice_notice, timeout=2)
        send_msg(right, bob_notice, timeout=2)
        alice_saw = alice.open_frame(recv_msg(left, 2))
        bob_saw = bob.open_frame(recv_msg(right, 2))
        assert alice_saw is not None and alice_saw[0] == MsgType.MIGRATE_NOTICE
        assert bob_saw is not None and bob_saw[0] == MsgType.MIGRATE_NOTICE
        assert alice_move.notice_action() == "ignore"
        assert bob_move.notice_action() == "follow"
        bob_listener = bob_move.listener
        bob_move.prepare_follow()
        assert bob_listener is not None
        epoch, host, port, _last = parse_notice(bob_saw[1])
        ack = bob.seal(MsgType.MIGRATE_ACK, body_ack(bob.record.recv_seq))
        assert ack is not None
        send_msg(right, ack, timeout=2)
        while True:
            opened = alice.open_frame(recv_msg(left, 2))
            assert opened is not None
            if opened[0] == MsgType.MIGRATE_ACK:
                break
        holder: dict = {}

        def dial() -> None:
            holder["sock"] = bob_move.complete_as_dialer((host, port), epoch)

        thread = threading.Thread(target=dial)
        thread.start()
        assert alice_move.listener is not None
        alice_move.listener.settimeout(2)
        new_left, _addr = alice_move.listener.accept()
        alice_move.complete_as_mover(new_left)
        thread.join(timeout=3)
        assert alice.exposed_owner == "Alice"
        assert bob.exposed_owner == "Alice"
        _send_text(new_left, alice, "after both")
        _expect_text(holder["sock"], bob, "after both")
    finally:
        left.close()
        right.close()
        for controller in (alice_move, bob_move):
            if controller.listener is not None:
                controller.listener.close()


def test_cut_resends_the_missed_message(identities):
    alice, bob, left, right, alice_move, bob_move = _pair(identities)
    missed: list[bytes] = []
    bob_move.on_message = missed.append
    try:
        assert alice.k_mig == bob.k_mig
        assert alice_move.fallback_endpoint() == bob_move.fallback_endpoint()
        _send_text(left, alice, "msg 1")
        _expect_text(right, bob, "msg 1")
        _send_text(left, alice, "msg 2")
        left.close()
        right.close()
        holder: dict = {}

        def owner() -> None:
            try:
                holder["bob"] = bob_move.on_cut()
            except Exception as exc:  # noqa: BLE001
                holder["err"] = exc

        def dialer() -> None:
            try:
                holder["alice"] = alice_move.on_cut()
            except Exception as exc:  # noqa: BLE001
                holder["err"] = exc

        first = threading.Thread(target=owner)
        second = threading.Thread(target=dialer)
        first.start()
        second.start()
        first.join(timeout=10)
        second.join(timeout=10)
        assert "err" not in holder
        assert missed == [b"msg 2"]
        _send_text(holder["alice"], alice, "msg 3")
        _expect_text(holder["bob"], bob, "msg 3")
        assert alice.epoch == bob.epoch == 1
    finally:
        for controller in (alice_move, bob_move):
            if controller.listener is not None:
                controller.listener.close()

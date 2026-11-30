"""M3: LIST, chat setup, the 15 s pending timer, and one chat per user."""

from __future__ import annotations

import socket
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client.handshake_login import login
from common.codec import MsgType
from common.messages import (
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    body_accept,
    body_chat_req,
    body_decline,
    body_session_end,
    parse_cancel_notice,
    parse_chat_ok,
    parse_notify,
    parse_refused,
    parse_session_end,
    parse_user_list,
)
from common.rng import Rng
from common.timers import CHAT_REQ_LIMIT, PENDING_TIMEOUT_S
from common.transport import recv_msg, send_msg
from server.server_app import ServerApp
from server.session_broker import SessionBroker, UserState


def _wait_state(broker, name: str, state: UserState, timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if broker.state_of(name) == state:
            return
        time.sleep(0.01)
    raise AssertionError(f"{name} is {broker.state_of(name)}, expected {state}")


def _send(channel, msg_type: int, body: bytes) -> None:
    send_msg(channel.sock, channel.record.seal(msg_type, body), timeout=2)


def _recv(channel, timeout: float = 2.0):
    return channel.record.open(recv_msg(channel.sock, timeout))


@pytest.fixture(scope="module")
def identities():
    def make():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    return {name: make() for name in ("Alice", "Bob", "Trudy", "Carol")}


@pytest.fixture
def server(identities):
    registry = {name: key.public_key() for name, key in identities.items()}
    app = ServerApp(registry, Rng(), host="127.0.0.1", port=0)
    app.start()
    channels = {}

    def connect(name: str):
        channels[name] = login("127.0.0.1", app.port, name, identities[name], Rng())
        return channels[name]

    yield app, connect
    for channel in channels.values():
        try:
            channel.sock.close()
        except OSError:
            pass
    app.stop()


def test_pending_expires_at_15_seconds_and_issues_no_s1():
    now = {"t": 1000.0}
    broker = SessionBroker(Rng(), ["Alice", "Bob"], clock=lambda: now["t"])
    assert broker.login("Alice", object())
    assert broker.login("Bob", object())
    broker.chat_req("Alice", "Bob", ("127.0.0.1", 6100))
    assert broker.state_of("Alice") == UserState.PENDING
    assert broker.state_of("Bob") == UserState.PENDING
    now["t"] = 1000.0 + PENDING_TIMEOUT_S - 0.001
    assert broker.sweep_timeouts().outbound == []
    assert broker.state_of("Bob") == UserState.PENDING
    now["t"] = 1000.0 + PENDING_TIMEOUT_S
    done = broker.sweep_timeouts()
    assert broker.state_of("Alice") == UserState.READY
    assert broker.state_of("Bob") == UserState.READY
    assert broker.session_of("Alice") is None
    assert broker.session_of("Bob") is None
    by_name = {item.to: item.msg_type for item in done.outbound}
    assert by_name == {"Alice": MsgType.CHAT_REFUSED, "Bob": MsgType.CANCEL}


def test_sixth_request_is_throttled_on_the_broker():
    broker = SessionBroker(Rng(), ["Trudy", "Bob"])
    assert broker.login("Trudy", object())
    for _ in range(CHAT_REQ_LIMIT):
        result = broker.chat_req("Trudy", "Bob", ("127.0.0.1", 6300))
        assert result.outbound[0].msg_type == MsgType.CHAT_REFUSED
        assert broker.state_of("Trudy") == UserState.READY
    sixth = broker.chat_req("Trudy", "Bob", ("127.0.0.1", 6300))
    assert sixth.outbound == []
    assert sixth.log == "CHAT_REQ throttled: Trudy"
    assert broker.state_of("Bob") == UserState.OFFLINE


def test_list_hides_endpoints_and_busy_users(server):
    app, connect = server
    alice = connect("Alice")
    bob = connect("Bob")
    _send(alice, MsgType.LIST, b"")
    msg_type, body = _recv(alice)
    assert msg_type == MsgType.USER_LIST
    assert parse_user_list(body) == ["Bob"]
    assert b"127.0.0.1" not in body
    _send(alice, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6100))
    _wait_state(app.broker, "Alice", UserState.PENDING)
    trudy = connect("Trudy")
    _send(trudy, MsgType.LIST, b"")
    assert parse_user_list(_recv(trudy)[1]) == []
    # Bob still receives the notify. Drain it so the socket stays aligned.
    assert _recv(bob)[0] == MsgType.CHAT_NOTIFY


def test_accept_issues_s1_and_a_second_chat_is_refused(server):
    app, connect = server
    alice = connect("Alice")
    bob = connect("Bob")
    trudy = connect("Trudy")
    _send(alice, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6100))
    notify_type, notify_body = _recv(bob)
    assert notify_type == MsgType.CHAT_NOTIFY
    requester, req_id = parse_notify(notify_body)
    assert requester == "Alice"
    _send(bob, MsgType.ACCEPT, body_accept(req_id, "127.0.0.1", 6200))
    alice_ok = parse_chat_ok(_recv(alice)[1])
    bob_ok = parse_chat_ok(_recv(bob)[1])
    s1, peer, host, port, role = alice_ok
    assert (peer, host, port, role) == ("Bob", "127.0.0.1", 6200, ROLE_INITIATOR)
    assert bob_ok == (s1, "Alice", "127.0.0.1", 6100, ROLE_RESPONDER)
    assert len(s1) == 16
    assert app.broker.session_of("Alice") == s1
    assert app.broker.session_of("Bob") == s1
    assert app.broker.state_of("Alice") == UserState.CHATTING

    _send(trudy, MsgType.CHAT_REQ, body_chat_req("Alice", "127.0.0.1", 6300))
    assert parse_refused(_recv(trudy)[1]) == "Alice"
    assert app.broker.session_of("Alice") == s1
    assert app.broker.state_of("Alice") == UserState.CHATTING

    _send(alice, MsgType.CHAT_REQ, body_chat_req("Trudy", "127.0.0.1", 6100))
    with pytest.raises(socket.timeout):
        recv_msg(trudy.sock, 0.4)
    assert app.broker.state_of("Trudy") == UserState.READY
    assert app.broker.session_of("Alice") == s1


def test_two_pairs_chat_at_once(server):
    app, connect = server
    alice = connect("Alice")
    bob = connect("Bob")
    trudy = connect("Trudy")
    carol = connect("Carol")
    s1_ab = _chat(alice, bob, "Alice", "Bob", 6100, 6200)
    s1_tc = _chat(trudy, carol, "Trudy", "Carol", 6300, 6400)
    assert s1_ab != s1_tc
    assert app.broker.state_of("Alice") == UserState.CHATTING
    assert app.broker.state_of("Bob") == UserState.CHATTING
    assert app.broker.state_of("Trudy") == UserState.CHATTING
    assert app.broker.state_of("Carol") == UserState.CHATTING
    assert app.broker.session_of("Trudy") == s1_tc
    assert app.broker.session_of("Alice") == s1_ab


def test_pending_timeout_on_the_server_releases_both(server):
    app, connect = server
    alice = connect("Alice")
    bob = connect("Bob")
    _send(alice, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6100))
    _, req_id = parse_notify(_recv(bob)[1])
    with app.broker.lock:
        app.broker.pending[req_id].created -= PENDING_TIMEOUT_S
    _wait_state(app.broker, "Alice", UserState.READY)
    _wait_state(app.broker, "Bob", UserState.READY)
    assert parse_refused(_recv(alice)[1]) == "Bob"
    assert parse_cancel_notice(_recv(bob)[1]) == req_id
    assert app.broker.session_of("Alice") is None
    assert app.broker.session_of("Bob") is None


def test_sixth_wire_request_gets_no_frame(server):
    _app, connect = server
    trudy = connect("Trudy")
    for _ in range(CHAT_REQ_LIMIT):
        _send(trudy, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6300))
        assert parse_refused(_recv(trudy)[1]) == "Bob"
    _send(trudy, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6300))
    with pytest.raises(socket.timeout):
        recv_msg(trudy.sock, 0.5)


def test_decline_and_session_end(server):
    app, connect = server
    alice = connect("Alice")
    bob = connect("Bob")
    _send(alice, MsgType.CHAT_REQ, body_chat_req("Bob", "127.0.0.1", 6100))
    _, req_id = parse_notify(_recv(bob)[1])
    _send(bob, MsgType.DECLINE, body_decline(req_id))
    assert parse_refused(_recv(alice)[1]) == "Bob"
    _wait_state(app.broker, "Alice", UserState.READY)
    _wait_state(app.broker, "Bob", UserState.READY)
    assert app.broker.session_of("Alice") is None

    s1 = _chat(alice, bob, "Alice", "Bob", 6100, 6200)
    _send(alice, MsgType.SESSION_END, body_session_end(s1))
    assert parse_session_end(_recv(bob)[1]) == s1
    _wait_state(app.broker, "Alice", UserState.READY)
    _wait_state(app.broker, "Bob", UserState.READY)
    # Bob's own SESSION_END is the duplicate. It must not open a new chat.
    _send(bob, MsgType.SESSION_END, body_session_end(s1))
    with pytest.raises(socket.timeout):
        recv_msg(alice.sock, 0.4)
    assert app.broker.state_of("Alice") == UserState.READY
    assert app.broker.state_of("Bob") == UserState.READY


def _chat(left, right, left_name: str, right_name: str, left_port: int, right_port: int) -> bytes:
    _send(left, MsgType.CHAT_REQ, body_chat_req(right_name, "127.0.0.1", left_port))
    requester, req_id = parse_notify(_recv(right)[1])
    assert requester == left_name
    _send(right, MsgType.ACCEPT, body_accept(req_id, "127.0.0.1", right_port))
    left_ok = parse_chat_ok(_recv(left)[1])
    right_ok = parse_chat_ok(_recv(right)[1])
    assert left_ok[0] == right_ok[0]
    assert left_ok[4] == ROLE_INITIATOR
    assert right_ok[4] == ROLE_RESPONDER
    assert left_ok[3] == right_port
    assert right_ok[3] == left_port
    return left_ok[0]

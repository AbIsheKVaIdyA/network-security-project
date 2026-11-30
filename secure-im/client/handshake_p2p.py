"""Peer handshake M1 through M6 (Section 9).

M1 is checked with the setup handle and MAC1 before any DH or RSA.
Those two checks are HMAC, so a flooded Bob does not do public-key work.
A failed or abandoned attempt does not mark S1 used. S1 expires 30 s
after CHAT_OK. Names in the transcripts and the KDF are initiator then
responder on both sides, except T_R, whose label and name order are
the reflection defense.
"""

from __future__ import annotations

import hashlib
import logging
import socket
import time
from dataclasses import dataclass
from enum import Enum

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from common.codec import MsgType, dec, enc
from common.crypto import dh_check, dh_keypair, dh_shared, int256, kdf, sign, tag_ok, verify
from common.errors import ProtocolError
from common.messages import S1_LEN
from common.record import A2B, B2A, DirKeys, RecordLayer
from common.rng import Rng
from common.timers import HANDSHAKE_TIMEOUT_S, S1_EXPIRY_S
from common.transport import PeerClosed, recv_msg, send_msg
from client.chat_session import ChatSession
from client.handshake_login import DH_LEN, FIN_LEN, HANDLE_LEN, NONCE_LEN


class S1Phase(Enum):
    EXPECTED = "expected"
    IN_PROGRESS = "in-progress"
    USED = "used"


class HandshakeRejected(Exception):
    """The peer handshake stopped. The socket should be closed. No session keys."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
        # The same words the design uses, so a log review can find the drop.
        logging.getLogger("secureim.client").info(reason)


@dataclass
class S1Ticket:
    """One S1 Bob is willing to complete. expected, then in-progress, then used."""

    s1: bytes
    initiator: str
    responder: str
    phase: S1Phase = S1Phase.EXPECTED
    deadline: float = 0.0
    expensive: int = 0

    def __post_init__(self) -> None:
        if self.deadline == 0.0:
            self.deadline = time.monotonic() + S1_EXPIRY_S


def setup_handle(s1: bytes) -> bytes:
    """8-byte label derived from S1. S1 itself is not on the wire (Section 14)."""
    return kdf(s1, "setup-handle")[:HANDLE_LEN]


def mac1_tag(s1: bytes, handle: bytes, gx: int, n_a: bytes) -> bytes:
    """Cheap authenticator. Bob checks this before DH or RSA."""
    return kdf(s1, "MAC1", handle, int256(gx), n_a)


def transcript_i(s1: bytes, initiator: str, responder: str, n_a: bytes, n_b: bytes, gx: int, gy: int) -> bytes:
    """Initiator's signed transcript. Name order is initiator, then responder."""
    return enc(
        b"P2P-I",
        s1,
        initiator.encode("utf-8"),
        responder.encode("utf-8"),
        n_a,
        n_b,
        int256(gx),
        int256(gy),
    )


def transcript_r(s1: bytes, initiator: str, responder: str, n_a: bytes, n_b: bytes, gx: int, gy: int) -> bytes:
    """Responder's signed transcript. The label and the name order differ from T_I."""
    return enc(
        b"P2P-R",
        s1,
        responder.encode("utf-8"),
        initiator.encode("utf-8"),
        n_a,
        n_b,
        int256(gx),
        int256(gy),
    )


def derive_peer_keys(
    shared: bytes,
    s1: bytes,
    initiator: str,
    responder: str,
    n_a: bytes,
    n_b: bytes,
    gx: int,
    gy: int,
    t_i: bytes,
    t_r: bytes,
    my_pool: list[tuple[str, int]],
    i_am_initiator: bool,
) -> tuple[ChatSession, bytes, bytes]:
    """Master key, direction keys, finish values, and an epoch-0 handle.

    # DESIGN CHOICE: G2 and G3. Labels and the finish inputs are the
    # BUILD_GUIDE choices. Initiator fields come first on both sides.
    """
    master = kdf(
        shared,
        "P2P-MASTER",
        s1,
        initiator.encode("utf-8"),
        responder.encode("utf-8"),
        n_a,
        n_b,
        int256(gx),
        int256(gy),
    )
    k_mig = kdf(master, "migrate")
    fin_a = kdf(master, "fin-A", hashlib.sha256(t_i).digest())
    fin_b = kdf(master, "fin-B", hashlib.sha256(t_r).digest())
    handle = kdf(k_mig, "handle", (0).to_bytes(4, "big"))[:HANDLE_LEN]
    a2b = DirKeys(kdf(master, "enc-A2B"), kdf(master, "mac-A2B"))
    b2a = DirKeys(kdf(master, "enc-B2A"), kdf(master, "mac-B2A"))
    if i_am_initiator:
        record = RecordLayer(handle, A2B, B2A, a2b, b2a)
        me, peer, role, owner = initiator, responder, "initiator", responder
    else:
        record = RecordLayer(handle, B2A, A2B, b2a, a2b)
        me, peer, role, owner = responder, initiator, "responder", responder
    session = ChatSession(
        s1=s1,
        me=me,
        peer=peer,
        role=role,
        master=master,
        k_mig=k_mig,
        epoch=0,
        record=record,
        my_pool=list(my_pool),
        exposed_owner=owner,
    )
    return session, fin_a, fin_b


def build_m1(s1: bytes, gx: int, n_a: bytes) -> bytes:
    handle = setup_handle(s1)
    return enc(handle, int256(gx), n_a, mac1_tag(s1, handle, gx, n_a))


def body_endpoints(pool: list[tuple[str, int]]) -> bytes:
    """Protected endpoint pool. Host and port alternate. The server never sees this.

    # DESIGN CHOICE: G1. The report names ENDPOINTS and does not fix the
    # body. Each host is a length-prefixed string and each port is 2 bytes.
    """
    fields: list[bytes] = []
    for host, port in pool:
        fields.append(host.encode("utf-8"))
        fields.append(int(port).to_bytes(2, "big"))
    return enc(*fields)


def parse_endpoints(body: bytes) -> list[tuple[str, int]]:
    fields = dec(body)
    if len(fields) % 2 != 0:
        raise ProtocolError("bad endpoint list")
    pool: list[tuple[str, int]] = []
    for index in range(0, len(fields), 2):
        host_b, port_b = fields[index], fields[index + 1]
        if not host_b or len(port_b) != 2:
            raise ProtocolError("bad endpoint list")
        port = int.from_bytes(port_b, "big")
        if not 1 <= port <= 65535:
            raise ProtocolError("bad endpoint list")
        pool.append((host_b.decode("utf-8"), port))
    return pool


def open_listener(pool: list[tuple[str, int]]) -> tuple[socket.socket, tuple[str, int]]:
    """Bind the first pool entry that the OS will give us.

    The returned address is what ACCEPT and CHAT_REQ advertise. Port 0
    asks the OS for a free port, which tests use so they do not collide.
    """
    last: OSError | None = None
    for host, port in pool:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, int(port)))
            sock.listen(1)
        except OSError as exc:
            last = exc
            sock.close()
            continue
        bound_host, bound_port = sock.getsockname()[:2]
        return sock, (bound_host, bound_port)
    raise ProtocolError("no endpoint could be bound") from last


def _fields(payload: bytes, count: int) -> tuple[bytes, ...]:
    fields = dec(payload)
    if len(fields) != count:
        raise HandshakeRejected("DROP handshake: bad fields")
    return fields


def _bump(ticket: S1Ticket) -> None:
    ticket.expensive += 1


def screen_m1(ticket: S1Ticket, payload: bytes) -> tuple[int, bytes]:
    """Handle and MAC1, then the S1 state. No DH and no RSA.

    Returns (g^x, N_A) only when the expensive work is allowed to start.
    """
    try:
        handle, gx_raw, n_a, tag = _fields(payload, 4)
    except (ProtocolError, ValueError) as exc:
        raise HandshakeRejected("DROP M1: bad fields") from exc
    expect = setup_handle(ticket.s1)
    if len(handle) != HANDLE_LEN or not tag_ok(expect, handle):
        raise HandshakeRejected("DROP M1: bad handle")
    if len(gx_raw) != DH_LEN or len(n_a) != NONCE_LEN or len(tag) != FIN_LEN:
        raise HandshakeRejected("DROP M1: bad lengths")
    gx = int.from_bytes(gx_raw, "big")
    if not tag_ok(mac1_tag(ticket.s1, expect, gx, n_a), tag):
        raise HandshakeRejected("DROP M1: bad MAC1")
    # State and expiry are still cheap. A replay must not reach DH or RSA.
    if time.monotonic() >= ticket.deadline:
        raise HandshakeRejected("DROP M1: S1 expired")
    if ticket.phase == S1Phase.USED:
        raise HandshakeRejected("DROP M1: S1 used")
    if ticket.phase == S1Phase.IN_PROGRESS:
        raise HandshakeRejected("DROP M1: S1 in progress")
    try:
        dh_check(gx)
    except ProtocolError as exc:
        raise HandshakeRejected("DROP M1: bad DH value") from exc
    return gx, n_a


def initiator_handshake(
    sock: socket.socket,
    s1: bytes,
    initiator: str,
    responder: str,
    my_private: RSAPrivateKey,
    peer_public: RSAPublicKey,
    my_pool: list[tuple[str, int]],
    rng: Rng,
    timeout: float = HANDSHAKE_TIMEOUT_S,
) -> ChatSession:
    """Dial the responder and run M1 through M6. Raise if any check fails."""
    if len(s1) != S1_LEN:
        raise HandshakeRejected("DROP handshake: bad S1")
    x, gx = dh_keypair(rng)
    n_a = rng.nonce()
    try:
        send_msg(sock, build_m1(s1, gx, n_a), timeout)
        gx, n_a, gy, n_b, shared, t_i, t_r = _initiator_through_m3(
            sock, s1, initiator, responder, my_private, peer_public, x, gx, n_a, timeout
        )
        session, _fin_a, fin_b = derive_peer_keys(
            shared, s1, initiator, responder, n_a, n_b, gx, gy, t_i, t_r, my_pool, True
        )
        del x, shared
        _expect_fin(session, recv_msg(sock, timeout), MsgType.FIN_B, fin_b, "DROP M4: bad fin")
        send_msg(sock, session.seal(MsgType.ENDPOINTS, body_endpoints(my_pool)), timeout)
        peer_pool = _take_endpoints(session, recv_msg(sock, timeout))
        session.peer_endpoints = peer_pool
        return session
    except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
        if isinstance(exc, HandshakeRejected):
            raise
        raise HandshakeRejected("DROP handshake: closed") from exc


def _initiator_through_m3(
    sock, s1, initiator, responder, my_private, peer_public, x, gx, n_a, timeout
):
    gy_raw, n_b, sig_r = _fields(recv_msg(sock, timeout), 3)
    if len(gy_raw) != DH_LEN or len(n_b) != NONCE_LEN:
        raise HandshakeRejected("DROP M2: bad lengths")
    gy = int.from_bytes(gy_raw, "big")
    # Range check before the signature so y = 1 or y = p-1 is its own log line.
    try:
        dh_check(gy)
    except ProtocolError as exc:
        raise HandshakeRejected("DROP M2: bad DH value") from exc
    t_i = transcript_i(s1, initiator, responder, n_a, n_b, gx, gy)
    t_r = transcript_r(s1, initiator, responder, n_a, n_b, gx, gy)
    if not verify(peer_public, sig_r, t_r):
        raise HandshakeRejected("DROP M2: bad signature")
    shared = dh_shared(gy, x)
    _session, fin_a, _fin_b = derive_peer_keys(
        shared, s1, initiator, responder, n_a, n_b, gx, gy, t_i, t_r, [], True
    )
    # The temporary record is only there so derive stays in one function.
    # M3 is still cleartext. Fin_A rides beside the signature.
    del _session
    signature = sign(my_private, t_i)
    send_msg(sock, enc(signature, fin_a), timeout)
    return gx, n_a, gy, n_b, shared, t_i, t_r


def responder_handshake(
    sock: socket.socket,
    ticket: S1Ticket,
    my_private: RSAPrivateKey,
    peer_public: RSAPublicKey,
    my_pool: list[tuple[str, int]],
    rng: Rng,
    timeout: float = HANDSHAKE_TIMEOUT_S,
) -> ChatSession:
    """Run Bob's side. MAC1 and the S1 state are checked before DH or RSA."""
    try:
        gx, n_a = screen_m1(ticket, recv_msg(sock, timeout))
    except HandshakeRejected:
        raise
    except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
        raise HandshakeRejected("DROP M1: closed") from exc
    ticket.phase = S1Phase.IN_PROGRESS
    try:
        session = _responder_after_m1(
            sock, ticket, gx, n_a, my_private, peer_public, my_pool, rng, timeout
        )
    except Exception:
        # Abandoned work must not consume S1 (Section 9).
        if ticket.phase == S1Phase.IN_PROGRESS:
            ticket.phase = S1Phase.EXPECTED
        raise
    ticket.phase = S1Phase.USED
    return session


def _responder_after_m1(sock, ticket, gx, n_a, my_private, peer_public, my_pool, rng, timeout):
    _bump(ticket)
    y, gy = dh_keypair(rng)
    n_b = rng.nonce()
    t_i = transcript_i(ticket.s1, ticket.initiator, ticket.responder, n_a, n_b, gx, gy)
    t_r = transcript_r(ticket.s1, ticket.initiator, ticket.responder, n_a, n_b, gx, gy)
    _bump(ticket)
    signature = sign(my_private, t_r)
    send_msg(sock, enc(int256(gy), n_b, signature), timeout)
    try:
        sig_i, fin_a_got = _fields(recv_msg(sock, timeout), 2)
    except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
        raise HandshakeRejected("DROP M3: closed") from exc
    _bump(ticket)
    if not verify(peer_public, sig_i, t_i):
        raise HandshakeRejected("DROP M3: bad signature")
    _bump(ticket)
    shared = dh_shared(gx, y)
    session, fin_a, fin_b = derive_peer_keys(
        shared,
        ticket.s1,
        ticket.initiator,
        ticket.responder,
        n_a,
        n_b,
        gx,
        gy,
        t_i,
        t_r,
        my_pool,
        False,
    )
    del y, shared
    if len(fin_a_got) != FIN_LEN or not tag_ok(fin_a, fin_a_got):
        raise HandshakeRejected("DROP M3: bad fin")
    send_msg(sock, session.seal(MsgType.FIN_B, fin_b), timeout)
    try:
        session.peer_endpoints = _take_endpoints(session, recv_msg(sock, timeout))
        send_msg(sock, session.seal(MsgType.ENDPOINTS, body_endpoints(my_pool)), timeout)
    except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
        if isinstance(exc, HandshakeRejected):
            raise
        raise HandshakeRejected("DROP M5: closed") from exc
    return session


def _expect_fin(session: ChatSession, frame: bytes, msg_type: int, fin: bytes, reason: str) -> None:
    opened = session.open_frame(frame)
    if opened is None or opened[0] != msg_type or not tag_ok(fin, opened[1]):
        raise HandshakeRejected(reason)


def _take_endpoints(session: ChatSession, frame: bytes) -> list[tuple[str, int]]:
    opened = session.open_frame(frame)
    if opened is None or opened[0] != MsgType.ENDPOINTS:
        raise HandshakeRejected("DROP endpoints: bad frame")
    try:
        return parse_endpoints(opened[1])
    except (ProtocolError, UnicodeError) as exc:
        raise HandshakeRejected("DROP endpoints: bad list") from exc

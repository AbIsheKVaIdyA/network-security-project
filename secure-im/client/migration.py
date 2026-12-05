"""Move a live chat onto a new endpoint (Section 12).

The sequence numbers stay. The keys change, so the keystream is still
unique. RESUME proofs are HMACs under K_mig: only the peer that finished
setup can produce them, and the move does not need RSA or DH.

# DESIGN CHOICE: G4. The notice carries the mover's last received
# sequence, and the acknowledgement carries the peer's. Those snapshots
# can go stale, so the resume response repeats the mover's last received
# sequence and RESUME_DONE repeats the dialer's. Each side resends only
# the tail above that number.
# DESIGN CHOICE: G3 and test 19. RESUME_REQ is the raw 8-byte handle,
# 16-byte nonce and 32-byte proof, with no length prefix, so a moved
# connection's first frame is 56 bytes. RESUME_RESP adds the 8-byte
# last-received sequence because the request cannot grow.
# DESIGN CHOICE: G8. Only the exposed-endpoint owner schedules a move,
# every 120 s plus or minus 20 s. A planned port is an HMAC pick from
# the private pool. A cut uses HMAC(K_mig, epoch+1) so both sides agree
# without talking.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import socket
import threading
import time
from dataclasses import dataclass

from client.chat_session import ChatSession
from client.handshake_p2p import open_listener
from common.codec import MsgType, dec, enc
from common.crypto import kdf, tag_ok
from common.errors import ProtocolError
from common.record import A2B, DirKeys
from common.rng import Rng
from common.timers import (
    FALLBACK_TOTAL_S,
    FIRST_FRAME_TIMEOUT_S,
    RESUME_ABORT_S,
    SCHEDULED_JITTER_S,
    SCHEDULED_PERIOD_S,
    SKIP_RECENT_ENDPOINTS,
    UNUSED_LISTENER_TIMEOUT_S,
)
from common.transport import PeerClosed, recv_msg, send_msg

LOG = logging.getLogger("secureim.client")
HANDLE_LEN = 8
NONCE_LEN = 16
PROOF_LEN = 32
RESUME_REQ_LEN = HANDLE_LEN + NONCE_LEN + PROOF_LEN


class MigrationFailed(Exception):
    """The move stopped. A failure before the new keys are installed keeps the old connection."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason
        LOG.info(reason)


@dataclass
class _ResumeSnapshot:
    handle: bytes
    send_keys: DirKeys
    recv_keys: DirKeys
    send_seq: int
    recv_seq: int
    epoch: int
    state: str
    sent_buffer: dict[int, tuple[int, bytes]]
    out_queue: list[tuple[int, bytes]]


def body_notice(epoch: int, host: str, port: int, last_recv: int) -> bytes:
    return enc(
        epoch.to_bytes(4, "big"),
        host.encode("utf-8"),
        int(port).to_bytes(2, "big"),
        last_recv.to_bytes(8, "big"),
    )


def parse_notice(body: bytes) -> tuple[int, str, int, int]:
    fields = dec(body)
    if len(fields) != 4 or len(fields[0]) != 4 or len(fields[2]) != 2 or len(fields[3]) != 8:
        raise ProtocolError("bad migrate notice")
    port = int.from_bytes(fields[2], "big")
    if not fields[1] or not 1 <= port <= 65535:
        raise ProtocolError("bad migrate notice")
    return (
        int.from_bytes(fields[0], "big"),
        fields[1].decode("utf-8"),
        port,
        int.from_bytes(fields[3], "big"),
    )


def body_ack(last_recv: int) -> bytes:
    return enc(last_recv.to_bytes(8, "big"))


def parse_ack(body: bytes) -> int:
    fields = dec(body)
    if len(fields) != 1 or len(fields[0]) != 8:
        raise ProtocolError("bad migrate ack")
    return int.from_bytes(fields[0], "big")


def body_resume_done(last_recv: int) -> bytes:
    return enc(last_recv.to_bytes(8, "big"))


def parse_resume_done(body: bytes) -> int:
    fields = dec(body)
    if len(fields) != 1 or len(fields[0]) != 8:
        raise ProtocolError("bad resume done")
    return int.from_bytes(fields[0], "big")


def epoch_bytes(epoch: int) -> bytes:
    return epoch.to_bytes(4, "big")


def epoch_handle(k_mig: bytes, epoch: int) -> bytes:
    """Handle for this epoch. It changes so a moved connection is not linked to the last one."""
    return kdf(k_mig, "handle", epoch_bytes(epoch))[:HANDLE_LEN]


def build_resume_req(handle: bytes, nonce: bytes, proof: bytes) -> bytes:
    if len(handle) != HANDLE_LEN or len(nonce) != NONCE_LEN or len(proof) != PROOF_LEN:
        raise ProtocolError("bad resume request")
    return handle + nonce + proof


def parse_resume_req(raw: bytes) -> tuple[bytes, bytes, bytes]:
    if len(raw) != RESUME_REQ_LEN:
        raise ProtocolError("bad resume request")
    return raw[:HANDLE_LEN], raw[HANDLE_LEN : HANDLE_LEN + NONCE_LEN], raw[HANDLE_LEN + NONCE_LEN :]


def build_resume_resp(nonce: bytes, proof: bytes, last_recv: int) -> bytes:
    if len(nonce) != NONCE_LEN or len(proof) != PROOF_LEN:
        raise ProtocolError("bad resume response")
    return nonce + proof + last_recv.to_bytes(8, "big")


def parse_resume_resp(raw: bytes) -> tuple[bytes, bytes, int]:
    if len(raw) != NONCE_LEN + PROOF_LEN + 8:
        raise ProtocolError("bad resume response")
    nonce = raw[:NONCE_LEN]
    proof = raw[NONCE_LEN : NONCE_LEN + PROOF_LEN]
    last = int.from_bytes(raw[NONCE_LEN + PROOF_LEN :], "big")
    return nonce, proof, last


def proof_request(k_mig: bytes, epoch: int, handle: bytes, n_dialer: bytes) -> bytes:
    return kdf(k_mig, "RESUME-REQ", epoch_bytes(epoch), handle, n_dialer)


def proof_response(k_mig: bytes, epoch: int, handle: bytes, n_dialer: bytes, n_mover: bytes) -> bytes:
    return kdf(k_mig, "RESUME-RESP", epoch_bytes(epoch), handle, n_dialer, n_mover)


class MigrationController:
    """One chat's moves. Call it from the thread that owns the session."""

    def __init__(self, session: ChatSession, rng: Rng) -> None:
        self.session = session
        self.rng = rng
        self.listener: socket.socket | None = None
        self.new_addr: tuple[str, int] | None = None
        self.reason = ""
        self.on_message = None
        self.on_listener_timeout = None
        self._listener_timer: threading.Timer | None = None
        self._resume_messages: list[bytes] | None = None

    def next_delay(self, period: float = SCHEDULED_PERIOD_S) -> float:
        """Seconds until the next scheduled move. Jitter comes from the process RNG."""
        # A short demo period keeps the same fraction of jitter as 120 s ± 20 s.
        jitter = min(float(SCHEDULED_JITTER_S), period / 2.0)
        steps = int(jitter)
        offset = self.rng.pick_index(steps * 2 + 1, b"schedule") - steps
        return max(1.0, period + offset)

    def next_planned_endpoint(self) -> tuple[str, int]:
        """HMAC pick from our pool, skipping the live port and the recent ones.

        The peer cannot compute this. The notice tells them where to dial.
        """
        avoid = set(self.session.recent)
        if self.session.live_endpoint is not None:
            avoid.add(self.session.live_endpoint)
        pool = list(self.session.my_pool)
        fresh = [item for item in pool if item not in avoid]
        choices = fresh or pool
        if not choices:
            raise MigrationFailed("DROP move: no endpoint")
        return choices[self.rng.pick_index(len(choices), b"planned-move")]

    def fallback_endpoint(self) -> tuple[str, int]:
        """Shared successor. Both sides hash K_mig and the next epoch, then skip recent ports."""
        if self.session.me == self.session.exposed_owner:
            pool = list(self.session.my_pool)
        else:
            pool = list(self.session.peer_endpoints)
        if not pool:
            raise MigrationFailed("DROP fallback: no pool")
        digest = hmac.new(
            self.session.k_mig, epoch_bytes(self.session.epoch + 1), hashlib.sha256
        ).digest()
        start = int.from_bytes(digest, "big") % len(pool)
        avoid = set(self.session.recent)
        if self.session.live_endpoint is not None:
            avoid.add(self.session.live_endpoint)
        for step in range(len(pool)):
            cand = pool[(start + step) % len(pool)]
            if cand not in avoid:
                return cand
        return pool[start]

    def notice_action(self) -> str:
        """Who wins when both notices are in flight. The setup initiator keeps the move."""
        if self.session.state == "MIGRATING" and self.session.role == "initiator" and self.reason:
            return "ignore"
        return "follow"

    def begin(self, reason: str) -> bytes:
        """Listen on a new port and return the notice. The caller sends it on the old connection."""
        if self.session.state != "ACTIVE":
            raise MigrationFailed("DROP move: busy")
        endpoint = self.next_planned_endpoint()
        try:
            self.listener, self.new_addr = open_listener([endpoint])
        except (ProtocolError, OSError) as exc:
            raise MigrationFailed("DROP move: no endpoint") from exc
        assert self.new_addr is not None
        self.reason = reason
        self.session.state = "MIGRATING"
        timer = threading.Timer(UNUSED_LISTENER_TIMEOUT_S, self._expire_listener, (self.listener,))
        timer.daemon = True
        self._listener_timer = timer
        timer.start()
        epoch = self.session.epoch + 1
        frame = self.session.seal(
            MsgType.MIGRATE_NOTICE,
            body_notice(epoch, self.new_addr[0], self.new_addr[1], self.session.record.recv_seq),
        )
        if frame is None:
            raise MigrationFailed("DROP move: notice was queued")
        LOG.info("MOVE reason=%s port=%s", reason, self.new_addr[1])
        return frame

    def _expire_listener(self, listener: socket.socket | None) -> None:
        if listener is None or self.listener is not listener or self.session.state != "MIGRATING":
            return
        try:
            listener.close()
        except OSError:
            pass
        self.listener = None
        self.new_addr = None
        self.reason = ""
        self.session.state = "ACTIVE"
        self._listener_timer = None
        if self.on_listener_timeout is not None:
            self.on_listener_timeout()

    def _cancel_listener_timer(self) -> None:
        if self._listener_timer is not None:
            self._listener_timer.cancel()
            self._listener_timer = None

    def abandon(self) -> None:
        """Drop our own listener because the initiator's move won."""
        self._cancel_listener_timer()
        if self.listener is not None:
            try:
                self.listener.close()
            except OSError:
                pass
            self.listener = None
        self.new_addr = None
        self.reason = ""
        if self.session.state == "MIGRATING":
            self.session.state = "ACTIVE"

    def prepare_follow(self) -> None:
        """The peer asked to move. Queue chat, and drop a listener we had opened."""
        self.abandon()
        self.session.state = "MIGRATING"

    def complete_as_mover(self, sock: socket.socket) -> None:
        """Accept the dialer's proof, install the epoch, and resend what they missed."""
        self._cancel_listener_timer()
        old_state = self._resume_snapshot()
        self._resume_messages = []
        try:
            sock.settimeout(FIRST_FRAME_TIMEOUT_S)
            handle, n_dialer, proof = parse_resume_req(recv_msg(sock))
            sock.settimeout(RESUME_ABORT_S)
            epoch = self.session.epoch + 1
            expect = epoch_handle(self.session.k_mig, epoch)
            # Cheap check first. A wrong handle is not a proof we spend time comparing past.
            if not tag_ok(expect, handle) or not tag_ok(
                proof_request(self.session.k_mig, epoch, expect, n_dialer), proof
            ):
                raise MigrationFailed("DROP resume: bad proof")
            n_mover = self.rng.nonce()
            my_last = self.session.record.recv_seq
            send_msg(
                sock,
                build_resume_resp(
                    n_mover,
                    proof_response(self.session.k_mig, epoch, expect, n_dialer, n_mover),
                    my_last,
                ),
                timeout=RESUME_ABORT_S,
            )
            self._rekey(epoch, n_mover, n_dialer)
            dialer_last = self._read_until_done(sock)
            self._send_missing_and_done(sock, dialer_last)
            self._succeed(self.new_addr, self.session.me)
            self._commit_resume()
        except MigrationFailed:
            sock.close()
            self._rollback_resume(old_state)
            self.abandon()
            raise
        except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
            sock.close()
            self._rollback_resume(old_state)
            self.abandon()
            raise MigrationFailed("DROP resume: closed") from exc

    def complete_as_dialer(self, addr: tuple[str, int], epoch: int) -> socket.socket:
        """Dial E', prove we still hold K_mig, and resend what the mover missed."""
        old_state = self._resume_snapshot()
        try:
            sock = socket.create_connection(addr, timeout=RESUME_ABORT_S)
        except (OSError, ValueError) as exc:
            self._rollback_resume(old_state)
            raise MigrationFailed("DROP resume: closed") from exc
        self._resume_messages = []
        try:
            sock.settimeout(RESUME_ABORT_S)
            n_dialer = self.rng.nonce()
            handle = epoch_handle(self.session.k_mig, epoch)
            send_msg(
                sock,
                build_resume_req(handle, n_dialer, proof_request(self.session.k_mig, epoch, handle, n_dialer)),
                timeout=RESUME_ABORT_S,
            )
            n_mover, proof, mover_last = parse_resume_resp(recv_msg(sock))
            if not tag_ok(proof_response(self.session.k_mig, epoch, handle, n_dialer, n_mover), proof):
                raise MigrationFailed("DROP resume: bad proof")
            self._rekey(epoch, n_mover, n_dialer)
            self._send_missing_and_done(sock, mover_last)
            self._read_until_done(sock)
            self._succeed(addr, self.session.peer)
            self._commit_resume()
            return sock
        except MigrationFailed:
            sock.close()
            self._rollback_resume(old_state)
            raise
        except (ProtocolError, PeerClosed, OSError, ValueError) as exc:
            sock.close()
            self._rollback_resume(old_state)
            raise MigrationFailed("DROP resume: closed") from exc

    def _resume_snapshot(self) -> _ResumeSnapshot:
        record = self.session.record
        return _ResumeSnapshot(
            handle=record.handle,
            send_keys=record.send_keys,
            recv_keys=record.recv_keys,
            send_seq=record.send_seq,
            recv_seq=record.recv_seq,
            epoch=self.session.epoch,
            state=self.session.state,
            sent_buffer=dict(self.session.sent_buffer),
            out_queue=list(self.session.out_queue),
        )

    def _rollback_resume(self, snapshot: _ResumeSnapshot) -> None:
        self.session.record.handle = snapshot.handle
        self.session.record.send_keys = snapshot.send_keys
        self.session.record.recv_keys = snapshot.recv_keys
        self.session.record.send_seq = snapshot.send_seq
        self.session.record.recv_seq = snapshot.recv_seq
        self.session.epoch = snapshot.epoch
        if snapshot.state == "MIGRATING":
            self.session.state = "ACTIVE"
        self.session.sent_buffer = snapshot.sent_buffer
        self.session.out_queue = snapshot.out_queue
        self._resume_messages = None

    def _commit_resume(self) -> None:
        messages, self._resume_messages = self._resume_messages or [], None
        if self.on_message is not None:
            for body in messages:
                self.on_message(body)

    def on_cut(self) -> socket.socket:
        """The old connection died before the notice finished. Meet on the shared successor."""
        if self.session.state == "ENDED":
            raise MigrationFailed("DROP fallback: session ended")
        owner = self.session.me == self.session.exposed_owner
        self.session.state = "MIGRATING"
        deadline = time.monotonic() + FALLBACK_TOTAL_S
        attempts = [self.fallback_endpoint()]
        if self.session.live_endpoint and self.session.live_endpoint not in attempts:
            attempts.append(self.session.live_endpoint)
        last: Exception | None = None
        epoch = self.session.epoch + 1
        for addr in attempts:
            while time.monotonic() < deadline:
                try:
                    if owner:
                        sock = self._accept_fallback(addr, deadline)
                        self.complete_as_mover(sock)
                    else:
                        sock = self.complete_as_dialer(addr, epoch)
                    LOG.info("MOVE reason=fallback port=%s", addr[1])
                    return sock
                except (MigrationFailed, OSError, PeerClosed, ProtocolError) as exc:
                    last = exc
                    if self.session.state == "ENDED":
                        raise MigrationFailed("MOVE failed: fallback ended") from exc
                    self.session.state = "MIGRATING"
                    # The owner may not be listening yet. A bad proof will not
                    # start working on a retry, so move on to the last port.
                    if isinstance(exc, MigrationFailed) and "bad proof" in exc.reason:
                        break
                    time.sleep(0.05)
        self.session.erase()
        raise MigrationFailed("MOVE failed: fallback ended") from last

    def _accept_fallback(self, addr: tuple[str, int], deadline: float) -> socket.socket:
        listener, bound = open_listener([addr])
        self.listener = listener
        self.new_addr = bound
        listener.settimeout(min(RESUME_ABORT_S, max(0.2, deadline - time.monotonic())))
        try:
            sock, _addr = listener.accept()
        except OSError:
            listener.close()
            self.listener = None
            raise
        return sock

    def _rekey(self, epoch: int, n_mover: bytes, n_dialer: bytes) -> None:
        """New direction keys. Sequence counters are left where they are."""
        ep = epoch_bytes(epoch)
        # Mover's nonce, then the dialer's, on both sides. Role order would
        # fork the keys when the responder is the one who moved.
        epoch_key = kdf(self.session.master, "EPOCH", ep, n_mover, n_dialer)
        a2b = DirKeys(kdf(epoch_key, "enc-A2B"), kdf(epoch_key, "mac-A2B"))
        b2a = DirKeys(kdf(epoch_key, "enc-B2A"), kdf(epoch_key, "mac-B2A"))
        handle = epoch_handle(self.session.k_mig, epoch)
        if self.session.record.send_dir == A2B:
            self.session.record.rekey(handle, a2b, b2a)
        else:
            self.session.record.rekey(handle, b2a, a2b)
        self.session.epoch = epoch

    def _send_missing_and_done(self, sock: socket.socket, peer_last: int) -> None:
        for seq in sorted(self.session.sent_buffer):
            if seq <= peer_last:
                continue
            msg_type, body = self.session.sent_buffer[seq]
            send_msg(sock, self.session.record.frame_at(seq, msg_type, body), timeout=RESUME_ABORT_S)
        stale = [seq for seq in self.session.sent_buffer if seq <= peer_last]
        for seq in stale:
            del self.session.sent_buffer[seq]
        done = self.session.seal(MsgType.RESUME_DONE, body_resume_done(self.session.record.recv_seq))
        if done is None:
            raise MigrationFailed("DROP resume: done was queued")
        send_msg(sock, done, timeout=RESUME_ABORT_S)

    def _read_until_done(self, sock: socket.socket) -> int:
        """Open resent frames, then the peer's RESUME_DONE. An old sequence is skipped."""
        deadline = time.monotonic() + RESUME_ABORT_S
        while time.monotonic() < deadline:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                payload = recv_msg(sock, remaining)
            except TimeoutError:
                continue
            opened = self.session.open_frame(payload)
            if opened is None:
                LOG.info("DROP frame: bad tag or seq")
                continue
            msg_type, body = opened
            if msg_type == MsgType.RESUME_DONE:
                return parse_resume_done(body)
            if msg_type == MsgType.MSG:
                if self._resume_messages is not None:
                    self._resume_messages.append(body)
                elif self.on_message is not None:
                    self.on_message(body)
        raise MigrationFailed("DROP resume: timeout")

    def _succeed(self, addr: tuple[str, int] | None, owner: str) -> None:
        if addr is None:
            raise MigrationFailed("DROP move: no address")
        old = self.session.live_endpoint
        if old is not None:
            self.session.recent.append(old)
            while len(self.session.recent) > SKIP_RECENT_ENDPOINTS:
                self.session.recent.popleft()
        self.session.live_endpoint = addr
        self.session.exposed_owner = owner
        self.session.state = "ACTIVE"
        self.reason = ""

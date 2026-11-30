"""Who is logged in, and in which state (Section 8).

OFFLINE, READY, PENDING, CHATTING. LIST shows READY ids only.
CHAT_REQ reserves both users. ACCEPT issues a fresh 128-bit S1 and moves
both to CHATTING. DECLINE, CANCEL, the 15 s timer, SESSION_END and a
lost socket release that reservation.

Every method takes the lock and returns messages. The caller sends them
after the lock is released. Nothing here reads a socket, and nothing
here looks at a source address.
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

from common.codec import MsgType
from common.messages import (
    ROLE_INITIATOR,
    ROLE_RESPONDER,
    body_cancel_notice,
    body_chat_ok,
    body_notify,
    body_refused,
    body_session_end,
    body_user_list,
)
from common.rng import Rng
from common.timers import CHAT_REQ_LIMIT, CHAT_REQ_WINDOW_S, PENDING_TIMEOUT_S


class UserState(Enum):
    OFFLINE = "OFFLINE"
    READY = "READY"
    PENDING = "PENDING"
    CHATTING = "CHATTING"


@dataclass
class UserRec:
    """One registered user. conn is the live server connection, or None."""

    name: str
    state: UserState
    conn: object | None
    outstanding_req: Optional[bytes] = None
    req_times: deque = field(default_factory=deque)
    session: Optional[bytes] = None
    peer: Optional[str] = None
    # The S1 that just ended. A second SESSION_END for it is a no-op (G10).
    last_session: Optional[bytes] = None


@dataclass
class PendingReq:
    """One reserved pair. The endpoint stays here until ACCEPT or a release."""

    req_id: bytes
    requester: str
    target: str
    e_req: tuple[str, int]
    created: float


@dataclass
class Outbound:
    """A protected frame to send after the broker lock is released."""

    to: str
    msg_type: int
    body: bytes


@dataclass
class BrokerResult:
    log: Optional[str]
    outbound: list[Outbound]


def _quiet() -> BrokerResult:
    return BrokerResult(None, [])


class SessionBroker:
    """The user table. Identity comes from a finished login, never from an address."""

    def __init__(
        self,
        rng: Rng,
        names: list[str],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._rng = rng
        self._clock = clock
        self.lock = threading.Lock()
        self.users = {name: UserRec(name, UserState.OFFLINE, None) for name in names}
        self.pending: dict[bytes, PendingReq] = {}

    def state_of(self, name: str) -> UserState:
        with self.lock:
            rec = self.users.get(name)
            if rec is None:
                return UserState.OFFLINE
            return rec.state

    def session_of(self, name: str) -> Optional[bytes]:
        with self.lock:
            rec = self.users.get(name)
            if rec is None:
                return None
            return rec.session

    def connection(self, name: str):
        """The live connection, or None. Do socket I/O only after this returns."""
        with self.lock:
            rec = self.users.get(name)
            if rec is None or rec.conn is None:
                return None
            return rec.conn

    def login(self, name: str, conn: object) -> bool:
        """OFFLINE -> READY. A second login while the first connection is alive fails.

        # DESIGN CHOICE: G12. A duplicate login is not specified. The second
        # attempt is rejected and the first connection stays up. Call this
        # only after the signature and Fin_C have been checked.
        """
        with self.lock:
            rec = self.users.get(name)
            if rec is None or rec.state != UserState.OFFLINE or rec.conn is not None:
                return False
            rec.state = UserState.READY
            rec.conn = conn
            rec.outstanding_req = None
            rec.session = None
            rec.peer = None
            rec.last_session = None
            return True

    def list_ready(self, asker: str) -> BrokerResult:
        """Ids of other READY users. Endpoints are not part of the result."""
        with self.lock:
            rec = self.users.get(asker)
            if rec is None or rec.state != UserState.READY:
                return BrokerResult(f"DROP LIST: {asker} wrong state", [])
            names = sorted(
                name
                for name, other in self.users.items()
                if name != asker and other.state == UserState.READY
            )
            shown = ", ".join(names) if names else "(none)"
            return BrokerResult(
                f"LIST: {asker} sees {shown}",
                [Outbound(asker, MsgType.USER_LIST, body_user_list(names))],
            )

    def chat_req(self, requester: str, target: str, endpoint: tuple[str, int]) -> BrokerResult:
        """Reserve both users, or refuse, or throttle.

        A well-formed request from a READY user counts toward 5 per minute
        even when the target is busy. A 6th request sends nothing, so the
        throttle is not a second oracle next to CHAT_REFUSED.
        """
        with self.lock:
            rec = self.users.get(requester)
            if rec is None or rec.state != UserState.READY or rec.outstanding_req is not None:
                return BrokerResult(f"DROP CHAT_REQ: {requester} wrong state", [])
            if target == requester or target not in self.users:
                # Unknown and self are refused on the wire the same way as a
                # busy user. Self does not spend the rate limit.
                if target == requester:
                    return BrokerResult(f"DROP CHAT_REQ: {requester} self", [])
            now = self._clock()
            while rec.req_times and now - rec.req_times[0] >= CHAT_REQ_WINDOW_S:
                rec.req_times.popleft()
            if len(rec.req_times) >= CHAT_REQ_LIMIT:
                return BrokerResult(f"CHAT_REQ throttled: {requester}", [])
            rec.req_times.append(now)
            other = self.users.get(target)
            if other is None or other.state != UserState.READY:
                why = "busy" if other is not None and other.state != UserState.OFFLINE else "unavailable"
                return BrokerResult(
                    f"CHAT_REFUSED: {requester} -> {target} {why}",
                    [Outbound(requester, MsgType.CHAT_REFUSED, body_refused(target))],
                )
            req_id = self._fresh_id(self.pending)
            req = PendingReq(req_id, requester, target, endpoint, now)
            self.pending[req_id] = req
            rec.state = UserState.PENDING
            other.state = UserState.PENDING
            rec.outstanding_req = req_id
            other.outstanding_req = req_id
            return BrokerResult(
                f"CHAT_REQ: {requester} -> {target}",
                [Outbound(target, MsgType.CHAT_NOTIFY, body_notify(requester, req_id))],
            )

    def accept(self, target: str, req_id: bytes, endpoint: tuple[str, int]) -> BrokerResult:
        """Matching ACCEPT moves both to CHATTING and issues S1."""
        with self.lock:
            rec = self.users.get(target)
            req = self.pending.get(req_id)
            if (
                rec is None
                or rec.state != UserState.PENDING
                or req is None
                or req.target != target
                or req.req_id != rec.outstanding_req
            ):
                return BrokerResult(f"DROP ACCEPT: {target}", [])
            requester = self.users[req.requester]
            if requester.state != UserState.PENDING:
                return BrokerResult(f"DROP ACCEPT: {target}", [])
            s1 = self._fresh_session()
            self.pending.pop(req_id, None)
            requester.state = UserState.CHATTING
            requester.session = s1
            requester.peer = target
            requester.outstanding_req = None
            requester.last_session = None
            rec.state = UserState.CHATTING
            rec.session = s1
            rec.peer = req.requester
            rec.outstanding_req = None
            rec.last_session = None
            # The requester learns the target's endpoint, and the reverse.
            # S1 is an id and a setup token, not a chat key (Section 8).
            return BrokerResult(
                f"CHAT_OK: {req.requester} {target}",
                [
                    Outbound(
                        req.requester,
                        MsgType.CHAT_OK,
                        body_chat_ok(s1, target, endpoint[0], endpoint[1], ROLE_INITIATOR),
                    ),
                    Outbound(
                        target,
                        MsgType.CHAT_OK,
                        body_chat_ok(s1, req.requester, req.e_req[0], req.e_req[1], ROLE_RESPONDER),
                    ),
                ],
            )

    def decline(self, target: str, req_id: bytes) -> BrokerResult:
        with self.lock:
            req = self._pending_for(target, req_id, as_target=True)
            if req is None:
                return BrokerResult(f"DROP DECLINE: {target}", [])
            # The requester is told the request died. No S1 and no endpoint.
            outbound = self._abort_pending_locked(req, tell_requester=True, tell_target=False)
            return BrokerResult(f"DECLINE: {target} {req.requester}", outbound)

    def cancel(self, requester: str) -> BrokerResult:
        """Empty client CANCEL. The one outstanding request is implied."""
        with self.lock:
            rec = self.users.get(requester)
            if rec is None or rec.outstanding_req is None:
                return BrokerResult(f"DROP CANCEL: {requester}", [])
            req = self.pending.get(rec.outstanding_req)
            if req is None or req.requester != requester:
                return BrokerResult(f"DROP CANCEL: {requester}", [])
            outbound = self._abort_pending_locked(req, tell_requester=False, tell_target=True)
            return BrokerResult(f"CANCEL: {requester} -> {req.target}", outbound)

    def session_end(self, name: str, s1: bytes) -> BrokerResult:
        """Both sides may send SESSION_END. The second copy does nothing (G10)."""
        with self.lock:
            rec = self.users.get(name)
            if rec is None:
                return BrokerResult(f"DROP SESSION_END: {name}", [])
            if rec.state == UserState.CHATTING and rec.session == s1:
                outbound = self._end_chat_locked(rec, tell_peer=True)
                rec.state = UserState.READY
                return BrokerResult(f"SESSION_END: {name}", outbound)
            if rec.last_session == s1:
                return _quiet()
            return BrokerResult(f"DROP SESSION_END: {name}", [])

    def disconnect(self, name: str) -> BrokerResult:
        """The server socket closed.

        The peer of a PENDING or CHATTING user goes back to READY. The user
        whose socket died is OFFLINE, so a later login is a new session.
        # DESIGN CHOICE: G11. A lost server connection ends the chat. The
        # peer is sent SESSION_END. Keeping the chat up without the server
        # is left as an accepted limit, not the default.
        """
        with self.lock:
            rec = self.users.get(name)
            if rec is None or (rec.state == UserState.OFFLINE and rec.conn is None):
                return _quiet()
            outbound: list[Outbound] = []
            log = f"disconnect: {name}"
            if rec.state == UserState.PENDING and rec.outstanding_req is not None:
                req = self.pending.get(rec.outstanding_req)
                if req is not None:
                    tell_requester = req.requester != name
                    tell_target = req.target != name
                    outbound = self._abort_pending_locked(req, tell_requester, tell_target)
                    log = f"disconnect: {name} released pending"
            elif rec.state == UserState.CHATTING and rec.session is not None:
                outbound = self._end_chat_locked(rec, tell_peer=True)
                log = f"disconnect: {name} ended chat"
            rec.state = UserState.OFFLINE
            rec.conn = None
            rec.outstanding_req = None
            rec.session = None
            rec.peer = None
            return BrokerResult(log, outbound)

    def sweep_timeouts(self) -> BrokerResult:
        """PENDING longer than 15 s returns both users to READY."""
        with self.lock:
            now = self._clock()
            expired = [
                req
                for req in self.pending.values()
                if now - req.created >= PENDING_TIMEOUT_S
            ]
            outbound: list[Outbound] = []
            logs = []
            for req in expired:
                logs.append(f"PENDING timeout: {req.requester} -> {req.target}")
                outbound.extend(
                    self._abort_pending_locked(req, tell_requester=True, tell_target=True)
                )
            if not logs:
                return _quiet()
            return BrokerResult("; ".join(logs), outbound)

    def _pending_for(self, name: str, req_id: bytes, as_target: bool) -> Optional[PendingReq]:
        rec = self.users.get(name)
        req = self.pending.get(req_id)
        if rec is None or rec.state != UserState.PENDING or req is None:
            return None
        if rec.outstanding_req != req_id:
            return None
        if as_target and req.target != name:
            return None
        if not as_target and req.requester != name:
            return None
        return req

    def _abort_pending_locked(
        self,
        req: PendingReq,
        tell_requester: bool,
        tell_target: bool,
    ) -> list[Outbound]:
        self.pending.pop(req.req_id, None)
        outbound: list[Outbound] = []
        for name in (req.requester, req.target):
            user = self.users[name]
            if user.state == UserState.PENDING:
                user.state = UserState.READY
            if user.outstanding_req == req.req_id:
                user.outstanding_req = None
        if tell_requester:
            outbound.append(
                Outbound(req.requester, MsgType.CHAT_REFUSED, body_refused(req.target))
            )
        if tell_target:
            outbound.append(
                Outbound(req.target, MsgType.CANCEL, body_cancel_notice(req.req_id))
            )
        return outbound

    def _end_chat_locked(self, rec: UserRec, tell_peer: bool) -> list[Outbound]:
        s1 = rec.session
        peer_name = rec.peer
        rec.session = None
        rec.peer = None
        rec.last_session = s1
        rec.outstanding_req = None
        outbound: list[Outbound] = []
        if peer_name is None or s1 is None:
            return outbound
        peer = self.users.get(peer_name)
        if peer is not None and peer.session == s1:
            peer.state = UserState.READY
            peer.session = None
            peer.peer = None
            peer.last_session = s1
            peer.outstanding_req = None
            if tell_peer:
                outbound.append(
                    Outbound(peer_name, MsgType.SESSION_END, body_session_end(s1))
                )
        return outbound

    def _fresh_id(self, taken: dict) -> bytes:
        # ReqID is 16 bytes, same width as S1. It is only a setup id.
        for _ in range(8):
            candidate = self._rng.nonce()
            if len(candidate) == 16 and candidate not in taken:
                return candidate
        raise RuntimeError("could not draw a fresh id")

    def _fresh_session(self) -> bytes:
        used = {user.session for user in self.users.values() if user.session is not None}
        return self._fresh_id({value: None for value in used})

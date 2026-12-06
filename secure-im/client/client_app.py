"""Command-line client (Sections 8 and 10).

One thread reads the server, one reads the peer, one reads the keyboard.
All three put events on a queue. Only the main thread changes the session,
so the sequence numbers are not updated from two places.

Commands: /list, /chat <name>, /accept, /decline, /end, /quit.
Any other line is a chat message.
"""

from __future__ import annotations

import argparse
import json
import queue
import socket
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from attack.flood import run_showcase_flood
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from client.chat_session import ChatSession, take_text
from client.handshake_login import LoginFailed, ServerChannel, login
from client.handshake_p2p import (
    HandshakeRejected,
    S1Ticket,
    initiator_handshake,
    open_listener,
    responder_handshake,
)
from client.migration import MigrationController, MigrationFailed, body_ack, parse_notice
from client.monitor import Monitor, classify_stray, note_peer_frame
from client.scorer import MoveBudget, RiskScorer
from common.codec import MsgType
from common.errors import ProtocolError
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
from common.timers import (
    HANDSHAKE_TIMEOUT_S,
    RESUME_ABORT_S,
    S1_EXPIRY_S,
    STRAY_QUEUE_CAP,
    STRAY_WORKER_COUNT,
    WARMUP_CONN_CAP,
)
from common.transport import PeerClosed, recv_msg, send_msg

SPAM_DEMO_MESSAGE_COUNT = 200
SPAM_DEMO_STEP_S = 0.1


@dataclass
class _StrayPool:
    work: queue.Queue[socket.socket]
    monitor: Monitor
    generation: int
    busy: int = 0
    enqueued_at: deque[float] = field(default_factory=deque)
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class _SpamDemoRun:
    run_id: int
    next_number: int = 1
    submitted: int = 0


@dataclass
class _FloodStartRequest:
    run_id: int
    mode: str
    reply: queue.Queue[tuple[bool, str]]
    cancelled: threading.Event


@dataclass
class _FloodDemoRun:
    run_id: int
    mode: str
    endpoint: tuple[str, int]
    cancelled: threading.Event = field(default_factory=threading.Event)
    reason: str | None = None
    worker: threading.Thread | None = None
    attempted: int = 0
    opened: int = 0
    finished: bool = False


class ClientApp:
    def __init__(
        self,
        name: str,
        private_key: RSAPrivateKey,
        publics: dict[str, RSAPublicKey],
        pool: list[tuple[str, int]],
        host: str,
        port: int,
        rng: Rng,
        *,
        external_control: bool = False,
        event_handler: Callable[[str, dict[str, object]], None] | None = None,
    ) -> None:
        self.name = name
        self.private_key = private_key
        self.publics = publics
        self.pool = pool
        self.host = host
        self.port = port
        self.rng = rng
        self.external_control = external_control
        self.event_handler = event_handler
        self.events: queue.Queue = queue.Queue()
        self.server: ServerChannel | None = None
        self.chat: ChatSession | None = None
        self.peer_sock: socket.socket | None = None
        self.listener: socket.socket | None = None
        self.listen_addr: tuple[str, int] | None = None
        self.pending: tuple[str, bytes] | None = None
        self.ending = False
        self.sent_session_end = False
        self.controller: MigrationController | None = None
        self.monitor: Monitor | None = None
        self.scorer: RiskScorer | None = None
        self.budget = MoveBudget()
        self._stray_pool: _StrayPool | None = None
        self._expose_gen = 0
        self.schedule_period = 120.0
        self.stream: list[int] = []
        self._generation = 0
        self._quit_after_end = False
        self._stop = threading.Event()
        self._spam_demo_run: _SpamDemoRun | None = None
        self._spam_demo_timer: threading.Timer | None = None
        self._flood_demo_run: _FloodDemoRun | None = None

    def run(self) -> None:
        try:
            self.server = login(self.host, self.port, self.name, self.private_key, self.rng)
        except (LoginFailed, OSError, ProtocolError) as exc:
            self._emit("connection_failed", user=self.name, reason=type(exc).__name__)
            return
        self.server.sock.settimeout(None)
        print(f"logged in as {self.name}")
        self._emit("connected", user=self.name)
        print("commands: /list  /chat <name>  /accept  /decline  /move  /spam 200  /check 200  /end  /quit")
        threading.Thread(target=self._read_server, name="server-reader", daemon=True).start()
        if not self.external_control:
            threading.Thread(target=self._read_stdin, name="stdin", daemon=True).start()
        threading.Thread(target=self._scheduler, name="scheduler", daemon=True).start()
        threading.Thread(target=self._risk_loop, name="risk", daemon=True).start()
        try:
            while not self._stop.is_set():
                try:
                    self._dispatch(self.events.get(timeout=0.1))
                except queue.Empty:
                    continue
        finally:
            self._finish_spam_demo(cancelled=True, reason="client stopped")
            self._close()
            self._emit("disconnected", user=self.name)

    def submit_command(self, command: str) -> bool:
        """Queue one supported CLI command for the session-owning thread."""
        if not self.external_control or self._stop.is_set():
            return False
        self.events.put(("line", command))
        return True

    def submit_message(self, text: str) -> bool:
        """Queue chat text without interpreting it as a CLI command."""
        if not self.external_control or self._stop.is_set():
            return False
        self.events.put(("message-out", text))
        return True

    def submit_spam_demo(self, run_id: int) -> bool:
        """Queue the fixed-size numbered showcase stream."""
        if not self.external_control or self._stop.is_set():
            return False
        self.events.put(("spam-demo-start", run_id))
        return True

    def request_flood_demo(self, run_id: int, mode: str, timeout: float = 2.0) -> tuple[bool, str]:
        """Ask the session thread to target its current exposed local endpoint."""
        if not self.external_control or self._stop.is_set():
            return False, "The client is not available"
        reply: queue.Queue[tuple[bool, str]] = queue.Queue(maxsize=1)
        cancelled = threading.Event()
        request = _FloodStartRequest(run_id, mode, reply, cancelled)
        self.events.put(("flood-demo-start", request))
        try:
            return reply.get(timeout=timeout)
        except queue.Empty:
            cancelled.set()
            self.events.put(("flood-demo-cancel", (run_id, "The start request timed out")))
            return False, "The client did not confirm an active exposed endpoint"

    def stop(self) -> None:
        self._stop.set()
        if self._spam_demo_timer is not None:
            self._spam_demo_timer.cancel()
        self._cancel_flood_demo("Client stopped")
        self.events.put(("eof", ""))

    def _emit(self, kind: str, **data: object) -> None:
        if self.event_handler is not None:
            self.event_handler(kind, data)

    def _dispatch(self, item: tuple) -> None:
        kind, data = item
        if kind == "line":
            self._on_line(data)
        elif kind == "message-out":
            self._say(data)
        elif kind == "spam-demo-start":
            self._start_spam_demo(data)
        elif kind == "spam-demo-step":
            self._step_spam_demo(data)
        elif kind == "flood-demo-start":
            self._start_flood_demo(data)
        elif kind == "flood-demo-finished":
            self._finish_flood_demo(data)
        elif kind == "flood-demo-cancel":
            run_id, reason = data
            if self._flood_demo_run is not None and self._flood_demo_run.run_id == run_id:
                self._cancel_flood_demo(reason)
        elif kind == "server":
            self._on_server(data)
        elif kind == "peer":
            self._on_peer(data)
        elif kind == "peer-closed":
            if data == self._generation:
                self._peer_lost()
        elif kind == "move":
            self._on_move(data)
        elif kind == "move-timeout":
            self._move_aborted()
        elif kind == "eof":
            self._stop.set()

    def _start_spam_demo(self, run_id: int) -> None:
        if self._spam_demo_run is not None:
            self._emit(
                "spam_demo_finished",
                user=self.name,
                demo_id=run_id,
                expected=SPAM_DEMO_MESSAGE_COUNT,
                submitted=0,
                cancelled=True,
                reason="Another stream is already running",
            )
            return
        if self.chat is None or self.chat.state not in ("ACTIVE", "MIGRATING") or self.peer_sock is None:
            self._emit(
                "spam_demo_finished",
                user=self.name,
                demo_id=run_id,
                expected=SPAM_DEMO_MESSAGE_COUNT,
                submitted=0,
                cancelled=True,
                reason="No active chat",
            )
            return
        self._spam_demo_run = _SpamDemoRun(run_id)
        self._emit(
            "spam_demo_started",
            user=self.name,
            demo_id=run_id,
            expected=SPAM_DEMO_MESSAGE_COUNT,
        )
        self.events.put(("spam-demo-step", run_id))

    def _step_spam_demo(self, run_id: int) -> None:
        run = self._spam_demo_run
        if run is None or run.run_id != run_id:
            return
        self._spam_demo_timer = None
        if (
            self.chat is None
            or self.chat.state not in ("ACTIVE", "MIGRATING")
            or self.peer_sock is None
        ):
            self._finish_spam_demo(cancelled=True, reason="Chat ended")
            return
        if not self._say(f"msg {run.next_number}", demo_id=run_id):
            self._finish_spam_demo(cancelled=True, reason="A message could not be submitted")
            return
        run.submitted += 1
        if run.submitted == SPAM_DEMO_MESSAGE_COUNT:
            self._finish_spam_demo(cancelled=False, reason=None)
            return
        run.next_number += 1
        timer = threading.Timer(
            SPAM_DEMO_STEP_S,
            self.events.put,
            args=(("spam-demo-step", run_id),),
        )
        timer.daemon = True
        self._spam_demo_timer = timer
        timer.start()

    def _finish_spam_demo(self, *, cancelled: bool, reason: str | None) -> None:
        run, self._spam_demo_run = self._spam_demo_run, None
        timer, self._spam_demo_timer = self._spam_demo_timer, None
        if timer is not None:
            timer.cancel()
        if run is not None:
            self._emit(
                "spam_demo_finished",
                user=self.name,
                demo_id=run.run_id,
                expected=SPAM_DEMO_MESSAGE_COUNT,
                submitted=run.submitted,
                cancelled=cancelled,
                reason=reason,
            )

    def _start_flood_demo(self, request: _FloodStartRequest) -> None:
        def reply(accepted: bool, reason: str) -> None:
            try:
                request.reply.put_nowait((accepted, reason))
            except queue.Full:
                return

        if request.cancelled.is_set() or self._stop.is_set():
            reply(False, "The request was cancelled")
            return
        if request.mode not in ("conn", "garbage"):
            reply(False, "Only connection and garbage modes are available")
            return
        if self._flood_demo_run is not None:
            reply(False, "A flood demo is already running")
            return
        endpoint = self.listen_addr
        listener = self.listener
        if (
            self.chat is None
            or self.chat.state != "ACTIVE"
            or self.chat.exposed_owner != self.name
            or listener is None
            or endpoint is None
            or endpoint[0] != "127.0.0.1"
            or endpoint not in self.pool
            or self._stray_pool is None
        ):
            reply(False, "No active exposed chat endpoint")
            return
        try:
            bound = listener.getsockname()[:2]
        except OSError:
            reply(False, "No active exposed chat endpoint")
            return
        if bound != endpoint:
            reply(False, "The exposed endpoint changed")
            return

        run = _FloodDemoRun(request.run_id, request.mode, endpoint)
        worker = threading.Thread(
            target=self._run_flood_demo,
            args=(run,),
            name=f"showcase-flood-{self.name.lower()}",
            daemon=True,
        )
        run.worker = worker
        self._flood_demo_run = run
        try:
            worker.start()
        except RuntimeError:
            self._flood_demo_run = None
            reply(False, "The local flood demo could not start")
            return
        self._emit(
            "flood_demo_started",
            user=self.name,
            demo_id=request.run_id,
            mode=request.mode,
        )
        reply(True, "")

    def _run_flood_demo(self, run: _FloodDemoRun) -> None:
        run.attempted, run.opened = run_showcase_flood(
            run.endpoint[1], run.mode, run.cancelled
        )
        run.finished = True
        self.events.put(
            (
                "flood-demo-finished",
                (
                    run.run_id,
                    run.mode,
                    run.attempted,
                    run.opened,
                    run.cancelled.is_set(),
                    run.reason,
                ),
            )
        )

    def _finish_flood_demo(self, result: tuple) -> None:
        run = self._flood_demo_run
        run_id, mode, attempted, opened, cancelled, reason = result
        if run is None or run.run_id != run_id:
            return
        self._flood_demo_run = None
        self._emit(
            "flood_demo_finished",
            user=self.name,
            demo_id=run_id,
            mode=mode,
            attempted=attempted,
            opened=opened,
            cancelled=cancelled,
            reason=reason,
        )

    def _cancel_flood_demo(self, reason: str) -> None:
        run = self._flood_demo_run
        if run is not None and not run.finished:
            run.reason = reason
            run.cancelled.set()

    def _drain_ready(self) -> None:
        """Handle events already queued, so a move can land between spam messages."""
        while True:
            try:
                item = self.events.get_nowait()
            except queue.Empty:
                return
            self._dispatch(item)

    def _scheduler(self) -> None:
        """The exposed-endpoint owner moves on a timer. The other client ignores the tick."""
        while not self._stop.is_set():
            if self.controller is None or self.chat is None:
                if self._stop.wait(0.5):
                    return
                continue
            delay = self.controller.next_delay(self.schedule_period)
            if self._stop.wait(delay):
                return
            self.events.put(("move", "scheduled"))

    def _risk_loop(self) -> None:
        """Once a second, score the exposed port. Two hot seconds ask for a move."""
        while not self._stop.is_set():
            if self._stop.wait(1.0):
                return
            monitor = self.monitor
            scorer = self.scorer
            chat = self.chat
            if monitor is None or scorer is None or chat is None or chat.exposed_owner != self.name:
                continue
            sample = monitor.roll()
            score = scorer.update(sample)
            self._emit(
                "risk_sample",
                user=self.name,
                c=sample.c,
                i=sample.i,
                u=sample.u,
                p=sample.p,
                score=score,
            )
            print(f"RISK c={sample.c} i={sample.i} u={sample.u} p={sample.p:.2f} R={score:.2f}")
            if chat.state != "ACTIVE" or not scorer.should_move():
                continue
            if not self.budget.permit():
                monitor.accept_cap = self.budget.accept_cap
                print("MOVE blocked: cooldown or budget")
                continue
            self.events.put(("move", "risk"))

    def _read_stdin(self) -> None:
        while not self._stop.is_set():
            line = sys.stdin.readline()
            if line == "":
                self.events.put(("eof", ""))
                return
            self.events.put(("line", line.rstrip("\n")))

    def _read_server(self) -> None:
        assert self.server is not None
        try:
            while not self._stop.is_set():
                payload = recv_msg(self.server.sock)
                self.events.put(("server", payload))
        except (PeerClosed, OSError, ProtocolError):
            self.events.put(("eof", ""))

    def _read_peer(self, sock: socket.socket, generation: int) -> None:
        try:
            while not self._stop.is_set() and self._generation == generation:
                payload = recv_msg(sock)
                self.events.put(("peer", payload))
        except (PeerClosed, OSError, ProtocolError):
            self.events.put(("peer-closed", generation))

    def _on_line(self, line: str) -> None:
        if line == "/quit":
            if self.chat is not None and self.chat.state == "ACTIVE":
                self._begin_end()
                self._quit_after_end = True
                return
            self._stop.set()
            return
        if line == "/list":
            self._server_send(MsgType.LIST, b"")
            return
        if line.startswith("/chat "):
            self._request(line.split(maxsplit=1)[1].strip())
            return
        if line == "/accept":
            self._accept()
            return
        if line == "/decline":
            self._decline()
            return
        if line == "/end":
            self._begin_end()
            return
        if line == "/move":
            self._on_move("manual")
            return
        if line.startswith("/spam"):
            parts = line.split()
            count = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 200
            self._spam(count)
            return
        if line.startswith("/check"):
            parts = line.split()
            count = int(parts[1]) if len(parts) == 2 and parts[1].isdigit() else 200
            self._check(count)
            return
        if line == "":
            return
        self._say(line)

    def _request(self, peer: str) -> None:
        if peer == "" or peer not in self.publics:
            print("unknown user")
            return
        if self.chat is not None:
            print("already in a chat")
            return
        try:
            _sock, addr = self._ensure_listener()
        except ProtocolError:
            print("no local endpoint")
            return
        assert self.listen_addr is not None
        self._server_send(MsgType.CHAT_REQ, body_chat_req(peer, addr[0], addr[1]))
        self._emit("request_sent", user=self.name, peer=peer)
        print(f"request sent to {peer}")

    def _accept(self) -> None:
        if self.pending is None:
            print("no request")
            return
        try:
            _sock, addr = self._ensure_listener()
        except ProtocolError:
            print("no local endpoint")
            return
        _name, req_id = self.pending
        self._server_send(MsgType.ACCEPT, body_accept(req_id, addr[0], addr[1]))
        self._emit("request_answered", user=self.name, action="accepted", peer=_name)
        print("accept sent")

    def _decline(self) -> None:
        if self.pending is None:
            print("no request")
            return
        _name, req_id = self.pending
        self.pending = None
        self._server_send(MsgType.DECLINE, body_decline(req_id))
        self._emit("request_answered", user=self.name, action="declined", peer=_name)
        print("declined")

    def _say(self, text: str, *, demo_id: int | None = None) -> bool:
        if self.chat is None or self.chat.state == "ENDED" or self.peer_sock is None:
            print("no chat")
            return False
        try:
            body = text.encode("utf-8")
            take_text(body)
            frame = self.chat.seal(MsgType.MSG, body)
            if frame is not None:
                send_msg(self.peer_sock, frame)
        except (OSError, ProtocolError) as exc:
            print(f"not sent: {exc}")
            return False
        message = {
            "user": self.name,
            "sender": self.name,
            "direction": "sent",
            "text": text,
            "sequence": self.chat.record.send_seq,
        }
        if demo_id is not None:
            message["demo_id"] = demo_id
        self._emit("message", **message)
        return True

    def _spam(self, count: int) -> None:
        """Send msg 1 .. msg N. A move in the middle has to keep every number."""
        for number in range(1, count + 1):
            self._drain_ready()
            self._say(f"msg {number}")
            time.sleep(0.1)

    def _check(self, count: int) -> None:
        expected = list(range(1, count + 1))
        if self.stream == expected:
            print(f"check {count}: every message once, in order")
            return
        print(f"check {count}: got {len(self.stream)} messages, wanted {count}")

    def _on_move(self, reason: str) -> None:
        if self.chat is None or self.controller is None or self.peer_sock is None:
            if reason == "manual":
                print("no chat")
            return
        if reason in ("scheduled", "risk") and self.chat.exposed_owner != self.name:
            return
        if self.chat.state != "ACTIVE":
            return
        if reason == "risk" and not self.budget.permit():
            if self.monitor is not None:
                self.monitor.accept_cap = self.budget.accept_cap
            print("MOVE blocked: cooldown or budget")
            return
        try:
            frame = self.controller.begin(reason)
        except MigrationFailed as exc:
            print(exc.reason)
            return
        if reason == "risk":
            self.budget.mark()
            windows = ",".join(f"{value:.2f}" for value in self.scorer.windows()) if self.scorer else ""
            score = self.scorer.last_r if self.scorer else 0.0
            print(f"MOVE reason=risk R={score:.2f} windows=[{windows}]")
        if self.chat.exposed_owner == self.name:
            self._suspend_exposed_listener()
        send_msg(self.peer_sock, frame)
        assert self.controller.new_addr is not None
        self._emit(
            "migration_started",
            user=self.name,
            reason=reason,
            port=self.controller.new_addr[1],
            epoch=self.chat.epoch + 1,
        )
        print(f"MOVE reason={reason} port={self.controller.new_addr[1]}")

    def _begin_end(self) -> None:
        if self.chat is None or self.chat.state != "ACTIVE" or self.peer_sock is None:
            print("no chat")
            return
        send_msg(self.peer_sock, self.chat.seal(MsgType.END, b""))
        self.ending = True
        self._emit("ending", user=self.name)

    def _on_server(self, payload: bytes) -> None:
        assert self.server is not None
        opened = self.server.record.open(payload)
        if opened is None:
            print("DROP frame: bad tag")
            return
        msg_type, body = opened
        if msg_type == MsgType.USER_LIST:
            names = parse_user_list(body)
            self._emit("user_list", user=self.name, users=names)
            print("ready: " + (", ".join(names) if names else "(none)"))
            return
        if msg_type == MsgType.CHAT_NOTIFY:
            requester, req_id = parse_notify(body)
            self.pending = (requester, req_id)
            self._emit("incoming_request", user=self.name, peer=requester)
            print(f"incoming chat from {requester}. type /accept or /decline")
            return
        if msg_type == MsgType.CHAT_REFUSED:
            peer = parse_refused(body)
            self._emit("request_refused", user=self.name, peer=peer)
            print(f"refused by {peer}")
            return
        if msg_type == MsgType.CANCEL:
            req_id = parse_cancel_notice(body)
            self._emit("request_canceled", user=self.name)
            print(f"request {req_id.hex()} cancelled")
            self.pending = None
            return
        if msg_type == MsgType.CHAT_OK:
            self._on_chat_ok(body)
            return
        if msg_type == MsgType.SESSION_END:
            ended = parse_session_end(body)
            if self.chat is not None and self.chat.s1 == ended:
                # The peer already told the server. Tell it too. A repeat is ignored.
                self._notify_server_end(self._finish_local("session ended") or ended)
            return
        print(f"DROP frame: unexpected type {msg_type}")

    def _on_chat_ok(self, body: bytes) -> None:
        s1, peer, host, port, role = parse_chat_ok(body)
        self.pending = None
        peer_pub = self.publics.get(peer)
        if peer_pub is None:
            self._emit("chat_failed", user=self.name, peer=peer)
            print("DROP CHAT_OK: unknown peer")
            return
        sock: socket.socket | None = None
        try:
            if role == ROLE_INITIATOR:
                sock = socket.create_connection((host, port), timeout=HANDSHAKE_TIMEOUT_S)
                sock.settimeout(None)
                session = initiator_handshake(
                    sock, s1, self.name, peer, self.private_key, peer_pub, self.pool, self.rng
                )
            elif role == ROLE_RESPONDER:
                if self.listener is None:
                    self._emit("chat_failed", user=self.name, peer=peer)
                    print("DROP CHAT_OK: no listener")
                    return
                self.listener.settimeout(S1_EXPIRY_S)
                # The source address is not an identity. The handshake is.
                sock, _addr = self.listener.accept()
                self.listener.settimeout(None)
                sock.settimeout(None)
                ticket = S1Ticket(s1, peer, self.name)
                session = responder_handshake(
                    sock, ticket, self.private_key, peer_pub, self.pool, self.rng
                )
            else:
                self._emit("chat_failed", user=self.name, peer=peer)
                print("DROP CHAT_OK: bad role")
                return
        except (HandshakeRejected, OSError, ProtocolError) as exc:
            self._emit("chat_failed", user=self.name, peer=peer)
            print(f"handshake failed: {exc}")
            if sock is not None:
                sock.close()
            return
        sock.settimeout(None)
        self.chat = session
        self.controller = MigrationController(session, self.rng)
        self.controller.on_message = self._deliver_chat
        self.controller.on_listener_timeout = lambda: self.events.put(("move-timeout", None))
        # The live port is the one the initiator dialed: the responder's listener.
        if role == ROLE_INITIATOR:
            session.live_endpoint = (host, port)
        else:
            session.live_endpoint = self.listen_addr
        self.stream = []
        self.peer_sock = sock
        self.ending = False
        self.sent_session_end = False
        self._generation += 1
        threading.Thread(
            target=self._read_peer,
            args=(sock, self._generation),
            name="peer-reader",
            daemon=True,
        ).start()
        self._emit("chat_ready", user=self.name, peer=peer)
        print(f"chat ready with {peer}")
        self._arm_exposed()

    def _deliver_chat(self, body: bytes) -> None:
        try:
            text = take_text(body)
        except ProtocolError:
            print("DROP frame: bad chat text")
            return
        if text.startswith("msg "):
            number = text[4:]
            if number.isdigit():
                self.stream.append(int(number))
        peer = self.chat.peer if self.chat is not None else "?"
        self._emit(
            "message",
            user=self.name,
            sender=peer,
            direction="received",
            text=text,
            sequence=self.chat.record.recv_seq if self.chat is not None else 0,
        )
        print(f"{peer}: {text}")

    def _on_peer(self, payload: bytes) -> None:
        if self.chat is None or self.chat.state == "ENDED":
            print("DROP frame: session ended")
            return
        opened = self.chat.open_frame(payload)
        if opened is None:
            # A frame that does not open is not valid peer traffic (Section 13).
            note_peer_frame(self.monitor, opened)
            print("DROP frame: bad tag")
            return
        msg_type, body = opened
        if msg_type == MsgType.MSG:
            self._deliver_chat(body)
            return
        if msg_type == MsgType.MIGRATE_NOTICE:
            self._on_notice(body)
            return
        if msg_type == MsgType.MIGRATE_ACK:
            if self.chat.state == "MIGRATING" and self.controller is not None and self.controller.listener is not None:
                self._finish_as_mover()
            return
        if msg_type == MsgType.RESUME_DONE:
            return
        if msg_type == MsgType.END:
            if self.peer_sock is not None:
                send_msg(self.peer_sock, self.chat.seal(MsgType.END_ACK, b""))
            self._notify_server_end(self._finish_local("session ended"))
            return
        if msg_type == MsgType.END_ACK and self.ending:
            self._notify_server_end(self._finish_local("session ended"))
            return
        print(f"DROP frame: unexpected type {msg_type}")

    def _on_notice(self, body: bytes) -> None:
        if self.controller is None or self.chat is None or self.peer_sock is None:
            return
        try:
            epoch, host, port, _last = parse_notice(body)
        except (ProtocolError, UnicodeError):
            print("DROP notice: bad fields")
            return
        if epoch != self.chat.epoch + 1:
            print("DROP notice: bad epoch")
            return
        # The frame is already counted. Ignoring it still keeps the sequence aligned.
        if self.controller.notice_action() == "ignore":
            self._emit("migration_ignored", user=self.name, epoch=epoch)
            print("DROP notice: initiator move wins")
            return
        self._emit("migration_notice", user=self.name, port=port, epoch=epoch)
        self.controller.prepare_follow()
        if self.chat.exposed_owner == self.name:
            self._suspend_exposed_listener()
        ack = self.chat.seal(MsgType.MIGRATE_ACK, body_ack(self.chat.record.recv_seq))
        if ack is None:
            return
        send_msg(self.peer_sock, ack)
        try:
            sock = self.controller.complete_as_dialer((host, port), epoch)
        except MigrationFailed as exc:
            print(f"move failed: {exc.reason}")
            self._move_aborted()
            return
        self._adopt(sock, keep_listener=False)
        port_now = self.chat.live_endpoint[1] if self.chat and self.chat.live_endpoint else port
        print(f"chat resumed on port {port_now}")

    def _finish_as_mover(self) -> None:
        if self.controller is None or self.controller.listener is None or self.chat is None:
            return
        self.controller.listener.settimeout(RESUME_ABORT_S)
        try:
            sock, _addr = self.controller.listener.accept()
            self.controller.complete_as_mover(sock)
        except (MigrationFailed, OSError, ProtocolError) as exc:
            if self.chat.state == "MIGRATING":
                self.controller.abandon()
            print(f"move failed: {exc}")
            self._move_aborted()
            return
        self._adopt(sock, keep_listener=True)
        port_now = self.chat.live_endpoint[1] if self.chat and self.chat.live_endpoint else 0
        print(f"chat resumed on port {port_now}")

    def _adopt(self, sock: socket.socket, keep_listener: bool) -> None:
        """Read the new connection, drop the old one, and send chat queued during the move."""
        old_peer = self.peer_sock
        old_listener = self.listener
        if keep_listener and self.controller is not None:
            self.listener = self.controller.listener
            self.listen_addr = self.controller.new_addr
        else:
            self.listener = None
            self.listen_addr = None
        if old_listener is not None and old_listener is not self.listener:
            try:
                old_listener.close()
            except OSError:
                pass
        self._generation += 1
        self.peer_sock = sock
        sock.settimeout(None)
        threading.Thread(
            target=self._read_peer,
            args=(sock, self._generation),
            name="peer-reader",
            daemon=True,
        ).start()
        if old_peer is not None and old_peer is not sock:
            try:
                old_peer.close()
            except OSError:
                pass
        if self.chat is not None:
            for frame in self.chat.flush_out_queue():
                send_msg(sock, frame)
        if self.chat is not None and self.chat.epoch > 0:
            self._emit(
                "migration_completed",
                user=self.name,
                port=self.chat.live_endpoint[1] if self.chat.live_endpoint else 0,
                epoch=self.chat.epoch,
            )
        self._arm_exposed()

    def _arm_exposed(self) -> None:
        """Watch the listener only while this client owns the exposed port."""
        if self._stray_pool is not None:
            self._disarm_exposed()
        self._expose_gen += 1
        if self.chat is None or self.listener is None or self.chat.exposed_owner != self.name:
            self.monitor = None
            self.scorer = None
            return
        # A new port starts clean. The cooldown still remembers recent risk moves.
        self.monitor = Monitor()
        self.monitor.accept_cap = self.budget.accept_cap
        self.scorer = RiskScorer()
        if self.listen_addr is not None:
            print(f"watching {self.listen_addr[0]}:{self.listen_addr[1]}")
        try:
            self.listener.listen(WARMUP_CONN_CAP)
        except OSError:
            pass
        generation = self._expose_gen
        pool = _StrayPool(queue.Queue(maxsize=STRAY_QUEUE_CAP), self.monitor, generation)
        self._stray_pool = pool
        for _ in range(STRAY_WORKER_COUNT):
            threading.Thread(
                target=self._stray_worker,
                args=(pool,),
                name="stray-worker",
                daemon=True,
            ).start()
        threading.Thread(
            target=self._accept_exposed,
            args=(self.listener, generation),
            name="exposed-accept",
            daemon=True,
        ).start()

    def _disarm_exposed(self) -> None:
        """Stop the old endpoint's accept loop while a move is in progress."""
        self._cancel_flood_demo("The exposed endpoint is moving")
        self._expose_gen += 1
        self.monitor = None
        self.scorer = None
        pool, self._stray_pool = self._stray_pool, None
        if pool is not None:
            with pool.lock:
                while True:
                    try:
                        sock = pool.work.get_nowait()
                    except queue.Empty:
                        break
                    self._drop_stray(sock)
                    pool.work.task_done()
                pool.enqueued_at.clear()
                pool.monitor.set_workload(0, pool.busy)

    def _suspend_exposed_listener(self) -> None:
        self._disarm_exposed()
        if self.listener is not None:
            try:
                self.listener.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self.listener.close()
            except OSError:
                pass
            self.listener = None
            self.listen_addr = None

    def _move_aborted(self) -> None:
        """Resume queued chat and monitoring on the still-live old endpoint."""
        if self.chat is None or self.chat.state != "ACTIVE":
            return
        self._emit("migration_aborted", user=self.name, epoch=self.chat.epoch)
        if self.peer_sock is not None:
            for frame in self.chat.flush_out_queue():
                send_msg(self.peer_sock, frame)
        if self.chat.exposed_owner == self.name and self._stray_pool is None:
            if self.listener is None and self.chat.live_endpoint is not None:
                try:
                    self.listener, self.listen_addr = open_listener([self.chat.live_endpoint])
                except (OSError, ProtocolError) as exc:
                    print(f"move failed: old listener could not be restored: {exc}")
                    return
            self._arm_exposed()

    def _accept_exposed(self, listener: socket.socket, generation: int) -> None:
        while not self._stop.is_set() and generation == self._expose_gen:
            try:
                listener.settimeout(1.0)
                sock, _addr = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self._take_stray(sock, generation)

    def _take_stray(self, sock: socket.socket, generation: int) -> None:
        pool = self._stray_pool
        if pool is None or pool.generation != generation or generation != self._expose_gen:
            sock.close()
            return
        # The source address is not consulted. Any socket here is not the peer.
        pool.monitor.on_new_conn(False)
        rejected = False
        with pool.lock:
            if pool.busy + pool.work.qsize() >= pool.monitor.accept_cap:
                rejected = True
            else:
                try:
                    pool.work.put_nowait(sock)
                except queue.Full:
                    rejected = True
                else:
                    pool.enqueued_at.append(time.monotonic())
                    oldest = pool.enqueued_at[0] if pool.enqueued_at else None
                    pool.monitor.set_workload(pool.work.qsize(), pool.busy, oldest)
        if rejected:
            self._drop_stray(sock)

    def _stray_worker(self, pool: _StrayPool) -> None:
        while not self._stop.is_set() and pool.generation == self._expose_gen:
            with pool.lock:
                if pool.generation != self._expose_gen:
                    return
                try:
                    sock = pool.work.get_nowait()
                except queue.Empty:
                    sock = None
                if sock is not None:
                    pool.enqueued_at.popleft()
                    pool.busy += 1
                    oldest = pool.enqueued_at[0] if pool.enqueued_at else None
                    pool.monitor.set_workload(pool.work.qsize(), pool.busy, oldest)
            if sock is None:
                self._stop.wait(0.05)
                continue
            try:
                classify_stray(pool.monitor, sock)
            finally:
                self._drop_stray(sock)
                with pool.lock:
                    pool.busy -= 1
                    oldest = pool.enqueued_at[0] if pool.enqueued_at else None
                    pool.monitor.set_workload(pool.work.qsize(), pool.busy, oldest)
                pool.work.task_done()

    def _drop_stray(self, sock: socket.socket) -> None:
        try:
            sock.close()
        except OSError:
            pass

    def _peer_lost(self) -> None:
        if self.chat is None or self.chat.state == "ENDED":
            return
        if self.controller is None:
            self._notify_server_end(self._finish_local("peer closed"))
            return
        self._emit("fallback_started", user=self.name, epoch=self.chat.epoch + 1)
        try:
            sock = self.controller.on_cut()
        except MigrationFailed as exc:
            print(exc.reason)
            self._notify_server_end(self._finish_local("session ended"))
            return
        keep = self.chat is not None and self.chat.exposed_owner == self.name
        self._adopt(sock, keep_listener=keep)
        port_now = self.chat.live_endpoint[1] if self.chat and self.chat.live_endpoint else 0
        print(f"chat resumed on port {port_now}")

    def _finish_local(self, text: str) -> bytes | None:
        """Drop the chat keys and return S1 so the server can be told."""
        self._finish_spam_demo(cancelled=True, reason="Chat ended")
        self._cancel_flood_demo("Chat ended")
        s1 = None
        had_chat = self.chat is not None
        if self.chat is not None:
            s1 = self.chat.s1
            if self.chat.state != "ENDED":
                self.chat.erase()
        if had_chat:
            self._emit("chat_ended", user=self.name)
        self.chat = None
        self.controller = None
        self.monitor = None
        self.scorer = None
        self._expose_gen += 1
        self.ending = False
        if self.peer_sock is not None:
            try:
                self.peer_sock.close()
            except OSError:
                pass
            self.peer_sock = None
        print(text)
        if self._quit_after_end:
            self._stop.set()
        return s1

    def _notify_server_end(self, s1: bytes | None) -> None:
        """SESSION_END on the server channel. The server ignores a duplicate."""
        if s1 is None or self.sent_session_end or self.server is None:
            return
        self._server_send(MsgType.SESSION_END, body_session_end(s1))
        self.sent_session_end = True

    def _server_send(self, msg_type: int, body: bytes) -> None:
        assert self.server is not None
        send_msg(self.server.sock, self.server.record.seal(msg_type, body))

    def _ensure_listener(self) -> tuple[socket.socket, tuple[str, int]]:
        if self.listener is not None and self.listen_addr is not None:
            return self.listener, self.listen_addr
        sock, addr = open_listener(self.pool)
        self.listener = sock
        self.listen_addr = addr
        return sock, addr

    def _close(self) -> None:
        self._cancel_flood_demo("Client stopped")
        if self._spam_demo_timer is not None:
            self._spam_demo_timer.cancel()
        for sock in (self.peer_sock, self.listener, None if self.server is None else self.server.sock):
            if sock is None:
                continue
            try:
                sock.close()
            except OSError:
                pass
        run = self._flood_demo_run
        if run is not None and run.worker is not None:
            run.worker.join(timeout=1.5)
            if run.finished:
                self._finish_flood_demo(
                    (
                        run.run_id,
                        run.mode,
                        run.attempted,
                        run.opened,
                        run.cancelled.is_set(),
                        run.reason,
                    )
                )


def load_profile(name: str, path: Path):
    raw = json.loads(path.read_text())
    root = path.resolve().parents[1]
    publics: dict[str, RSAPublicKey] = {}
    pool: list[tuple[str, int]] | None = None
    for user in raw["users"]:
        pub_path = Path(user["pubkey"])
        if not pub_path.is_absolute():
            pub_path = root / pub_path
        key = serialization.load_pem_public_key(pub_path.read_bytes())
        if not isinstance(key, RSAPublicKey):
            raise SystemExit(f"{user['name']} key is not RSA")
        publics[user["name"]] = key
        if user["name"] == name:
            pool = [(host, int(port)) for host, port in user["endpoints"]]
    if pool is None:
        raise SystemExit(f"{name} is not in {path}")
    priv_path = root / "keys" / f"{name.lower()}_priv.pem"
    private_key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(private_key, RSAPrivateKey):
        raise SystemExit("private key is not RSA")
    host, port = raw["server"]["listen"]
    return private_key, publics, pool, host, int(port)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Secure IM client")
    parser.add_argument("--name", default="Alice")
    parser.add_argument("--users", default="config/users.json")
    parser.add_argument("--host", default="")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--schedule", type=float, default=120.0, help="seconds between scheduled moves")
    args = parser.parse_args(argv)
    private_key, publics, pool, host, port = load_profile(args.name, Path(args.users))
    if args.host:
        host = args.host
    if args.port:
        port = args.port
    app = ClientApp(args.name, private_key, publics, pool, host, port, Rng())
    app.schedule_period = args.schedule
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

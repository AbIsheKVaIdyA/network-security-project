"""Login listener (Section 6).

The pool bounds how many handshakes run at once. A finished login is a
session thread, so a connected user does not hold a handshake worker.
Failed logins close the socket and send nothing: an error string would
be an oracle. The source address is never an input to login.
"""

from __future__ import annotations

import argparse
import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from client.handshake_login import (
    DH_LEN,
    FIN_LEN,
    HANDLE_LEN,
    NONCE_LEN,
    derive_login_keys,
    login_transcript,
)
from common.codec import MsgType, dec, enc
from common.messages import (
    parse_accept,
    parse_chat_req,
    parse_decline,
    parse_session_end,
)
from common.crypto import dh_check, dh_keypair, dh_shared, int256, tag_ok, verify
from common.errors import ProtocolError
from common.record import RecordLayer
from common.rng import Rng
from common.timers import HANDSHAKE_TIMEOUT_S, MAX_UNAUTHENTICATED, MAX_WORKERS, SERVER_PORT
from server.session_broker import BrokerResult, SessionBroker
from common.transport import PeerClosed, recv_msg, send_msg

log = logging.getLogger("secureim.server")
log.setLevel(logging.INFO)


@dataclass
class ServerConn:
    """One authenticated server channel. The DH exponent is already gone."""

    name: str
    sock: socket.socket
    record: RecordLayer
    chan_id: bytes
    # seal and open touch the sequence counters. One lock per connection
    # keeps a notify from racing the reader's open.
    io_lock: threading.Lock = field(default_factory=threading.Lock)


class ServerApp:
    def __init__(
        self,
        registry: dict[str, RSAPublicKey],
        rng: Rng,
        host: str = "127.0.0.1",
        port: int = 0,
        verbose: bool = False,
    ) -> None:
        self.registry = registry
        self.rng = rng
        self.host = host
        self.port = port
        self.verbose = verbose
        self.broker = SessionBroker(rng, list(registry))
        self._stop = threading.Event()
        self._unauth_lock = threading.Lock()
        self._unauth = 0
        self._sockets: list[socket.socket] = []
        self._sockets_lock = threading.Lock()
        self._lsock: socket.socket | None = None
        self._pool = ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="login")
        self._accept_thread: threading.Thread | None = None
        self._sweep_thread: threading.Thread | None = None

    def start(self) -> None:
        """Bind and accept. port 0 asks the OS for a free port (tests)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(MAX_UNAUTHENTICATED)
        self._lsock = sock
        self.port = sock.getsockname()[1]
        self._stop.clear()
        self._accept_thread = threading.Thread(target=self._accept_loop, name="accept", daemon=True)
        self._accept_thread.start()
        self._sweep_thread = threading.Thread(target=self._sweep_loop, name="sweep", daemon=True)
        self._sweep_thread.start()

    def serve_forever(self) -> None:
        self.start()
        assert self._accept_thread is not None
        self._accept_thread.join()

    def stop(self) -> None:
        self._stop.set()
        if self._lsock is not None:
            try:
                self._lsock.close()
            except OSError:
                pass
        with self._sockets_lock:
            sockets = list(self._sockets)
        for live in sockets:
            try:
                live.close()
            except OSError:
                pass
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _log(self, message: str) -> None:
        log.info(message)
        if self.verbose:
            print(message, flush=True)

    def _track(self, sock: socket.socket) -> None:
        with self._sockets_lock:
            self._sockets.append(sock)

    def _untrack(self, sock: socket.socket) -> None:
        with self._sockets_lock:
            if sock in self._sockets:
                self._sockets.remove(sock)

    def _reserve_unauth(self) -> bool:
        with self._unauth_lock:
            if self._unauth >= MAX_UNAUTHENTICATED:
                return False
            self._unauth += 1
            return True

    def _release_unauth(self) -> None:
        with self._unauth_lock:
            self._unauth -= 1

    def _accept_loop(self) -> None:
        assert self._lsock is not None
        while not self._stop.is_set():
            try:
                self._lsock.settimeout(0.2)
                # The peer address is intentionally discarded. Section 3:
                # no login decision may depend on it.
                conn, _addr = self._lsock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            if not self._reserve_unauth():
                conn.close()
                self._log("DROP connection: unauthenticated cap")
                continue
            self._track(conn)
            self._pool.submit(self._handshake_worker, conn)

    def _handshake_worker(self, sock: socket.socket) -> None:
        channel: ServerConn | None = None
        try:
            channel = server_handshake(
                sock,
                self.registry,
                self.broker,
                self.rng,
                self._log,
                HANDSHAKE_TIMEOUT_S,
            )
        except Exception:
            self._log("DROP connection: handshake error")
            channel = None
        finally:
            self._release_unauth()
        if channel is None:
            self._untrack(sock)
            try:
                sock.close()
            except OSError:
                pass
            return
        # The pool worker is free again. The session thread only watches
        # this socket so a logged-in user cannot fill the handshake pool.
        threading.Thread(
            target=self._watch,
            args=(channel,),
            name=f"sess-{channel.name}",
            daemon=True,
        ).start()

    def _sweep_loop(self) -> None:
        """Once a second, release PENDING requests older than 15 s."""
        while not self._stop.wait(1.0):
            self._apply(self.broker.sweep_timeouts())

    def _watch(self, channel: ServerConn) -> None:
        """Read protected frames and apply the Section 8 state machine."""
        try:
            while not self._stop.is_set():
                try:
                    payload = recv_msg(channel.sock, 1.0)
                except socket.timeout:
                    continue
                with channel.io_lock:
                    opened = channel.record.open(payload)
                if opened is None:
                    # Bad tag, wrong direction, or a replay. Seq stays put.
                    self._log(f"DROP frame: bad tag for {channel.name}")
                    continue
                self._dispatch(channel.name, opened[0], opened[1])
        except (PeerClosed, OSError, ProtocolError):
            pass
        finally:
            self._apply(self.broker.disconnect(channel.name))
            self._untrack(channel.sock)
            try:
                channel.sock.close()
            except OSError:
                pass

    def _dispatch(self, name: str, msg_type: int, body: bytes) -> None:
        try:
            result = self._route(name, msg_type, body)
        except ProtocolError:
            self._log(f"DROP frame: bad body from {name}")
            return
        if result is None:
            self._log(f"DROP frame: unexpected type {msg_type} from {name}")
            return
        self._apply(result)

    def _route(self, name: str, msg_type: int, body: bytes) -> BrokerResult | None:
        if msg_type == MsgType.LIST:
            if body != b"":
                raise ProtocolError("bad LIST")
            return self.broker.list_ready(name)
        if msg_type == MsgType.CHAT_REQ:
            target, host, port = parse_chat_req(body)
            return self.broker.chat_req(name, target, (host, port))
        if msg_type == MsgType.ACCEPT:
            req_id, host, port = parse_accept(body)
            return self.broker.accept(name, req_id, (host, port))
        if msg_type == MsgType.DECLINE:
            return self.broker.decline(name, parse_decline(body))
        if msg_type == MsgType.CANCEL:
            # A client CANCEL is empty. The single outstanding request is implied.
            if body != b"":
                raise ProtocolError("bad CANCEL")
            return self.broker.cancel(name)
        if msg_type == MsgType.SESSION_END:
            return self.broker.session_end(name, parse_session_end(body))
        return None

    def _apply(self, result: BrokerResult) -> None:
        if result.log:
            self._log(result.log)
        self._deliver(result.outbound)

    def _deliver(self, outbound) -> None:
        for item in outbound:
            conn = self.broker.connection(item.to)
            if conn is None:
                continue
            try:
                with conn.io_lock:
                    frame = conn.record.seal(item.msg_type, item.body)
                    send_msg(conn.sock, frame, HANDSHAKE_TIMEOUT_S)
            except (OSError, ProtocolError):
                self._log(f"DROP send: {item.to}")


def server_handshake(
    sock: socket.socket,
    registry: dict[str, RSAPublicKey],
    broker: SessionBroker,
    rng: Rng,
    log_fn,
    timeout: float,
) -> ServerConn | None:
    """HELLO / CHALLENGE / AUTH / Fin_S. Return None and send nothing on failure."""
    try:
        name_b, n_c, ga_raw = _fields(recv_msg(sock, timeout), 3)
    except (ProtocolError, PeerClosed, OSError, ValueError):
        log_fn("DROP hello: malformed")
        return None
    if not 1 <= len(name_b) <= 64 or len(n_c) != NONCE_LEN or len(ga_raw) != DH_LEN:
        log_fn("DROP hello: bad lengths")
        return None
    try:
        name = name_b.decode("utf-8")
    except UnicodeError:
        log_fn("DROP hello: bad name")
        return None
    ga = int.from_bytes(ga_raw, "big")
    try:
        # 0, 1 and p-1 would make the channel secret trivial (Section 4).
        dh_check(ga)
    except ProtocolError:
        log_fn("DROP hello: bad DH value")
        return None

    exponent, gs = dh_keypair(rng)
    chan_id = rng.handle()
    n_s = rng.nonce()
    try:
        return _finish_auth(
            sock, registry, broker, log_fn, timeout,
            name, name_b, n_c, ga, exponent, gs, chan_id, n_s,
        )
    finally:
        # The ephemeral exponent must not be kept on the connection (Section 6).
        del exponent


def _finish_auth(
    sock, registry, broker, log_fn, timeout,
    name, name_b, n_c, ga, exponent, gs, chan_id, n_s,
) -> ServerConn | None:
    try:
        send_msg(sock, enc(chan_id, n_s, int256(gs)), timeout)
        sig, fin_c = _fields(recv_msg(sock, timeout), 2)
    except (ProtocolError, PeerClosed, OSError, ValueError):
        log_fn(f"DROP auth: malformed for {name}")
        return None
    if len(fin_c) != FIN_LEN:
        log_fn(f"AUTH fail: bad fin for {name}")
        return None

    transcript = login_transcript(name_b, chan_id, n_c, n_s, ga, gs)
    public_key = registry.get(name)
    # An unknown name and a wrong key look the same on the wire and in the log.
    # The server sends no error either way.
    if public_key is None or not verify(public_key, sig, transcript):
        log_fn(f"AUTH fail: bad signature for {name}")
        return None

    try:
        shared = dh_shared(ga, exponent)
    except ProtocolError:
        log_fn("DROP hello: bad DH value")
        return None
    keys = derive_login_keys(shared, chan_id, n_c, n_s, ga, gs, transcript)
    del shared
    if not tag_ok(keys.fin_c, fin_c):
        log_fn(f"AUTH fail: bad fin for {name}")
        return None

    conn = ServerConn(name, sock, keys.server_record, chan_id)
    # Reserve the user before Fin_S so two valid logins cannot both finish.
    if not broker.login(name, conn):
        log_fn(f"AUTH fail: duplicate login for {name}")
        return None
    try:
        send_msg(sock, conn.record.seal(MsgType.FIN_S, keys.fin_s), timeout)
    except (ProtocolError, OSError):
        broker.disconnect(name)
        log_fn(f"DROP fin: send failed for {name}")
        return None
    log_fn(f"AUTH ok: {name}")
    return conn


def _fields(payload: bytes, count: int) -> tuple[bytes, ...]:
    fields = dec(payload)
    if len(fields) != count:
        raise ProtocolError("unexpected field count")
    return fields


def load_registry(path: Path) -> dict[str, RSAPublicKey]:
    """Public keys only. Private-key paths are not part of this file."""
    import json

    raw = json.loads(path.read_text())
    root = path.resolve().parents[1]
    registry: dict[str, RSAPublicKey] = {}
    for user in raw["users"]:
        pub_path = Path(user["pubkey"])
        if not pub_path.is_absolute():
            pub_path = root / pub_path
        key = serialization.load_pem_public_key(pub_path.read_bytes())
        if not isinstance(key, RSAPublicKey):
            raise SystemExit(f"{user['name']} public key is not RSA")
        registry[user["name"]] = key
    return registry


def _main() -> int:
    parser = argparse.ArgumentParser(description="Secure IM server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--users", default="config/users.json")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    registry = load_registry(Path(args.users))
    app = ServerApp(registry, Rng(), host=args.host, port=args.port, verbose=args.verbose)
    app.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())

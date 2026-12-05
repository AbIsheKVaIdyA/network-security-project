"""Loopback-only control and event bridge for the live Next.js showcase."""

from __future__ import annotations

import argparse
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from client.client_app import ClientApp, load_profile
from common.errors import ProtocolError
from common.rng import Rng
from server.server_app import ServerApp, load_registry

LOOPBACK = "127.0.0.1"
FRONTEND_ORIGINS = frozenset({"http://localhost:3000", "http://127.0.0.1:3000"})
SHOWCASE_USERS = ("Alice", "Bob")
EVENT_LIMIT = 500
BODY_LIMIT = 4096
DEFAULT_FRONTEND_PORT = 3000
DEMO_START_COOLDOWN_S = 1.0
ACTIVE_DEMO_STATES = frozenset({"queued", "starting", "running", "delivery_pending"})


class BridgeError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class ShowcaseBridge:
    """Runs the project's real server and clients; emits only UI-safe events."""

    def __init__(self) -> None:
        self.root = Path(__file__).resolve().parents[1]
        self.users_path = self.root / "config" / "users.json"
        self.server = ServerApp(
            load_registry(self.users_path),
            Rng(),
            host=LOOPBACK,
            port=0,
        )
        self.server_port: int | None = None
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.apps: dict[str, ClientApp] = {}
        self.threads: dict[str, threading.Thread] = {}
        self.users: dict[str, dict[str, Any]] = {
            name: {
                "name": name,
                "phase": "offline",
                "peer": None,
                "incomingFrom": None,
                "risk": None,
            }
            for name in SHOWCASE_USERS
        }
        self.events: deque[dict[str, Any]] = deque(maxlen=EVENT_LIMIT)
        self.next_event_id = 1
        self.demo_start_lock = threading.Lock()
        self.next_demo_id = 1
        self.demo: dict[str, Any] | None = None
        self.demo_sent_numbers: set[int] = set()
        self.demo_received_numbers: set[int] = set()
        self.demo_sender_finished = False
        self.demo_last_started = 0.0
        self.frontend_origins = FRONTEND_ORIGINS
        self.httpd: ThreadingHTTPServer | None = None

    def start(
        self,
        host: str = LOOPBACK,
        port: int = 8765,
        frontend_port: int = DEFAULT_FRONTEND_PORT,
    ) -> None:
        if host != LOOPBACK:
            raise ValueError("the showcase bridge may bind only to 127.0.0.1")
        if not 1 <= frontend_port <= 65535:
            raise ValueError("the frontend port must be between 1 and 65535")
        self.frontend_origins = frozenset(
            {f"http://localhost:{frontend_port}", f"http://127.0.0.1:{frontend_port}"}
        )
        self.server.start()
        self.server_port = self.server.port
        try:
            self.httpd = ThreadingHTTPServer((LOOPBACK, port), _BridgeHandler)
        except OSError:
            self.server.stop()
            raise
        self.httpd.daemon_threads = True
        self.httpd.bridge = self  # type: ignore[attr-defined]
        self.httpd.frontend_origins = self.frontend_origins  # type: ignore[attr-defined]
        self.httpd.timeout = 0.5

    def serve_forever(self) -> None:
        if self.httpd is None:
            self.start()
        assert self.httpd is not None
        self.httpd.serve_forever(poll_interval=0.25)

    def close(self) -> None:
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        with self.lock:
            apps = list(self.apps.values())
        for app in apps:
            app.stop()
        self.server.stop()

    def state(self) -> dict[str, Any]:
        with self.lock:
            return {
                "users": [dict(self.users[name]) for name in SHOWCASE_USERS],
                "lastEventId": self.next_event_id - 1,
                "events": [dict(event) for event in self.events],
                "demo": None if self.demo is None else dict(self.demo),
            }

    def events_after(self, event_id: int) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(event) for event in self.events if event["id"] > event_id]

    def wait_for_event(self, timeout: float) -> None:
        with self.changed:
            self.changed.wait(timeout)

    def connect(self, user: str) -> None:
        self._user(user)
        with self.lock:
            state = self.users[user]
            if state["phase"] != "offline":
                raise BridgeError(409, f"{user} is already connected or connecting")
            private_key, publics, pool, configured_host, _configured_port = load_profile(
                user, self.users_path
            )
            if configured_host != LOOPBACK or any(host != LOOPBACK for host, _ in pool):
                raise BridgeError(500, "The showcase profile must use loopback endpoints")
            if self.server_port is None:
                raise BridgeError(503, "The local secure-im server is not running")
            state.update(phase="connecting", peer=None, incomingFrom=None, risk=None)
            app = ClientApp(
                user,
                private_key,
                publics,
                pool,
                LOOPBACK,
                self.server_port,
                Rng(),
                external_control=True,
                event_handler=lambda kind, data: self._on_client_event(kind, data),
            )
            self.apps[user] = app
            thread = threading.Thread(
                target=self._run_client,
                args=(app,),
                name=f"showcase-client-{user.lower()}",
                daemon=True,
            )
            self.threads[user] = thread
            self._publish("connection_started", user=user)
            thread.start()

    def request_chat(self, user: str, peer: str) -> None:
        self._user(user)
        self._user(peer)
        if user == peer:
            raise BridgeError(400, "Choose the other demo user")
        with self.lock:
            if self.users[user]["phase"] != "ready":
                raise BridgeError(409, f"{user} must be ready to request a chat")
            if self.users[peer]["phase"] != "ready":
                raise BridgeError(409, f"{peer} must be ready to receive a request")
            self._submit(user, f"/chat {peer}")

    def answer_request(self, user: str, accept: bool) -> None:
        self._user(user)
        with self.lock:
            if self.users[user]["phase"] != "incoming":
                raise BridgeError(409, f"{user} has no incoming request")
            self._submit(user, "/accept" if accept else "/decline")

    def send_message(self, user: str, text: str) -> None:
        self._user(user)
        if not isinstance(text, str):
            raise BridgeError(400, "Message must be text")
        encoded = text.encode("utf-8")
        if not encoded or len(encoded) > 200 or "\x00" in text:
            raise BridgeError(400, "Message must be 1–200 UTF-8 bytes")
        with self.lock:
            if self.users[user]["phase"] != "chatting":
                raise BridgeError(409, f"{user} is not in an active chat")
            if (
                self.demo is not None
                and self.demo["kind"] == "spam"
                and self.demo["status"] in ACTIVE_DEMO_STATES
            ):
                raise BridgeError(409, "Wait for the numbered message stream to finish before sending")
            app = self.apps.get(user)
            if app is None or not app.submit_message(text):
                raise BridgeError(409, f"{user} is not connected")

    def start_spam_demo(self, user: str) -> int:
        self._user(user)
        with self.demo_start_lock:
            with self.lock:
                peer = self._require_active_chat(user)
                self._reserve_demo_slot()
                app = self.apps.get(user)
                if app is None:
                    raise BridgeError(409, "The selected client is not connected")
                demo_id = self.next_demo_id
                self.next_demo_id += 1
                self.demo = {
                    "id": demo_id,
                    "kind": "spam",
                    "status": "queued",
                    "user": user,
                    "peer": peer,
                    "expected": 200,
                    "submitted": 0,
                    "received": 0,
                    "cancelled": False,
                    "reason": None,
                }
                self.demo_sent_numbers = set()
                self.demo_received_numbers = set()
                self.demo_sender_finished = False
                self.demo_last_started = time.monotonic()
            if not app.submit_spam_demo(demo_id):
                with self.lock:
                    if self.demo is not None and self.demo["id"] == demo_id:
                        self.demo["status"] = "rejected"
                        self.demo["reason"] = "The selected client is not connected"
                raise BridgeError(409, "The selected client is not connected")
            return demo_id

    def start_flood_demo(self, mode: str) -> int:
        if mode not in ("conn", "garbage"):
            raise BridgeError(400, "Only connection and garbage modes are available")
        with self.demo_start_lock:
            with self.lock:
                self._require_active_chat("Alice")
                self._reserve_demo_slot()
                demo_id = self.next_demo_id
                self.next_demo_id += 1
                self.demo = {
                    "id": demo_id,
                    "kind": "flood",
                    "status": "starting",
                    "user": None,
                    "mode": mode,
                    "attempted": 0,
                    "opened": 0,
                    "cancelled": False,
                    "reason": None,
                }
                self.demo_last_started = time.monotonic()
                apps = [self.apps.get(name) for name in SHOWCASE_USERS]
            for app in apps:
                if app is None:
                    continue
                accepted, _reason = app.request_flood_demo(demo_id, mode)
                if accepted:
                    return demo_id
            with self.lock:
                if self.demo is not None and self.demo["id"] == demo_id:
                    self.demo["status"] = "rejected"
                    self.demo["reason"] = "No active exposed chat endpoint"
            raise BridgeError(409, "Flood demo requires an active exposed chat endpoint")

    def end_chat(self, user: str) -> None:
        self._user(user)
        with self.lock:
            if self.users[user]["phase"] != "chatting":
                raise BridgeError(409, f"{user} is not in an active chat")
            self._submit(user, "/end")

    def migrate(self, user: str) -> None:
        self._user(user)
        with self.lock:
            if self.users[user]["phase"] != "chatting":
                raise BridgeError(409, f"{user} is not in an active chat")
            self._submit(user, "/move")

    def disconnect(self, user: str) -> None:
        self._user(user)
        with self.lock:
            if self.users[user]["phase"] not in ("ready", "requesting", "incoming"):
                raise BridgeError(409, f"{user} cannot disconnect in the current state")
            self._submit(user, "/quit")

    def _require_active_chat(self, user: str) -> str:
        state = self.users[user]
        peer = state.get("peer")
        if (
            state["phase"] != "chatting"
            or peer not in SHOWCASE_USERS
            or self.users[peer]["phase"] != "chatting"
            or self.users[peer].get("peer") != user
        ):
            raise BridgeError(409, "A live peer chat is required for this demo")
        return peer

    def _reserve_demo_slot(self) -> None:
        if self.demo is not None and self.demo["status"] in ACTIVE_DEMO_STATES:
            raise BridgeError(409, "Another local demo is already running")
        if time.monotonic() - self.demo_last_started < DEMO_START_COOLDOWN_S:
            raise BridgeError(429, "Wait briefly before starting another local demo")

    def _submit(self, user: str, command: str) -> None:
        app = self.apps.get(user)
        if app is None or not app.submit_command(command):
            raise BridgeError(409, f"{user} is not connected")

    @staticmethod
    def _user(user: str) -> None:
        if user not in SHOWCASE_USERS:
            raise BridgeError(400, "Only Alice and Bob are available in this showcase")

    def _run_client(self, app: ClientApp) -> None:
        try:
            app.run()
        except (OSError, ProtocolError):
            app.stop()

    def _on_client_event(self, kind: str, data: dict[str, object]) -> None:
        user = data.get("user")
        if not isinstance(user, str) or user not in SHOWCASE_USERS:
            return
        with self.lock:
            state = self.users[user]
            if kind == "connected":
                state.update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "connection_failed":
                state.update(phase="offline", peer=None, incomingFrom=None)
                self.apps.pop(user, None)
            elif kind == "request_sent":
                peer = data.get("peer")
                if peer in SHOWCASE_USERS:
                    state.update(phase="requesting", peer=peer)
            elif kind == "incoming_request":
                peer = data.get("peer")
                if peer in SHOWCASE_USERS:
                    state.update(phase="incoming", peer=peer, incomingFrom=peer)
            elif kind == "request_answered":
                peer = data.get("peer")
                if data.get("action") == "accepted" and peer in SHOWCASE_USERS:
                    state.update(phase="accepting", peer=peer, incomingFrom=peer)
                else:
                    state.update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "request_refused":
                state.update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "request_canceled":
                state.update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "chat_ready":
                peer = data.get("peer")
                state.update(phase="chatting", peer=peer, incomingFrom=None)
                if peer in SHOWCASE_USERS:
                    self.users[peer].update(phase="chatting", peer=user, incomingFrom=None)
            elif kind == "chat_failed":
                peer = data.get("peer")
                state.update(phase="ready", peer=None, incomingFrom=None)
                if peer in SHOWCASE_USERS:
                    self.users[peer].update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "ending":
                state["phase"] = "ending"
            elif kind == "chat_ended":
                peer = state.get("peer")
                state.update(phase="ready", peer=None, incomingFrom=None)
                if peer in SHOWCASE_USERS:
                    self.users[peer].update(phase="ready", peer=None, incomingFrom=None)
            elif kind == "disconnected":
                state.update(phase="offline", peer=None, incomingFrom=None)
                self.apps.pop(user, None)
            elif kind == "risk_sample":
                state["risk"] = {
                    "c": data.get("c"),
                    "i": data.get("i"),
                    "u": data.get("u"),
                    "pressure": data.get("p"),
                    "score": data.get("score"),
                }
            self._update_demo_from_client(kind, user, data)
            safe_event = self._safe_event(kind, data)
            if safe_event is not None:
                self._publish(safe_event[0], **safe_event[1])

    def _update_demo_from_client(self, kind: str, user: str, data: dict[str, object]) -> None:
        demo = self.demo
        if demo is None:
            return
        demo_id = data.get("demo_id")
        if kind == "spam_demo_started" and demo["kind"] == "spam" and demo["id"] == demo_id:
            demo["status"] = "running"
            self._publish(
                "spam_demo_started",
                user=user,
                demoId=demo["id"],
                expected=demo["expected"],
            )
            return
        if kind == "message" and demo["kind"] == "spam":
            number = self._spam_message_number(data.get("text"), demo["expected"])
            if number is not None:
                if user == demo["user"] and data.get("demo_id") == demo["id"] and data.get("direction") == "sent":
                    self.demo_sent_numbers.add(number)
                    demo["submitted"] = len(self.demo_sent_numbers)
                elif (
                    user == demo["peer"]
                    and data.get("sender") == demo["user"]
                    and data.get("direction") == "received"
                ):
                    self.demo_received_numbers.add(number)
                    demo["received"] = min(len(self.demo_received_numbers), demo["submitted"] or demo["expected"])
                    if len(self.demo_received_numbers) % 25 == 0:
                        self._publish(
                            "spam_demo_progress",
                            user=demo["user"],
                            demoId=demo["id"],
                            expected=demo["expected"],
                            submitted=demo["submitted"],
                            received=demo["received"],
                        )
                    self._finish_spam_demo_if_ready()
            return
        if kind == "spam_demo_finished" and demo["kind"] == "spam" and demo["id"] == demo_id:
            submitted = data.get("submitted")
            if isinstance(submitted, int) and not isinstance(submitted, bool):
                demo["submitted"] = max(0, min(demo["expected"], submitted))
            demo["received"] = min(len(self.demo_received_numbers), demo["submitted"])
            demo["cancelled"] = data.get("cancelled") is True
            reason = data.get("reason")
            demo["reason"] = reason if isinstance(reason, str) else None
            self.demo_sender_finished = True
            self._finish_spam_demo_if_ready()
            if demo["status"] == "delivery_pending":
                self._publish(
                    "spam_demo_sending_finished",
                    user=user,
                    demoId=demo["id"],
                    expected=demo["expected"],
                    submitted=demo["submitted"],
                    received=demo["received"],
                )
            return
        if kind == "flood_demo_started" and demo["kind"] == "flood" and demo["id"] == demo_id:
            demo["status"] = "running"
            demo["user"] = user
            demo["mode"] = data.get("mode")
            self._publish(
                "flood_demo_started",
                user=user,
                demoId=demo["id"],
                mode=demo["mode"],
            )
            return
        if kind == "flood_demo_finished" and demo["kind"] == "flood" and demo["id"] == demo_id:
            demo["status"] = "cancelled" if data.get("cancelled") is True else "completed"
            demo["attempted"] = data.get("attempted", 0)
            demo["opened"] = data.get("opened", 0)
            demo["cancelled"] = data.get("cancelled") is True
            reason = data.get("reason")
            demo["reason"] = reason if isinstance(reason, str) else None
            self._publish(
                "flood_demo_finished",
                user=user,
                demoId=demo["id"],
                mode=demo["mode"],
                attempted=demo["attempted"],
                opened=demo["opened"],
                cancelled=demo["cancelled"],
                reason=demo["reason"],
            )

    @staticmethod
    def _spam_message_number(value: object, expected: object) -> int | None:
        if not isinstance(value, str) or not isinstance(expected, int) or not value.startswith("msg "):
            return None
        raw_number = value[4:]
        if not raw_number.isdecimal():
            return None
        number = int(raw_number)
        if 1 <= number <= expected and raw_number == str(number):
            return number
        return None

    def _finish_spam_demo_if_ready(self) -> None:
        demo = self.demo
        if (
            demo is None
            or demo["kind"] != "spam"
            or not self.demo_sender_finished
            or demo["status"] in {"completed", "cancelled", "incomplete"}
        ):
            return
        submitted = demo["submitted"]
        received = min(len(self.demo_received_numbers), submitted)
        demo["received"] = received
        if received < submitted:
            demo["status"] = "delivery_pending"
            return
        if demo["cancelled"]:
            demo["status"] = "cancelled"
            event_type = "spam_demo_cancelled"
        elif submitted == demo["expected"]:
            demo["status"] = "completed"
            event_type = "spam_demo_completed"
        else:
            demo["status"] = "incomplete"
            event_type = "spam_demo_incomplete"
        self._publish(
            event_type,
            user=demo["user"],
            demoId=demo["id"],
            expected=demo["expected"],
            submitted=submitted,
            received=received,
            reason=demo["reason"],
        )

    @staticmethod
    def _safe_event(kind: str, data: dict[str, object]) -> tuple[str, dict[str, object]] | None:
        user = data.get("user")
        if not isinstance(user, str) or user not in SHOWCASE_USERS:
            return None
        fields: dict[str, tuple[str, ...]] = {
            "connected": (),
            "connection_failed": ("reason",),
            "disconnected": (),
            "request_sent": ("peer",),
            "incoming_request": ("peer",),
            "request_canceled": (),
            "request_answered": ("action", "peer"),
            "request_refused": ("peer",),
            "chat_ready": ("peer",),
            "chat_failed": ("peer",),
            "message": ("sender", "direction", "text", "sequence", "demo_id"),
            "ending": (),
            "chat_ended": (),
            "risk_sample": ("c", "i", "u", "p", "score"),
            "migration_started": ("reason", "port", "epoch"),
            "migration_notice": ("port", "epoch"),
            "migration_completed": ("port", "epoch"),
            "fallback_started": ("epoch",),
            "migration_aborted": ("epoch",),
            "migration_ignored": ("epoch",),
        }
        if kind not in fields:
            return None
        safe_fields = {
            ("demoId" if key == "demo_id" else key): data[key]
            for key in fields[kind]
            if key in data
        }
        return kind, {"user": user, **safe_fields}

    def _publish(self, kind: str, **data: object) -> None:
        event = {
            "id": self.next_event_id,
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "type": kind,
            **data,
        }
        self.next_event_id += 1
        self.events.append(event)
        self.changed.notify_all()


class _BridgeHandler(BaseHTTPRequestHandler):
    server: ThreadingHTTPServer

    def handle(self) -> None:
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    @property
    def bridge(self) -> ShowcaseBridge:
        return self.server.bridge  # type: ignore[attr-defined]

    def do_GET(self) -> None:
        if not self._validate_browser_request():
            return
        path = urlsplit(self.path)
        if path.path == "/api/state":
            self._json(200, self.bridge.state())
            return
        if path.path == "/api/events":
            self._events()
            return
        self._json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._validate_browser_request():
            return
        routes = {
            "/api/connect": ({"user"}, self._connect),
            "/api/request": ({"user", "peer"}, self._request),
            "/api/accept": ({"user"}, self._accept),
            "/api/decline": ({"user"}, self._decline),
            "/api/send": ({"user", "text"}, self._send),
            "/api/spam": ({"user"}, self._spam),
            "/api/flood": ({"mode"}, self._flood),
            "/api/end": ({"user"}, self._end),
            "/api/migrate": ({"user"}, self._migrate),
            "/api/disconnect": ({"user"}, self._disconnect),
        }
        route = routes.get(urlsplit(self.path).path)
        if route is None:
            self._json(404, {"error": "Not found"})
            return
        try:
            body = self._read_json()
            required, action = route
            if set(body) != required:
                raise BridgeError(400, "Invalid request fields")
            result = action(body)
            self._json(202, {"accepted": True, **result})
        except BridgeError as exc:
            self._json(exc.status, {"error": exc.message})
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "Request must be valid JSON"})

    def _validate_browser_request(self) -> bool:
        expected_hosts = {
            f"127.0.0.1:{self.server.server_port}",
            f"localhost:{self.server.server_port}",
        }
        if self.client_address[0] != LOOPBACK or self.headers.get("Host", "").lower() not in expected_hosts:
            self._json(403, {"error": "Loopback requests only"})
            return False
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.frontend_origins:
            self._json(403, {"error": "Untrusted browser origin"})
            return False
        if origin is None and self.command != "GET":
            self._json(403, {"error": "A trusted browser origin is required for changes"})
            return False
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site is not None and fetch_site not in ("same-origin", "none"):
            self._json(403, {"error": "Cross-site requests are not allowed"})
            return False
        return True

    def _read_json(self) -> dict[str, Any]:
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise BridgeError(415, "Content-Type must be application/json")
        if self.headers.get("Transfer-Encoding") is not None:
            raise BridgeError(400, "Transfer-encoded requests are not accepted")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError as exc:
            raise BridgeError(411, "Content-Length is required") from exc
        if length < 1 or length > BODY_LIMIT:
            raise BridgeError(413, "Request body is too large or empty")
        raw = self.rfile.read(length)

        def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate JSON field")
                result[key] = value
            return result

        try:
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise BridgeError(400, "Request must be valid JSON without duplicate fields") from exc
        if not isinstance(value, dict):
            raise BridgeError(400, "Request body must be an object")
        return value

    def _connect(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.connect(body["user"])
        return {"user": body["user"]}

    def _request(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.request_chat(body["user"], body["peer"])
        return {}

    def _accept(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.answer_request(body["user"], True)
        return {}

    def _decline(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.answer_request(body["user"], False)
        return {}

    def _send(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.send_message(body["user"], body["text"])
        return {}

    def _spam(self, body: dict[str, Any]) -> dict[str, object]:
        demo_id = self.bridge.start_spam_demo(body["user"])
        return {"demoId": demo_id}

    def _flood(self, body: dict[str, Any]) -> dict[str, object]:
        demo_id = self.bridge.start_flood_demo(body["mode"])
        return {"demoId": demo_id}

    def _end(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.end_chat(body["user"])
        return {}

    def _migrate(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.migrate(body["user"])
        return {}

    def _disconnect(self, body: dict[str, Any]) -> dict[str, object]:
        self.bridge.disconnect(body["user"])
        return {}

    def _events(self) -> None:
        try:
            last_id = int(self.headers.get("Last-Event-ID", "0"))
        except ValueError:
            self._json(400, {"error": "Invalid event cursor"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        while True:
            pending = self.bridge.events_after(last_id)
            if pending:
                for event in pending:
                    try:
                        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
                        self.wfile.write(f"id: {event['id']}\ndata: {payload}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    except OSError:
                        return
                    last_id = event["id"]
            else:
                self.bridge.wait_for_event(10.0)
                try:
                    self.wfile.write(b": keepalive\n\n")
                    self.wfile.flush()
                except OSError:
                    return

    def _json(self, status: int, payload: dict[str, object]) -> None:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the local secure-im showcase bridge")
    parser.add_argument("--host", choices=(LOOPBACK,), default=LOOPBACK)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--frontend-port", type=int, default=DEFAULT_FRONTEND_PORT)
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    if not 1 <= args.frontend_port <= 65535:
        parser.error("--frontend-port must be between 1 and 65535")
    bridge = ShowcaseBridge()
    bridge.start(args.host, args.port, args.frontend_port)
    print(f"Secure IM bridge listening on http://127.0.0.1:{args.port}", flush=True)
    print(f"Project server listening on 127.0.0.1:{bridge.server_port}", flush=True)
    try:
        bridge.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        bridge.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

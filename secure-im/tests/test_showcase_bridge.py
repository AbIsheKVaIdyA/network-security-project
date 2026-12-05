from __future__ import annotations

import json
import socket
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client import showcase_bridge
from client.showcase_bridge import LOOPBACK, ShowcaseBridge


@pytest.fixture
def live_bridge(monkeypatch):
    identities = {
        name: rsa.generate_private_key(public_exponent=65537, key_size=2048)
        for name in ("Alice", "Bob")
    }
    publics = {name: key.public_key() for name, key in identities.items()}

    def ports(count: int) -> list[tuple[str, int]]:
        result = []
        for _ in range(count):
            sock = socket.socket()
            sock.bind((LOOPBACK, 0))
            result.append((LOOPBACK, sock.getsockname()[1]))
            sock.close()
        return result

    pools = {"Alice": ports(8), "Bob": ports(8)}
    monkeypatch.setattr(showcase_bridge, "load_registry", lambda _path: publics)
    monkeypatch.setattr(
        showcase_bridge,
        "load_profile",
        lambda name, _path: (identities[name], publics, pools[name], LOOPBACK, 5000),
    )
    bridge = ShowcaseBridge()
    bridge.start(port=0)
    thread = threading.Thread(target=bridge.serve_forever, daemon=True)
    thread.start()
    yield bridge
    bridge.close()
    thread.join(timeout=3)


def _url(bridge: ShowcaseBridge, path: str) -> str:
    assert bridge.httpd is not None
    return f"http://127.0.0.1:{bridge.httpd.server_port}{path}"


def _post(bridge: ShowcaseBridge, path: str, payload: dict[str, object], origin: str = "http://127.0.0.1:3000"):
    request = Request(
        _url(bridge, path),
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Origin": origin},
        method="POST",
    )
    with urlopen(request, timeout=3) as response:
        return response.status, json.loads(response.read())


def _wait_for(check, timeout: float = 6.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.02)
    raise AssertionError("timed out waiting for live showcase state")


def test_bridge_rejects_untrusted_origins_and_extra_fields(live_bridge):
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/connect", {"user": "Alice"}, origin="https://attacker.example")
    assert response.value.code == 403

    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/connect", {"user": "Alice", "command": "/quit"})
    assert response.value.code == 400
    assert live_bridge.state()["users"][0]["phase"] == "offline"

    request = Request(_url(live_bridge, "/api/state"), headers={"Sec-Fetch-Site": "same-origin"})
    with urlopen(request, timeout=3) as response:
        assert response.status == 200
    request = Request(_url(live_bridge, "/api/state"), headers={"Sec-Fetch-Site": "cross-site"})
    with pytest.raises(HTTPError) as response:
        urlopen(request, timeout=3)
    assert response.value.code == 403


def test_http_controls_drive_real_chat_migration_and_end(live_bridge):
    bridge = live_bridge
    _post(bridge, "/api/connect", {"user": "Alice"})
    _post(bridge, "/api/connect", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))

    _post(bridge, "/api/request", {"user": "Alice", "peer": "Bob"})
    _wait_for(lambda: bridge.state()["users"][1]["phase"] == "incoming")
    _post(bridge, "/api/accept", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "chatting" for user in bridge.state()["users"]))

    time.sleep(5.2)
    assert all(user["phase"] == "chatting" for user in bridge.state()["users"])
    assert not any(event["type"] == "fallback_started" for event in bridge.events_after(0))

    secret_like_text = "/move"
    _post(bridge, "/api/send", {"user": "Alice", "text": secret_like_text})
    _wait_for(
        lambda: any(
            event["type"] == "message" and event.get("text") == secret_like_text
            for event in bridge.events_after(0)
        )
    )
    assert not any(event["type"] == "migration_started" for event in bridge.events_after(0))

    _post(bridge, "/api/migrate", {"user": "Alice"})
    _wait_for(lambda: any(event["type"] == "migration_completed" for event in bridge.events_after(0)))
    assert any(event["type"] == "migration_started" for event in bridge.events_after(0))

    _post(bridge, "/api/end", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))

    state_text = json.dumps(bridge.state())
    event_text = json.dumps(bridge.events_after(0))
    for forbidden in ("private_key", "send_keys", "recv_keys", "k_mig", "master"):
        assert forbidden not in state_text
        assert forbidden not in event_text

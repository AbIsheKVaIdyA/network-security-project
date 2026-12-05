from __future__ import annotations

import json
import socket
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from client import client_app, showcase_bridge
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
    monkeypatch.setattr(client_app, "SPAM_DEMO_STEP_S", 0.02)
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
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/spam", {"user": "Alice"})
    assert response.value.code == 409
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/flood", {"mode": "conn"})
    assert response.value.code == 409
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/flood", {"mode": "replay"})
    assert response.value.code == 400
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/flood", {"mode": "conn", "port": 6100})
    assert response.value.code == 400
    with pytest.raises(HTTPError) as response:
        _post(live_bridge, "/api/spam", {"user": "Alice", "count": 1})
    assert response.value.code == 400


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

    started_at = time.monotonic()
    _, spam = _post(bridge, "/api/spam", {"user": "Alice"})
    assert time.monotonic() - started_at < 1
    demo_id = spam["demoId"]
    with pytest.raises(HTTPError) as response:
        _post(bridge, "/api/spam", {"user": "Bob"})
    assert response.value.code == 409
    _wait_for(
        lambda: len(
            [
                event
                for event in bridge.events_after(0)
                if event["type"] == "message" and event.get("demoId") == demo_id
            ]
        )
        >= 8
    )
    _post(bridge, "/api/migrate", {"user": "Alice"})
    _wait_for(lambda: bridge.state()["demo"]["status"] == "completed", timeout=8)
    demo = bridge.state()["demo"]
    assert demo["submitted"] == demo["received"] == demo["expected"] == 200
    assert any(event["type"] == "migration_completed" for event in bridge.events_after(0))
    sent = [
        event
        for event in bridge.events_after(0)
        if event["type"] == "message" and event.get("demoId") == demo_id
    ]
    received = [
        event
        for event in bridge.events_after(0)
        if event["type"] == "message"
        and event.get("direction") == "received"
        and event.get("sender") == "Alice"
        and event.get("text", "").startswith("msg ")
    ]
    assert len(sent) == 200
    assert {event["text"] for event in sent} == {f"msg {number}" for number in range(1, 201)}
    assert {event["text"] for event in received} == {f"msg {number}" for number in range(1, 201)}

    _post(bridge, "/api/end", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))

    state_text = json.dumps(bridge.state())
    event_text = json.dumps(bridge.events_after(0))
    for forbidden in ("private_key", "send_keys", "recv_keys", "k_mig", "master"):
        assert forbidden not in state_text
        assert forbidden not in event_text


def test_flood_demo_uses_live_endpoint_and_reports_python_risk(live_bridge):
    bridge = live_bridge
    _post(bridge, "/api/connect", {"user": "Alice"})
    _post(bridge, "/api/connect", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))
    _post(bridge, "/api/request", {"user": "Alice", "peer": "Bob"})
    _wait_for(lambda: bridge.state()["users"][1]["phase"] == "incoming")
    _post(bridge, "/api/accept", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "chatting" for user in bridge.state()["users"]))

    _, result = _post(bridge, "/api/flood", {"mode": "conn"})
    demo_id = result["demoId"]
    with pytest.raises(HTTPError) as response:
        _post(bridge, "/api/flood", {"mode": "garbage"})
    assert response.value.code == 409

    _wait_for(
        lambda: any(
            event["type"] == "flood_demo_finished" and event.get("demoId") == demo_id
            for event in bridge.events_after(0)
        ),
        timeout=6,
    )
    _wait_for(
        lambda: any(
            event["type"] == "risk_sample"
            and max(event.get("c", 0), event.get("i", 0), event.get("u", 0)) > 0
            for event in bridge.events_after(0)
        ),
        timeout=4,
    )
    demo = bridge.state()["demo"]
    assert demo["kind"] == "flood"
    assert demo["status"] in {"completed", "cancelled"}
    assert 0 < demo["attempted"] <= 30
    assert 0 <= demo["opened"] <= demo["attempted"]
    assert "port" not in demo and "host" not in demo
    flood_started = next(
        event
        for event in bridge.events_after(0)
        if event["type"] == "flood_demo_started" and event.get("demoId") == demo_id
    )
    assert flood_started["user"] in {"Alice", "Bob"}
    assert any(
        event["type"] == "risk_sample" and event["user"] == flood_started["user"]
        for event in bridge.events_after(0)
    )

    _post(bridge, "/api/end", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))


def test_flood_demo_cancels_when_its_endpoint_moves(live_bridge):
    bridge = live_bridge
    _post(bridge, "/api/connect", {"user": "Alice"})
    _post(bridge, "/api/connect", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))
    _post(bridge, "/api/request", {"user": "Alice", "peer": "Bob"})
    _wait_for(lambda: bridge.state()["users"][1]["phase"] == "incoming")
    _post(bridge, "/api/accept", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "chatting" for user in bridge.state()["users"]))

    _, result = _post(bridge, "/api/flood", {"mode": "garbage"})
    demo_id = result["demoId"]
    _wait_for(
        lambda: any(
            event["type"] == "flood_demo_started" and event.get("demoId") == demo_id
            for event in bridge.events_after(0)
        )
    )
    owner = next(
        event["user"]
        for event in bridge.events_after(0)
        if event["type"] == "flood_demo_started" and event.get("demoId") == demo_id
    )
    _post(bridge, "/api/migrate", {"user": owner})
    _wait_for(
        lambda: any(
            event["type"] == "flood_demo_finished"
            and event.get("demoId") == demo_id
            and event.get("cancelled") is True
            for event in bridge.events_after(0)
        )
    )
    _wait_for(
        lambda: any(
            event["type"] == "migration_completed" for event in bridge.events_after(0)
        )
    )
    assert bridge.state()["demo"]["status"] == "cancelled"
    assert bridge.state()["demo"]["reason"] == "The exposed endpoint is moving"

    _post(bridge, "/api/end", {"user": "Bob"})
    _wait_for(lambda: all(user["phase"] == "ready" for user in bridge.state()["users"]))

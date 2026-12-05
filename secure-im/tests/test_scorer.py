"""M6: quiet chat does not move, a flood does, and the budget stops a repeat."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from attack.flood import burst
from client.monitor import Monitor, Sample, classify_stray, note_peer_frame
from client.scorer import MoveBudget, RiskScorer, anomaly
from common.record import A2B, B2A, DirKeys, RecordLayer
from common.codec import MsgType
from common.transport import recv_msg


def _quiet(scorer: RiskScorer, count: int) -> None:
    for _ in range(count):
        assert scorer.update(Sample(0, 0, 0, 0.0)) == 0.0
    assert scorer.should_move() is False


def test_anomaly_ramps_from_three_to_six():
    assert anomaly(2.9) == 0.0
    assert anomaly(3.0) == 0.0
    assert anomaly(4.5) == 0.5
    assert anomaly(6.0) == 1.0
    assert anomaly(9.0) == 1.0


def test_normal_chat_and_a_valid_burst_do_not_move():
    monitor = Monitor()
    scorer = RiskScorer()
    _quiet(scorer, 5)
    for _ in range(50):
        note_peer_frame(monitor, (MsgType.MSG, b"hello"))
    sample = monitor.roll()
    assert sample == Sample(0, 0, 0, 0.0)
    assert scorer.update(sample) == 0.0
    assert scorer.should_move() is False


def test_pressure_alone_stays_under_the_line():
    scorer = RiskScorer()
    for _ in range(3):
        assert scorer.update(Sample(0, 0, 0, 1.0)) == 0.25
    assert scorer.should_move() is False


def test_pressure_tracks_queue_and_worker_workload():
    monitor = Monitor()
    monitor.queue_cap = 10
    monitor.worker_cap = 4
    monitor.set_workload(2, 1)
    assert monitor.pressure() == 0.25
    assert monitor.roll().p == 0.25
    monitor.set_workload(10, 2)
    assert monitor.roll().p == 1.0


def test_processing_delay_contributes_bounded_pressure():
    monitor = Monitor()
    monitor.set_workload(0, 0, time.monotonic() - 1.0)
    assert monitor.pressure() == pytest.approx(0.5, abs=0.01)
    assert monitor.roll().p == pytest.approx(0.5, abs=0.01)
    monitor.set_workload(0, 0, time.monotonic() - 3.0)
    assert monitor.pressure() == 1.0


def test_disarming_exposed_listener_stops_its_accept_loop():
    from types import SimpleNamespace

    from client.client_app import ClientApp

    app = ClientApp.__new__(ClientApp)
    app._stop = threading.Event()
    app.event_handler = None
    app._expose_gen = 1
    app.monitor = Monitor()
    app.scorer = RiskScorer()
    app._stray_pool = None
    app._flood_demo_run = None
    app.name = "Alice"
    app.chat = SimpleNamespace(
        state="ACTIVE",
        epoch=0,
        exposed_owner="Alice",
        live_endpoint=None,
        flush_out_queue=lambda: [],
    )
    app.controller = SimpleNamespace(begin=lambda _reason: b"notice", new_addr=("127.0.0.1", 6200))
    app.budget = MoveBudget()
    app_peer, peer = socket.socketpair()
    app.peer_sock = app_peer
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    app.listener = listener
    app.listen_addr = listener.getsockname()[:2]
    app.chat.live_endpoint = app.listen_addr
    old_addr = app.listen_addr
    thread = threading.Thread(target=app._accept_exposed, args=(listener, 1))
    thread.start()
    old_monitor = app.monitor
    app._on_move("manual")
    assert recv_msg(peer, 1) == b"notice"
    assert listener.fileno() == -1
    with pytest.raises(OSError):
        socket.create_connection(old_addr, timeout=0.1)
    thread.join(timeout=2)
    assert not thread.is_alive()
    assert app.monitor is None
    assert old_monitor is not None
    assert old_monitor.roll().c == 0
    app._move_aborted()
    assert app.listen_addr == old_addr
    assert app.listener is not None and app.listener.fileno() >= 0
    app._stop.set()
    app._disarm_exposed()
    app.listener.close()
    app_peer.close()
    peer.close()


def test_warmup_hard_cap_moves_and_does_not_learn_the_flood():
    quiet = RiskScorer()
    assert quiet.update(Sample(20, 0, 0, 0.0)) == 0.0
    assert quiet.should_move() is False
    scorer = RiskScorer()
    assert scorer.update(Sample(21, 0, 0, 0.0)) == 1.0
    assert scorer.update(Sample(21, 0, 0, 0.0)) == 1.0
    assert scorer.should_move() is True
    assert scorer.mean_of("c") == 0.0


def test_quiet_baseline_then_a_small_spike_uses_z():
    scorer = RiskScorer()
    _quiet(scorer, 30)
    # 6 above a zero baseline is 6 deviations once the floor of 1 is applied.
    assert scorer.update(Sample(6, 0, 0, 0.0)) == 1.0
    assert scorer.mean_of("c") == 0.0


def test_invalid_and_silent_caps():
    scorer = RiskScorer()
    assert scorer.update(Sample(0, 11, 0, 0.0)) == 1.0
    fresh = RiskScorer()
    assert fresh.update(Sample(0, 0, 11, 0.0)) == 1.0


def test_cooldown_doubles_and_the_budget_caps_at_six():
    now = {"t": 1_000.0}
    budget = MoveBudget(clock=lambda: now["t"])
    assert budget.permit() is True
    budget.mark()
    assert budget.cooldown == 30.0
    assert budget.permit() is False
    assert budget.tightened is True
    assert budget.accept_cap == 10
    now["t"] += 15.0
    assert budget.permit() is True
    for stamp in (0.0, 10.0, 20.0, 30.0, 40.0, 50.0):
        budget.move_times.append(now["t"] - 100.0 + stamp)
    budget.cooldown_until = 0.0
    assert budget.permit() is False
    now["t"] += 300.0
    budget.last_move = now["t"] - 300.0
    budget.cooldown = 240.0
    budget.cooldown_until = 0.0
    budget.move_times.clear()
    assert budget.permit() is True
    assert budget.cooldown == 15.0
    assert budget.accept_cap == 20


def test_stray_garbage_counts_and_a_chat_socket_still_works():
    monitor = Monitor()
    left, right = socket.socketpair()
    chat_a, chat_b = socket.socketpair()
    try:
        right.sendall(b"\x00\x00\x00\x04junk")
        right.close()
        classify_stray(monitor, left)
        sample = monitor.roll()
        assert sample.i == 1
        assert sample.c == 0
        record_a = RecordLayer(
            b"\x01" * 8,
            A2B,
            B2A,
            DirKeys(b"\x11" * 32, b"\x22" * 32),
            DirKeys(b"\x33" * 32, b"\x44" * 32),
        )
        record_b = RecordLayer(
            b"\x01" * 8,
            B2A,
            A2B,
            DirKeys(b"\x33" * 32, b"\x44" * 32),
            DirKeys(b"\x11" * 32, b"\x22" * 32),
        )
        frame = record_a.seal(MsgType.MSG, b"still here")
        chat_a.sendall(len(frame).to_bytes(4, "big") + frame)
        chat_a.shutdown(socket.SHUT_WR)
        got = chat_b.recv(4096)
        assert record_b.open(got[4:]) == (MsgType.MSG, b"still here")
    finally:
        for sock in (left, chat_a, chat_b):
            sock.close()


def test_connection_burst_on_loopback_asks_for_a_move():
    import time

    monitor = Monitor()
    scorer = RiskScorer()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(40)
    port = listener.getsockname()[1]
    seen = {"n": 0}
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set() and seen["n"] < 25:
            try:
                listener.settimeout(0.2)
                sock, _addr = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            monitor.on_new_conn(False)
            seen["n"] += 1
            sock.close()

    thread = threading.Thread(target=accept_loop)
    thread.start()
    try:
        opened = burst("127.0.0.1", port, 25, "conn")
        assert opened == 25
        deadline = time.monotonic() + 2.0
        while seen["n"] < 25 and time.monotonic() < deadline:
            time.sleep(0.01)
        sample = monitor.roll()
        assert sample.c == 25
        assert scorer.update(sample) == 1.0
        assert scorer.update(Sample(25, 0, 0, 0.0)) == 1.0
        assert scorer.should_move() is True
    finally:
        stop.set()
        listener.close()
        thread.join(timeout=2)


def test_replay_burst_sends_only_a_length_prefixed_local_frame():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    frame = b"\x00\x00\x00\x04junk"
    received: list[bytes] = []

    def accept_frame() -> None:
        sock, _addr = listener.accept()
        with sock:
            sock.settimeout(1)
            received.append(sock.recv(32))

    thread = threading.Thread(target=accept_frame)
    thread.start()
    try:
        assert burst("127.0.0.1", listener.getsockname()[1], 1, "replay", frame) == 1
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert received == [frame]
    finally:
        listener.close()


def test_eve_proxy_relays_one_bounded_loopback_connection(monkeypatch):
    from attack import eve_proxy

    echo = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    echo.bind(("127.0.0.1", 0))
    echo.listen(1)
    echo_port = echo.getsockname()[1]
    monkeypatch.setattr(eve_proxy, "SERVER_PORT", echo_port)

    port_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    port_probe.bind(("127.0.0.1", 0))
    proxy_port = port_probe.getsockname()[1]
    port_probe.close()

    def echo_once() -> None:
        conn, _addr = echo.accept()
        with conn:
            data = conn.recv(64)
            conn.sendall(data)
        echo.close()

    echo_thread = threading.Thread(target=echo_once)
    proxy_result: dict = {}

    def proxy_once() -> None:
        proxy_result["bytes"] = eve_proxy.relay_once(proxy_port, 2.0, 100)

    echo_thread.start()
    proxy_thread = threading.Thread(target=proxy_once)
    proxy_thread.start()
    try:
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=1) as client:
            client.sendall(b"hello")
            assert client.recv(64) == b"hello"
        proxy_thread.join(timeout=3)
        echo_thread.join(timeout=1)
        assert not proxy_thread.is_alive()
        assert proxy_result["bytes"] == 10
    finally:
        echo.close()


def test_flood_refuses_a_non_local_host():
    try:
        burst("10.1.1.1", 9, 1, "conn")
    except ValueError as exc:
        assert "127.0.0.1" in str(exc)
    else:
        raise AssertionError("non-local host was allowed")

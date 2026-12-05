"""Per-second counters for the exposed listening port (Section 13).

c counts new connections that are not the authenticated peer.
i counts invalid frames. u counts connections that send no valid first
frame within 2 seconds. A chat message that opens correctly never
touches these counters. p measures bounded queued work and busy workers.
"""

from __future__ import annotations

import socket
import threading
import time
from dataclasses import dataclass

from common.timers import (
    FIRST_FRAME_TIMEOUT_S,
    PROCESSING_DELAY_CAP_S,
    STRAY_QUEUE_CAP,
    STRAY_WORKER_COUNT,
    WARMUP_CONN_CAP,
)
from common.transport import PeerClosed, recv_msg
from common.errors import ProtocolError


@dataclass(frozen=True)
class Sample:
    """One finished one-second window."""

    c: int
    i: int
    u: int
    p: float


class Monitor:
    """Counters and bounded-work pressure for one exposed listener."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._c = 0
        self._i = 0
        self._u = 0
        self._queued = 0
        self._busy_workers = 0
        self._oldest_queued_at: float | None = None
        self.accept_cap = WARMUP_CONN_CAP
        self.queue_cap = STRAY_QUEUE_CAP
        self.worker_cap = STRAY_WORKER_COUNT

    def on_new_conn(self, is_expected_peer: bool) -> None:
        """A TCP accept. The peer's resume dial is not an attack."""
        if is_expected_peer:
            return
        with self._lock:
            self._c += 1

    def on_invalid_frame(self) -> None:
        """Bad tag, unknown handle, stale sequence, or a frame that does not fit."""
        with self._lock:
            self._i += 1

    def on_first_frame_timeout(self) -> None:
        """The connection sat for 2 s without a valid first frame."""
        with self._lock:
            self._u += 1

    def set_workload(
        self, queued: int, busy_workers: int, oldest_queued_at: float | None = None
    ) -> None:
        """Update queued work, busy workers, and the oldest task's enqueue time."""
        with self._lock:
            self._queued = max(0, queued)
            self._busy_workers = max(0, busy_workers)
            self._oldest_queued_at = oldest_queued_at

    def pressure(self) -> float:
        """Maximum of queue fill, busy-worker share, and normalized wait, in [0, 1].

        The report does not specify how processing delay maps to [0, 1];
        the oldest queued task reaches full pressure after two seconds.
        """
        with self._lock:
            return self._pressure_locked()

    def roll(self) -> Sample:
        """Return this second's counts and start the next second at zero."""
        with self._lock:
            sample = Sample(self._c, self._i, self._u, self._pressure_locked())
            self._c = 0
            self._i = 0
            self._u = 0
            return sample

    def _pressure_locked(self) -> float:
        queued = self._queued / max(1, self.queue_cap)
        busy = self._busy_workers / max(1, self.worker_cap)
        delay = 0.0
        if self._oldest_queued_at is not None:
            delay = max(0.0, time.monotonic() - self._oldest_queued_at) / PROCESSING_DELAY_CAP_S
        return min(1.0, max(queued, busy, delay))


def note_peer_frame(monitor: Monitor | None, opened: object) -> None:
    """A frame on the authenticated chat socket.

    A frame that opens is valid peer traffic and is not an attack signal.
    A frame that does not open is invalid, so it counts toward i.
    """
    if monitor is not None and opened is None:
        monitor.on_invalid_frame()


def classify_stray(monitor: Monitor, sock: socket.socket) -> None:
    """Look at one connection that is not the established peer.

    The caller has already counted c. Silence for 2 s is u. Anything
    that arrives here is not the peer's resume, so it is i.
    """
    sock.settimeout(FIRST_FRAME_TIMEOUT_S)
    try:
        recv_msg(sock)
    except TimeoutError:
        monitor.on_first_frame_timeout()
        return
    except PeerClosed:
        monitor.on_first_frame_timeout()
        return
    except (ProtocolError, OSError, ValueError):
        monitor.on_invalid_frame()
        return
    monitor.on_invalid_frame()

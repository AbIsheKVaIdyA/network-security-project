"""Per-second counters for the exposed listening port (Section 13).

c counts new connections that are not the authenticated peer.
i counts invalid frames. u counts connections that send no valid first
frame within 2 seconds. A chat message that opens correctly never
touches these counters. p is how full the accept queue is.
"""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass

from common.timers import FIRST_FRAME_TIMEOUT_S, WARMUP_CONN_CAP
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
    """Counters for a single exposed listener. roll() starts the next second."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._c = 0
        self._i = 0
        self._u = 0
        self._open = 0
        self.accept_cap = WARMUP_CONN_CAP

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

    def set_open(self, count: int) -> None:
        """How many stranger connections are being held. This is the pressure input."""
        with self._lock:
            self._open = max(0, count)

    def pressure(self) -> float:
        """Queue fill in [0, 1]. One accept thread, so fill is the whole signal.

        # DESIGN CHOICE: G6. Pressure is the max of accept-queue fill and
        # busy-worker share. The client has one accept thread, so the
        # share is the same fill: open stranger sockets divided by the cap.
        """
        with self._lock:
            cap = max(1, self.accept_cap)
            return min(1.0, self._open / cap)

    def roll(self) -> Sample:
        """Return this second's counts and start the next second at zero."""
        with self._lock:
            sample = Sample(self._c, self._i, self._u, min(1.0, self._open / max(1, self.accept_cap)))
            self._c = 0
            self._i = 0
            self._u = 0
            return sample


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

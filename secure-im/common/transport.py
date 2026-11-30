"""Length-prefixed TCP framing.

TCP delivers a byte stream. One recv can return half a frame or two
frames, so every read goes through recv_exact. The 4-byte length is
checked before the body is read, so a huge length cannot force a huge
allocation.
"""

from __future__ import annotations

import socket

from common.errors import ProtocolError
from common.timers import MAX_FRAME


class PeerClosed(Exception):
    """The peer closed the TCP connection. Handshake callers stay silent."""


def send_msg(sock: socket.socket, payload: bytes, timeout: float | None = None) -> None:
    """Send one frame: 4-byte big-endian length, then the payload."""
    if len(payload) > MAX_FRAME:
        raise ProtocolError("frame exceeds MAX_FRAME")
    if timeout is not None:
        sock.settimeout(timeout)
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes. An empty recv means the peer closed."""
    if n < 0:
        raise ProtocolError("negative read length")
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if chunk == b"":
            raise PeerClosed()
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket, timeout: float | None = None) -> bytes:
    """Read one length-prefixed frame. Reject a length above MAX_FRAME.

    Pass a timeout in seconds to change the socket timeout. None leaves
    the current timeout alone, so a blocking reader is not interrupted
    by a send on another thread.
    """
    if timeout is not None:
        sock.settimeout(timeout)
    raw_len = recv_exact(sock, 4)
    length = int.from_bytes(raw_len, "big")
    if length == 0 or length > MAX_FRAME:
        # DESIGN CHOICE: an empty frame is not a handshake message. Reject
        # it before allocating, same as an oversized length.
        raise ProtocolError("bad frame length")
    return recv_exact(sock, length)

"""One direct chat after the peer handshake (Sections 9 and 10).

The record layer holds the per-direction keys and sequence numbers.
sent_buffer keeps every sealed frame until the peer confirms that
sequence. A move resends only the tail the peer missed, under the new
epoch keys, with the same sequence numbers. /end erases the keys and
the buffer. Python cannot wipe the old bytes in memory; we drop our
references and say so.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from common.codec import MsgType
from common.errors import ProtocolError
from common.record import DirKeys, RecordLayer


@dataclass
class ChatSession:
    s1: bytes
    me: str
    peer: str
    role: str
    master: bytes
    k_mig: bytes
    epoch: int
    record: RecordLayer
    my_pool: list[tuple[str, int]]
    peer_endpoints: list[tuple[str, int]] = field(default_factory=list)
    sent_buffer: dict[int, tuple[int, bytes]] = field(default_factory=dict)
    out_queue: list[tuple[int, bytes]] = field(default_factory=list)
    recent: deque = field(default_factory=deque)
    exposed_owner: str = ""
    live_endpoint: tuple[str, int] | None = None
    state: str = "ACTIVE"

    def seal(self, msg_type: int, body: bytes) -> bytes | None:
        """Protect one frame and remember it until the peer confirms delivery.

        During a move, chat text waits in out_queue. Control frames still
        go out, so the notice and the acknowledgement can finish the move.
        """
        if self.state == "ENDED":
            raise ProtocolError("session ended")
        if self.state == "MIGRATING" and msg_type == MsgType.MSG:
            self.out_queue.append((msg_type, body))
            return None
        frame = self.record.seal(msg_type, body)
        self.sent_buffer[self.record.send_seq] = (msg_type, body)
        return frame

    def open_frame(self, frame: bytes) -> tuple[int, bytes] | None:
        """Open a peer frame. None means drop it and leave the counter alone."""
        if self.state == "ENDED":
            return None
        return self.record.open(frame)

    def flush_out_queue(self) -> list[bytes]:
        """Seal chat that arrived during the move. Call only after it is over."""
        queued = self.out_queue
        self.out_queue = []
        frames: list[bytes] = []
        for msg_type, body in queued:
            frame = self.seal(msg_type, body)
            if frame is not None:
                frames.append(frame)
        return frames

    def erase(self) -> None:
        """Forget the chat keys. Later frames for this session cannot be opened.

        The process may still hold copies the allocator has not reused.
        That is an accepted limit of CPython (BUILD_GUIDE pitfall 12).
        """
        self.state = "ENDED"
        self.master = bytes(32)
        self.k_mig = bytes(32)
        self.sent_buffer.clear()
        self.out_queue.clear()
        self.peer_endpoints.clear()
        # Different dummy keys so the two directions are not a two-time pad
        # of zeros if something seals after the session has ended.
        self.record.send_keys = DirKeys(b"\x00" * 32, b"\x01" * 32)
        self.record.recv_keys = DirKeys(b"\x02" * 32, b"\x03" * 32)
        self.record.handle = b"\x00" * 8


def take_text(body: bytes) -> str:
    """Chat text is the MSG body. Reject a body that is not UTF-8."""
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        raise ProtocolError("bad chat text") from None
    if text == "":
        raise ProtocolError("empty chat text")
    return text


def end_body() -> bytes:
    return b""


def is_end(msg_type: int) -> bool:
    return msg_type == MsgType.END


def is_end_ack(msg_type: int) -> bool:
    return msg_type == MsgType.END_ACK

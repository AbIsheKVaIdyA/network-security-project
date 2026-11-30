"""Protected frames for the server channel and the direct chat (Section 7).

Frame = Header(Ver, Handle, Dir, Seq) || Ciphertext || Tag
Ciphertext = padded plaintext XOR HMAC-keystream(K_enc, Seq)
Tag = HMAC(K_mac, Header || Ciphertext)

The receiver checks the tag first, then the handle, direction and sequence
number, and only then decrypts. A failed frame returns None and changes
no counter. Reflected frames fail because each direction has its own keys.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from dataclasses import dataclass

from common.codec import pad_plaintext, unpad_plaintext
from common.crypto import keystream, tag_ok
from common.errors import ProtocolError
from common.timers import MAX_FRAME

# Ver(1) | Handle(8) | Dir(1) | Seq(8) = 18 bytes.
HEADER = struct.Struct(">B8sBQ")
TAG_LEN = 32

# DESIGN CHOICE: the report names the version field and does not pick a number.
VER = 1

# DESIGN CHOICE: direction codes are unspecified. BUILD_GUIDE suggests
# 1 = client to server, 2 = server to client, 3 = initiator to responder,
# 4 = responder to initiator.
C2S = 1
S2C = 2
A2B = 3
B2A = 4
_DIRS = (C2S, S2C, A2B, B2A)


@dataclass(frozen=True)
class DirKeys:
    """Encryption key and MAC key for one direction. They are not interchangeable."""

    enc: bytes
    mac: bytes

    def __post_init__(self) -> None:
        if len(self.enc) != 32 or len(self.mac) != 32:
            raise ProtocolError("direction keys must be 32 bytes")


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right, strict=True))


class RecordLayer:
    """One direction pair: keys we send with, and keys we accept.

    send_seq and recv_seq start at 0. The first sealed frame is sequence 1
    (Section 10, MSG Seq=1). Fin_S on the server channel is S2C sequence 1.

    # DESIGN CHOICE: G5. The initial counter is unspecified. Starting the
    # stored counter at 0 makes the first frame Seq 1, which matches the
    # Section 10 diagram.
    """

    def __init__(
        self,
        handle: bytes,
        send_dir: int,
        recv_dir: int,
        send_keys: DirKeys,
        recv_keys: DirKeys,
        send_seq: int = 0,
        recv_seq: int = 0,
    ) -> None:
        if len(handle) != 8:
            raise ProtocolError("handle must be 8 bytes")
        if send_dir not in _DIRS or recv_dir not in _DIRS or send_dir == recv_dir:
            raise ProtocolError("bad direction")
        # Same key in both directions is a two-time pad and lets a reflection verify.
        if send_keys.enc == recv_keys.enc or send_keys.mac == recv_keys.mac:
            raise ProtocolError("directions need separate keys")
        if not (0 <= send_seq < 2**64 and 0 <= recv_seq < 2**64):
            raise ProtocolError("sequence number does not fit in 64 bits")
        self.handle = handle
        self.send_dir = send_dir
        self.recv_dir = recv_dir
        self.send_keys = send_keys
        self.recv_keys = recv_keys
        self.send_seq = send_seq
        self.recv_seq = recv_seq

    def seal(self, msg_type: int, body: bytes) -> bytes:
        """Encrypt and tag one message. Sequence advances only after the frame is built."""
        pt = pad_plaintext(msg_type, body)
        seq = self.send_seq + 1
        if seq >= 2**64:
            raise ProtocolError("sequence space exhausted")
        ct = _xor(pt, keystream(self.send_keys.enc, seq, len(pt)))
        hdr = HEADER.pack(VER, self.handle, self.send_dir, seq)
        # The tag covers the header and the ciphertext, so a flipped bit in
        # either one fails before we decrypt (Section 7).
        tag = hmac.new(self.send_keys.mac, hdr + ct, hashlib.sha256).digest()
        frame = hdr + ct + tag
        if len(frame) > MAX_FRAME:
            raise ProtocolError("frame exceeds MAX_FRAME")
        self.send_seq = seq
        return frame

    def frame_at(self, seq: int, msg_type: int, body: bytes) -> bytes:
        """Rebuild a frame we already sent, under the keys installed now.

        A move resends anything the peer missed. The sequence number stays
        the one it had, and send_seq does not move, so the next new frame
        still follows the highest sequence we have used.
        """
        if not 1 <= seq <= self.send_seq:
            raise ProtocolError("resend sequence is outside the sent range")
        pt = pad_plaintext(msg_type, body)
        ct = _xor(pt, keystream(self.send_keys.enc, seq, len(pt)))
        hdr = HEADER.pack(VER, self.handle, self.send_dir, seq)
        tag = hmac.new(self.send_keys.mac, hdr + ct, hashlib.sha256).digest()
        frame = hdr + ct + tag
        if len(frame) > MAX_FRAME:
            raise ProtocolError("frame exceeds MAX_FRAME")
        return frame

    def open(self, frame: bytes) -> tuple[int, bytes] | None:
        """Return (type, body), or None if the frame must be dropped.

        Nothing is updated on failure: not the sequence number, not the handle.
        The caller counts a None as an invalid frame (Section 13, counter i).
        """
        if not isinstance(frame, (bytes, bytearray)):
            return None
        frame = bytes(frame)
        if len(frame) < HEADER.size + TAG_LEN:
            return None
        hdr = frame[: HEADER.size]
        tag = frame[-TAG_LEN:]
        ct = frame[HEADER.size : -TAG_LEN]
        expected = hmac.new(self.recv_keys.mac, hdr + ct, hashlib.sha256).digest()
        # Tag first. A malleable XOR ciphertext is never acted on (Section 7).
        if not tag_ok(expected, tag):
            return None
        ver, handle, direction, seq = HEADER.unpack(hdr)
        # The tag already covers these fields. Checking them still matters:
        # a peer who has the MAC key must not move a frame across handles,
        # directions, or versions.
        if ver != VER or handle != self.handle or direction != self.recv_dir:
            return None
        if seq != self.recv_seq + 1:
            return None
        try:
            pt = _xor(ct, keystream(self.recv_keys.enc, seq, len(ct)))
            msg_type, body = unpad_plaintext(pt)
        except (ProtocolError, ValueError):
            return None
        self.recv_seq = seq
        return msg_type, body

    def rekey(self, handle: bytes, send_keys: DirKeys, recv_keys: DirKeys) -> None:
        """Install the next epoch's handle and keys. Sequence numbers stay.

        Migration changes keys and keeps Seq (Section 12). Resetting Seq
        under the new keys is safe only because the keys changed; this method
        does not reset it, so no message number is reused.
        """
        if len(handle) != 8:
            raise ProtocolError("handle must be 8 bytes")
        if send_keys.enc == recv_keys.enc or send_keys.mac == recv_keys.mac:
            raise ProtocolError("directions need separate keys")
        self.handle = handle
        self.send_keys = send_keys
        self.recv_keys = recv_keys

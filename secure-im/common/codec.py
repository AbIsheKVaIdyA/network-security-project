"""Canonical bytes for transcripts, KDF inputs, and protected plaintexts.

Cleartext handshakes (HELLO, CHALLENGE, AUTH, M1, M2, M3, RESUME_REQ,
RESUME_RESP) have no type byte. The connection state says which message
comes next. Encode those as enc(field1, field2, ...).

A protected frame hides its type. The plaintext is
type (1 byte) | body length (2 bytes) | body | zero padding.
"""

from __future__ import annotations

from enum import IntEnum

from common.errors import ProtocolError
from common.timers import MAX_CHAT_TEXT, PAD_MULTIPLE


class MsgType(IntEnum):
    """Type byte inside the ciphertext. The number is not a header field.

    # DESIGN CHOICE: the report names these messages and does not assign
    # numeric codes. Codes follow the BUILD_GUIDE table, server channel
    # first, then the peer channel, starting at 1. Zero is unused so a
    # block of zero bytes is not a valid type.
    """

    FIN_S = 1
    LIST = 2
    USER_LIST = 3
    CHAT_REQ = 4
    CHAT_NOTIFY = 5
    CHAT_REFUSED = 6
    ACCEPT = 7
    DECLINE = 8
    CANCEL = 9
    CHAT_OK = 10
    SESSION_END = 11
    FIN_B = 12
    ENDPOINTS = 13
    MSG = 14
    END = 15
    END_ACK = 16
    MIGRATE_NOTICE = 17
    MIGRATE_ACK = 18
    RESUME_DONE = 19


def enc(*fields: bytes) -> bytes:
    """Length-prefixed concatenation.

    # DESIGN CHOICE: byte layouts are unspecified (BUILD_GUIDE G1). Each
    # field is a 4-byte big-endian length plus the field itself. Two
    # different lists of fields cannot produce the same bytes, which is
    # what keeps a signature over one transcript from verifying as another.
    """
    out = bytearray()
    for field in fields:
        if not isinstance(field, (bytes, bytearray)):
            raise ProtocolError("canonical field must be bytes")
        out += len(field).to_bytes(4, "big")
        out += field
    return bytes(out)


def dec(payload: bytes) -> tuple[bytes, ...]:
    """Split a buffer produced by enc. Reject a truncated length or field.

    The handshake uses this for HELLO, CHALLENGE and AUTH. A short buffer
    is a malformed message, not a partial read: TCP framing already
    delivered one whole payload.
    """
    if not isinstance(payload, (bytes, bytearray)):
        raise ProtocolError("canonical payload must be bytes")
    view = bytes(payload)
    fields: list[bytes] = []
    index = 0
    while index < len(view):
        if len(view) - index < 4:
            raise ProtocolError("truncated field length")
        size = int.from_bytes(view[index : index + 4], "big")
        index += 4
        if size > len(view) - index:
            raise ProtocolError("truncated field")
        fields.append(view[index : index + size])
        index += size
    return tuple(fields)


def pad_plaintext(msg_type: int, body: bytes) -> bytes:
    """Encode and pad a protected plaintext to a multiple of 256 bytes.

    # DESIGN CHOICE: G5. Padding size is unspecified. Every plaintext is
    # padded with zeros up to a multiple of 256 bytes. Chat text is capped
    # at 200 bytes, so every MSG frame has the same length. Other messages
    # may be longer; an endpoint list is not chat text.
    """
    if not isinstance(body, (bytes, bytearray)):
        raise ProtocolError("body must be bytes")
    body = bytes(body)
    try:
        msg_type = int(MsgType(msg_type))
    except ValueError:
        raise ProtocolError("bad message type") from None
    if msg_type == MsgType.MSG and len(body) > MAX_CHAT_TEXT:
        raise ProtocolError("chat text exceeds cap")
    if len(body) > 0xFFFF:
        raise ProtocolError("body does not fit in 2 bytes")
    raw = bytes((msg_type,)) + len(body).to_bytes(2, "big") + body
    pad_len = (-len(raw)) % PAD_MULTIPLE
    return raw + bytes(pad_len)


def unpad_plaintext(padded: bytes) -> tuple[int, bytes]:
    """Reverse pad_plaintext. Reject a non-minimal pad or a non-zero tail.

    body_len is what finds the end of the body. Padding is zeros, so
    without that length a body that itself ends in zeros would be ambiguous.
    """
    if len(padded) == 0 or len(padded) % PAD_MULTIPLE != 0 or len(padded) < 3:
        raise ProtocolError("bad padding")
    msg_type = padded[0]
    body_len = int.from_bytes(padded[1:3], "big")
    if 3 + body_len > len(padded):
        raise ProtocolError("bad padding")
    body = padded[3 : 3 + body_len]
    tail = padded[3 + body_len :]
    if tail != bytes(len(tail)):
        raise ProtocolError("bad padding")
    raw_len = 3 + body_len
    expect = raw_len + ((-raw_len) % PAD_MULTIPLE)
    if len(padded) != expect:
        raise ProtocolError("bad padding")
    try:
        msg_type = int(MsgType(msg_type))
    except ValueError:
        raise ProtocolError("bad message type") from None
    if msg_type == MsgType.MSG and len(body) > MAX_CHAT_TEXT:
        raise ProtocolError("chat text exceeds cap")
    return msg_type, body

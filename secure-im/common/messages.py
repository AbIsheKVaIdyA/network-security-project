"""Bodies of the protected server-channel messages (Section 8).

The type byte is inside the ciphertext. These builders fill only the body.
Every field is length-prefixed, same as a signature transcript, so a name
cannot be parsed as an endpoint.

# DESIGN CHOICE: G1. The report names the messages and does not fix the
# field layout. Ports are 2-byte big-endian values. S1 and ReqID are 16
# bytes. CHAT_REFUSED carries the target name. A client CANCEL is empty
# because a user has at most one outstanding request; the server's notice
# to the other side carries the ReqID.
"""

from __future__ import annotations

from common.codec import dec, enc
from common.errors import ProtocolError

REQ_ID_LEN = 16
S1_LEN = 16
ROLE_INITIATOR = "initiator"
ROLE_RESPONDER = "responder"


def _text(raw: bytes, label: str) -> str:
    if not raw or b"\x00" in raw or len(raw) > 64:
        raise ProtocolError(f"bad {label}")
    try:
        return raw.decode("utf-8")
    except UnicodeError:
        raise ProtocolError(f"bad {label}") from None


def _endpoint(host_b: bytes, port_b: bytes) -> tuple[str, int]:
    # The server stores this pair and hands it to the peer. It is not
    # checked against the TCP source address (Section 3).
    if not host_b or b"\x00" in host_b or len(host_b) > 255 or len(port_b) != 2:
        raise ProtocolError("bad endpoint")
    port = int.from_bytes(port_b, "big")
    if not 1 <= port <= 65535:
        raise ProtocolError("bad endpoint")
    try:
        host = host_b.decode("utf-8")
    except UnicodeError:
        raise ProtocolError("bad endpoint") from None
    return host, port


def _port(port: int) -> bytes:
    if not 1 <= port <= 65535:
        raise ProtocolError("bad endpoint")
    return port.to_bytes(2, "big")


def body_user_list(names: list[str]) -> bytes:
    """READY user ids only. Endpoints are never included (Section 8)."""
    return enc(*(name.encode("utf-8") for name in names))


def parse_user_list(body: bytes) -> list[str]:
    return [_text(field, "name") for field in dec(body)]


def body_chat_req(target: str, host: str, port: int) -> bytes:
    return enc(target.encode("utf-8"), host.encode("utf-8"), _port(port))


def parse_chat_req(body: bytes) -> tuple[str, str, int]:
    fields = dec(body)
    if len(fields) != 3:
        raise ProtocolError("bad CHAT_REQ")
    host, port = _endpoint(fields[1], fields[2])
    return _text(fields[0], "name"), host, port


def body_notify(requester: str, req_id: bytes) -> bytes:
    if len(req_id) != REQ_ID_LEN:
        raise ProtocolError("bad req id")
    return enc(requester.encode("utf-8"), req_id)


def parse_notify(body: bytes) -> tuple[str, bytes]:
    fields = dec(body)
    if len(fields) != 2 or len(fields[1]) != REQ_ID_LEN:
        raise ProtocolError("bad CHAT_NOTIFY")
    return _text(fields[0], "name"), fields[1]


def body_refused(target: str) -> bytes:
    return enc(target.encode("utf-8"))


def parse_refused(body: bytes) -> str:
    fields = dec(body)
    if len(fields) != 1:
        raise ProtocolError("bad CHAT_REFUSED")
    return _text(fields[0], "name")


def body_accept(req_id: bytes, host: str, port: int) -> bytes:
    if len(req_id) != REQ_ID_LEN:
        raise ProtocolError("bad req id")
    return enc(req_id, host.encode("utf-8"), _port(port))


def parse_accept(body: bytes) -> tuple[bytes, str, int]:
    fields = dec(body)
    if len(fields) != 3 or len(fields[0]) != REQ_ID_LEN:
        raise ProtocolError("bad ACCEPT")
    host, port = _endpoint(fields[1], fields[2])
    return fields[0], host, port


def body_decline(req_id: bytes) -> bytes:
    if len(req_id) != REQ_ID_LEN:
        raise ProtocolError("bad req id")
    return enc(req_id)


def parse_decline(body: bytes) -> bytes:
    fields = dec(body)
    if len(fields) != 1 or len(fields[0]) != REQ_ID_LEN:
        raise ProtocolError("bad DECLINE")
    return fields[0]


def body_cancel_notice(req_id: bytes) -> bytes:
    """Server to target: this ReqID is no longer reserved."""
    if len(req_id) != REQ_ID_LEN:
        raise ProtocolError("bad req id")
    return enc(req_id)


def parse_cancel_notice(body: bytes) -> bytes:
    fields = dec(body)
    if len(fields) != 1 or len(fields[0]) != REQ_ID_LEN:
        raise ProtocolError("bad CANCEL")
    return fields[0]


def body_chat_ok(s1: bytes, peer: str, host: str, port: int, role: str) -> bytes:
    if len(s1) != S1_LEN or role not in (ROLE_INITIATOR, ROLE_RESPONDER):
        raise ProtocolError("bad CHAT_OK")
    return enc(s1, peer.encode("utf-8"), host.encode("utf-8"), _port(port), role.encode("utf-8"))


def parse_chat_ok(body: bytes) -> tuple[bytes, str, str, int, str]:
    fields = dec(body)
    if len(fields) != 5 or len(fields[0]) != S1_LEN:
        raise ProtocolError("bad CHAT_OK")
    host, port = _endpoint(fields[2], fields[3])
    role = _text(fields[4], "role")
    if role not in (ROLE_INITIATOR, ROLE_RESPONDER):
        raise ProtocolError("bad CHAT_OK")
    return fields[0], _text(fields[1], "name"), host, port, role


def body_session_end(s1: bytes) -> bytes:
    if len(s1) != S1_LEN:
        raise ProtocolError("bad S1")
    return enc(s1)


def parse_session_end(body: bytes) -> bytes:
    fields = dec(body)
    if len(fields) != 1 or len(fields[0]) != S1_LEN:
        raise ProtocolError("bad SESSION_END")
    return fields[0]

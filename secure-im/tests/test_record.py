"""M1 checks: a protected frame survives only when tag, direction, and Seq all match."""

from __future__ import annotations

import hashlib

import pytest

from common.codec import MsgType, enc, pad_plaintext, unpad_plaintext
from common.errors import ProtocolError
from common.record import A2B, B2A, C2S, S2C, VER, DirKeys, RecordLayer
from common.timers import MAX_CHAT_TEXT, PAD_MULTIPLE


def _keys(label: bytes) -> DirKeys:
    return DirKeys(
        hashlib.sha256(b"enc" + label).digest(),
        hashlib.sha256(b"mac" + label).digest(),
    )


def _pair(handle: bytes = b"session1"):
    """Alice sends A2B and accepts B2A. Bob is the opposite. Same handle, different keys."""
    a2b = _keys(b"A2B")
    b2a = _keys(b"B2A")
    alice = RecordLayer(handle, A2B, B2A, a2b, b2a)
    bob = RecordLayer(handle, B2A, A2B, b2a, a2b)
    return alice, bob


def test_enc_lists_do_not_alias():
    # A length prefix stops "ab"|"c" from looking like "a"|"bc".
    assert enc(b"ab", b"c") != enc(b"a", b"bc")
    assert enc(b"ab", b"c") == (2).to_bytes(4, "big") + b"ab" + (1).to_bytes(4, "big") + b"c"


def test_chat_frames_share_one_padded_length():
    short = pad_plaintext(MsgType.MSG, b"hi")
    full = pad_plaintext(MsgType.MSG, b"x" * MAX_CHAT_TEXT)
    assert len(short) == len(full) == PAD_MULTIPLE
    assert unpad_plaintext(short) == (MsgType.MSG, b"hi")
    assert unpad_plaintext(full) == (MsgType.MSG, b"x" * MAX_CHAT_TEXT)
    with pytest.raises(ProtocolError, match="chat text exceeds cap"):
        pad_plaintext(MsgType.MSG, b"x" * (MAX_CHAT_TEXT + 1))


def test_seal_open_round_trip_and_per_direction_seq():
    alice, bob = _pair()
    to_bob = alice.seal(MsgType.MSG, b"hello")
    to_alice = bob.seal(MsgType.MSG, b"world")
    # Each direction starts at Seq 1. Alice's send does not consume Bob's counter.
    assert alice.send_seq == 1 and bob.send_seq == 1
    assert bob.open(to_bob) == (MsgType.MSG, b"hello")
    assert alice.open(to_alice) == (MsgType.MSG, b"world")
    assert alice.recv_seq == 1 and bob.recv_seq == 1
    assert len(to_bob) == len(to_alice)
    # The header version is clear. The message type sits under the keystream.
    assert to_bob[0] == VER
    assert b"hello" not in to_bob


def test_every_bit_flip_is_rejected_and_seq_stays():
    alice, bob = _pair()
    frame = alice.seal(MsgType.MSG, b"payload")
    original = bob.recv_seq
    for index in range(len(frame) * 8):
        flipped = bytearray(frame)
        flipped[index // 8] ^= 1 << (index % 8)
        assert bob.open(bytes(flipped)) is None
        assert bob.recv_seq == original
    # The real frame is still the next expected one.
    assert bob.open(frame) == (MsgType.MSG, b"payload")
    assert bob.recv_seq == 1


def test_replay_and_reorder_are_rejected():
    alice, bob = _pair()
    first = alice.seal(MsgType.MSG, b"one")
    second = alice.seal(MsgType.MSG, b"two")
    third = alice.seal(MsgType.MSG, b"three")
    # Seq 2 before Seq 1 is not the next value.
    assert bob.open(second) is None
    assert bob.recv_seq == 0
    assert bob.open(first) == (MsgType.MSG, b"one")
    # A gap is rejected the same way as a replay.
    assert bob.open(third) is None
    assert bob.recv_seq == 1
    assert bob.open(second) == (MsgType.MSG, b"two")
    assert bob.open(first) is None
    assert bob.recv_seq == 2
    assert bob.open(third) == (MsgType.MSG, b"three")
    assert bob.open(third) is None
    assert bob.recv_seq == 3


def test_reflected_frame_is_rejected():
    alice, bob = _pair()
    from_bob = bob.seal(MsgType.MSG, b"hi")
    assert alice.open(from_bob) == (MsgType.MSG, b"hi")
    echoed = alice.seal(MsgType.MSG, b"echo")
    # Alice sealed this A2B. Feeding it back to Alice is a reflection.
    assert alice.open(echoed) is None
    assert alice.recv_seq == 1
    # Bob, who holds the A2B receive keys, still accepts it.
    assert bob.open(echoed) == (MsgType.MSG, b"echo")


def test_wrong_session_keys_are_rejected():
    alice, bob = _pair()
    frame = alice.seal(MsgType.MSG, b"secret")
    stranger = RecordLayer(b"session1", B2A, A2B, _keys(b"other-send"), _keys(b"other-recv"))
    assert stranger.open(frame) is None
    assert stranger.recv_seq == 0
    assert bob.open(frame) == (MsgType.MSG, b"secret")


def test_wrong_handle_is_rejected_without_advancing_seq():
    alice, bob = _pair(b"handle-a")
    frame = alice.seal(MsgType.FIN_B, b"")
    other = RecordLayer(b"handle-b", B2A, A2B, _keys(b"B2A"), _keys(b"A2B"))
    assert other.open(frame) is None
    assert other.recv_seq == 0
    assert bob.open(frame) == (MsgType.FIN_B, b"")


def test_server_channel_directions():
    c2s = _keys(b"C2S")
    s2c = _keys(b"S2C")
    client = RecordLayer(b"chan-id!", C2S, S2C, c2s, s2c)
    server = RecordLayer(b"chan-id!", S2C, C2S, s2c, c2s)
    fin_s = server.seal(MsgType.FIN_S, b"\x11" * 32)
    assert client.open(fin_s) == (MsgType.FIN_S, b"\x11" * 32)
    listing = client.seal(MsgType.LIST, b"")
    assert server.open(listing) == (MsgType.LIST, b"")
    # A client frame presented to the client is the server-channel reflection.
    assert client.open(listing) is None
    assert client.recv_seq == 1


def test_rekey_keeps_sequence_numbers():
    alice, bob = _pair()
    assert bob.open(alice.seal(MsgType.MSG, b"before")) == (MsgType.MSG, b"before")
    new_a2b = _keys(b"epoch-A2B")
    new_b2a = _keys(b"epoch-B2A")
    alice.rekey(b"epoch-h1", new_a2b, new_b2a)
    bob.rekey(b"epoch-h1", new_b2a, new_a2b)
    assert alice.send_seq == 1 and bob.recv_seq == 1
    nxt = alice.seal(MsgType.MSG, b"after")
    assert alice.send_seq == 2
    assert bob.open(nxt) == (MsgType.MSG, b"after")
    assert bob.recv_seq == 2

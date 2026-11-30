"""Per-process randomness (design report Section 4).

The course spec forbids a CSPRNG for protocol values. Python's random
module is a Mersenne Twister: raw outputs on the wire would let an
observer rebuild the generator and predict the next nonce or exponent.

Each process therefore seeds random once from OS entropy, draws a
256-bit K_local the same way, and returns only HMAC-SHA256(K_local,
raw || counter). K_local is never published. OS entropy is used only
for that one-time seed (BUILD_GUIDE gap G14). Call random only inside
this class.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import threading


class Rng:
    """One RNG per process. Pass that instance around; construct it once."""

    def __init__(self) -> None:
        # No argument: seed once from the OS. This is the only place OS
        # entropy is allowed to enter the PRNG (Section 4, gap G14).
        random.seed()
        # K_local stays in this process. HMAC under this key stops an
        # observer from walking outputs back to the Mersenne Twister state.
        self._k_local = random.getrandbits(256).to_bytes(32, "big")
        self._ctr = 0
        # random and the counter are shared. The lock stops two threads
        # from drawing the same counter.
        self._lock = threading.Lock()

    def bytes32(self) -> bytes:
        """32 secret bytes. Raw generator output never leaves this method."""
        with self._lock:
            self._ctr += 1
            raw = random.getrandbits(256).to_bytes(32, "big")
            ctr = self._ctr.to_bytes(8, "big")
            key = self._k_local
        return hmac.new(key, raw + ctr, hashlib.sha256).digest()

    def nonce(self) -> bytes:
        """128-bit nonce (Section 4). A fresh HMAC draw, truncated to 16 bytes."""
        return self.bytes32()[:16]

    def handle(self) -> bytes:
        """64-bit handle (Section 4). A fresh HMAC draw, truncated to 8 bytes."""
        return self.bytes32()[:8]

    def dh_exponent(self) -> int:
        """256-bit DH exponent. Values below 2 are retried so g^x is not 1 or g."""
        while True:
            exponent = int.from_bytes(self.bytes32(), "big")
            if exponent >= 2:
                return exponent

    def pick_index(self, n: int, label: bytes) -> int:
        """Index in 0 .. n-1 for choosing an endpoint from a private pool.

        # DESIGN CHOICE: Section 14 says a planned successor is an HMAC of a
        # local secret and a counter, and the input layout is unspecified.
        # We use HMAC(K_local, label || counter) mod n. The label separates
        # different kinds of picks. The counter is the same locked counter
        # as bytes32, so two picks cannot reuse it.
        """
        if n <= 0:
            raise ValueError("n must be positive")
        with self._lock:
            self._ctr += 1
            ctr = self._ctr.to_bytes(8, "big")
            key = self._k_local
        digest = hmac.new(key, label + ctr, hashlib.sha256).digest()
        return int.from_bytes(digest, "big") % n

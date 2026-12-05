"""Short local check that a flood makes the exposed port move.

This talks only to 127.0.0.1, and only for a few seconds at the demo
rate. It is the classroom check for the risk score, not a general tool.
"""

from __future__ import annotations

import argparse
import socket
import time
from threading import Event

from common.timers import MAX_FRAME

LOCAL = "127.0.0.1"
MAX_RATE = 50
MAX_SECONDS = 10
SHOWCASE_RATE = 10
SHOWCASE_SECONDS = 3.0
SHOWCASE_MAX_ATTEMPTS = int(SHOWCASE_RATE * SHOWCASE_SECONDS)
MIN_CHAT_PORT = 6100
MAX_CHAT_PORT = 6307


def burst(host: str, port: int, count: int, mode: str, frame: bytes | None = None) -> int:
    """Open `count` connections. Return how many the OS accepted.

    `conn` sends nothing, `garbage` sends fixed junk, and `replay` sends a
    captured length-prefixed project frame to a new local connection.
    """
    if host != LOCAL:
        raise ValueError("flood is only for the local demo on 127.0.0.1")
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    if not 1 <= count <= MAX_RATE * MAX_SECONDS:
        raise ValueError(f"connection count must be 1..{MAX_RATE * MAX_SECONDS}")
    if mode not in ("conn", "garbage", "replay"):
        raise ValueError("mode must be conn, garbage or replay")
    if mode == "replay":
        if frame is None or not 4 <= len(frame) <= MAX_FRAME + 4:
            raise ValueError("replay requires one bounded length-prefixed frame")
        length = int.from_bytes(frame[:4], "big")
        if length == 0 or length != len(frame) - 4:
            raise ValueError("replay frame length prefix does not match")
    elif frame is not None:
        raise ValueError("a frame is only valid in replay mode")
    opened = 0
    held: list[socket.socket] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(1.0)
                sock.connect((host, port))
            except OSError:
                sock.close()
                continue
            if mode == "garbage":
                try:
                    sock.sendall(b"\x00\x00\x00\x04junk")
                except OSError:
                    sock.close()
                    continue
            elif mode == "replay":
                try:
                    sock.sendall(frame)
                except OSError:
                    sock.close()
                    continue
            held.append(sock)
            opened += 1
        return opened
    finally:
        for sock in held:
            try:
                sock.close()
            except OSError:
                pass


def run_showcase_flood(port: int, mode: str, cancel: Event) -> tuple[int, int]:
    """Run one fixed, cancellable loopback-only flood demo."""
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    if mode not in ("conn", "garbage"):
        raise ValueError("showcase mode must be conn or garbage")

    deadline = time.monotonic() + SHOWCASE_SECONDS
    attempted = 0
    opened = 0
    while (
        attempted < SHOWCASE_MAX_ATTEMPTS
        and time.monotonic() < deadline
        and not cancel.is_set()
    ):
        attempted += 1
        opened += burst(LOCAL, port, 1, mode)
        remaining = deadline - time.monotonic()
        if remaining > 0 and cancel.wait(min(1 / SHOWCASE_RATE, remaining)):
            break
    return attempted, opened


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded local demo traffic for secure-im")
    parser.add_argument("mode", choices=("conn", "garbage", "replay"))
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--rate", type=int, default=MAX_RATE)
    parser.add_argument("--seconds", type=float, default=4.0)
    parser.add_argument("--frame-hex", help="captured length-prefixed frame (replay mode only)")
    args = parser.parse_args(argv)
    if not 1 <= args.rate <= MAX_RATE:
        raise SystemExit(f"rate must be 1..{MAX_RATE}")
    if not 0 < args.seconds <= MAX_SECONDS:
        raise SystemExit(f"seconds must be above 0 and at most {MAX_SECONDS}")
    if not MIN_CHAT_PORT <= args.port <= MAX_CHAT_PORT:
        raise SystemExit(f"port must be a secure-im chat demo port ({MIN_CHAT_PORT}..{MAX_CHAT_PORT})")
    if args.mode == "replay":
        if not args.frame_hex:
            raise SystemExit("--frame-hex is required for replay")
        try:
            frame = bytes.fromhex(args.frame_hex)
        except ValueError as exc:
            raise SystemExit("--frame-hex must contain hexadecimal bytes") from exc
    else:
        if args.frame_hex is not None:
            raise SystemExit("--frame-hex is only valid for replay")
        frame = None
    gap = 1.0 / args.rate
    deadline = time.monotonic() + args.seconds
    total = 0
    while time.monotonic() < deadline:
        total += burst(LOCAL, args.port, 1, args.mode, frame)
        time.sleep(gap)
    print(f"opened {total} {args.mode} connections to {LOCAL}:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

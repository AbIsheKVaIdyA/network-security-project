"""Short local check that a flood makes the exposed port move.

This talks only to 127.0.0.1, and only for a few seconds at the demo
rate. It is the classroom check for the risk score, not a general tool.
"""

from __future__ import annotations

import argparse
import socket
import time

LOCAL = "127.0.0.1"
MAX_RATE = 50
MAX_SECONDS = 10


def burst(host: str, port: int, count: int, mode: str) -> int:
    """Open `count` connections. Return how many the OS accepted.

    `conn` sends nothing. `garbage` sends one fixed junk frame.
    """
    if host != LOCAL:
        raise ValueError("flood is only for the local demo on 127.0.0.1")
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    if mode not in ("conn", "garbage"):
        raise ValueError("mode must be conn or garbage")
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
            held.append(sock)
            opened += 1
        return opened
    finally:
        for sock in held:
            try:
                sock.close()
            except OSError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local demo flood against an exposed IM port")
    parser.add_argument("mode", choices=("conn", "garbage"))
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--rate", type=int, default=MAX_RATE)
    parser.add_argument("--seconds", type=float, default=4.0)
    args = parser.parse_args(argv)
    if not 1 <= args.rate <= MAX_RATE:
        raise SystemExit(f"rate must be 1..{MAX_RATE}")
    if not 0 < args.seconds <= MAX_SECONDS:
        raise SystemExit(f"seconds must be above 0 and at most {MAX_SECONDS}")
    gap = 1.0 / args.rate
    deadline = time.monotonic() + args.seconds
    total = 0
    while time.monotonic() < deadline:
        total += burst(LOCAL, args.port, 1, args.mode)
        time.sleep(gap)
    print(f"opened {total} {args.mode} connections to {LOCAL}:{args.port}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

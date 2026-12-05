"""One bounded loopback relay for the secure-im server's local demo."""

from __future__ import annotations

import argparse
import select
import socket
import time

from common.timers import SERVER_PORT

LOCAL = "127.0.0.1"
MAX_SECONDS = 30.0
MAX_RELAY_BYTES = 262_144


def relay_once(listen_port: int, duration: float, byte_limit: int) -> int:
    """Relay one local client to the fixed local secure-im server."""
    if not 1 <= listen_port <= 65535 or listen_port == SERVER_PORT:
        raise ValueError("proxy listen port must be a non-server local port")
    if not 0 < duration <= MAX_SECONDS:
        raise ValueError(f"duration must be at most {MAX_SECONDS:g} seconds")
    if not 1 <= byte_limit <= MAX_RELAY_BYTES:
        raise ValueError(f"byte limit must be at most {MAX_RELAY_BYTES}")

    deadline = time.monotonic() + duration
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((LOCAL, listen_port))
        listener.listen(1)
        listener.settimeout(duration)
        client, _addr = listener.accept()
    with client:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return 0
        upstream = socket.create_connection((LOCAL, SERVER_PORT), timeout=min(2.0, remaining))
        with upstream:
            client.settimeout(1.0)
            upstream.settimeout(1.0)
            peers = {client: upstream, upstream: client}
            total = 0
            while time.monotonic() < deadline:
                readable, _, _ = select.select(
                    list(peers), [], [], min(0.25, deadline - time.monotonic())
                )
                for source in readable:
                    if total >= byte_limit:
                        return total
                    data = source.recv(min(4096, byte_limit - total))
                    if not data:
                        return total
                    total += len(data)
                    peers[source].sendall(data)
            return total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Relay one loopback client to 127.0.0.1:5000 without parsing payloads"
    )
    parser.add_argument("--listen-port", type=int, default=5001)
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--max-bytes", type=int, default=MAX_RELAY_BYTES)
    args = parser.parse_args(argv)
    try:
        count = relay_once(args.listen_port, args.seconds, args.max_bytes)
    except (OSError, ValueError) as exc:
        raise SystemExit(str(exc)) from exc
    print(f"relayed {count} local bytes; payload was not interpreted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

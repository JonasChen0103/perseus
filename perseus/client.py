"""Client for the worker's Unix socket.

Also a tiny CLI for poking the worker by hand:  python3 -m perseus.client <tool> '<json args>'
"""

from __future__ import annotations

import json
import socket
import sys
import time

SOCK = "/ipc/worker.sock"


class WorkerError(Exception):
    """The worker refused or failed the call; the message is safe to show."""


def _connect(s: socket.socket, timeout: float) -> None:
    """The worker serves one request at a time, and callers wait in its queue. When that queue is
    full, a new caller is not made to wait: it is turned away at once (EAGAIN), whatever its
    timeout. That is a busy worker, not a missing one, so the caller comes back until its own
    timeout has passed."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return s.connect(SOCK)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def call(tool: str, args: dict | None = None, on_progress=None, timeout: float = 1800):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(timeout)
            _connect(s, timeout)
            f = s.makefile("rwb")
            f.write((json.dumps({"tool": tool, "args": args or {}}) + "\n").encode())
            f.flush()
            for line in f:
                msg = json.loads(line)
                if "progress" in msg:
                    if on_progress:
                        on_progress(msg["progress"])
                elif msg.get("ok"):
                    return msg["result"]
                else:
                    raise WorkerError(msg.get("error", "worker error"))
    except OSError as e:
        raise WorkerError(f"cannot reach the analysis worker: {e}") from e
    raise WorkerError("the analysis worker closed the connection")


if __name__ == "__main__":
    tool = sys.argv[1]
    arguments = json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    try:
        print(json.dumps(call(tool, arguments, on_progress=lambda t: print("..", t, file=sys.stderr)), indent=1))
    except WorkerError as e:
        sys.exit(f"error: {e}")

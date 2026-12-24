"""The socket server: one request at a time, a JSON line in, JSON lines out."""

from __future__ import annotations

import json
import os
import socketserver

from . import ToolError, intake, storage
from .tools import TOOLS

SOCK = "/ipc/worker.sock"


class Handler(socketserver.StreamRequestHandler):
    def _send(self, obj: dict) -> None:
        self.wfile.write((json.dumps(obj) + "\n").encode())
        self.wfile.flush()

    def handle(self) -> None:
        try:
            for line in self.rfile:
                try:
                    req = json.loads(line)
                    fn = TOOLS.get(req.get("tool"))
                    if fn is None:
                        raise ToolError(f"unknown tool {req.get('tool')!r}")
                    result = fn(req.get("args") or {}, lambda info: self._send({"progress": info}))
                    self._send({"ok": True, "result": result})
                except (ToolError, intake.IntakeError) as e:
                    self._send({"ok": False, "error": str(e)})
                except Exception as e:  # keep serving; the caller sees what broke
                    self._send({"ok": False, "error": f"internal error: {type(e).__name__}: {e}"})
        except ConnectionError:  # the caller went away, so there is nobody to tell: on to the next one
            pass


class Server(socketserver.UnixStreamServer):
    # Callers wait in this queue while one request is served, and one that finds it full is turned
    # away at once. The default of 5 is filled within seconds by the start page asking for news.
    request_queue_size = 64


def main() -> None:
    (storage.WORK / "home").mkdir(parents=True, exist_ok=True)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    os.umask(0o077)
    with Server(SOCK, Handler) as srv:
        print("worker ready on", SOCK, flush=True)
        srv.serve_forever()

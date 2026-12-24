"""The socket server: callers wait in its queue, and one that has gone away costs nothing."""

import io
import os
import socket
import socketserver
import time

import pytest

from perseus.worker import isolation

pytestmark = pytest.mark.skipif(not hasattr(socketserver, "UnixStreamServer"), reason="needs Unix sockets")


@pytest.fixture
def server():
    from perseus.worker import server  # it cannot be imported where there are no Unix sockets

    return server


def test_callers_wait_in_the_queue_while_the_server_is_busy(server, folders, monkeypatch):
    """More of them than a few. The server tried is the one main() starts: main() itself is run,
    with this in place of serving."""

    def crowd(srv) -> None:
        for s in [socket.socket(socket.AF_UNIX) for _ in range(20)]:
            s.settimeout(1)
            s.connect(srv.server_address)  # BlockingIOError when the queue is full
            s.close()

    monkeypatch.setattr(server, "SOCK", str(folders.root / "sock"))
    monkeypatch.setattr(socketserver.BaseServer, "serve_forever", crowd)
    mask = os.umask(0o022)
    try:
        server.main()
    finally:
        left = os.umask(mask)  # main() sets it; here it is put back afterwards
    assert left == 0o077, "the socket is for the worker's own user and nobody else"


@pytest.mark.parametrize("gone", [BrokenPipeError, ConnectionResetError])
def test_caller_that_has_gone_away_ends_its_own_connection_quietly(server, monkeypatch, gone):
    """And nothing else, whichever way the system reports that it is gone."""

    class Gone(io.BytesIO):
        def write(self, data):
            raise gone

    monkeypatch.setattr(isolation, "_cache", (time.time(), []))  # the answer is at hand: nothing is checked here
    handler = server.Handler.__new__(server.Handler)
    handler.rfile, handler.wfile = io.BytesIO(b'{"tool": "isolation"}\n'), Gone()
    handler.handle()

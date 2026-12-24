"""The client of the worker's socket, against a socket of the test's own."""

import socket
import sys
import threading
import time

import pytest

from perseus import client

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="a Unix socket whose queue holds one caller")


def test_worker_whose_queue_is_full_is_busy_and_not_gone(tmp_path, monkeypatch):
    """A call waits for a place in the queue, for as long as its own timeout allows."""
    monkeypatch.setattr(client, "SOCK", f"{tmp_path}/worker.sock")
    with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as first:
        server.bind(client.SOCK)
        server.listen(0)  # room for one caller
        first.connect(client.SOCK)
        began, worked = time.monotonic(), time.process_time()
        with pytest.raises(client.WorkerError) as busy:  # what the start page takes for "busy"
            client.call("x", timeout=0.3)
        assert isinstance(busy.value.__cause__, BlockingIOError) and time.monotonic() - began >= 0.3, repr(
            busy.value.__cause__
        )
        assert time.process_time() - worked < 0.1, "a call waiting for a place in the queue kept a processor busy"

        def serve() -> None:
            time.sleep(0.3)
            server.accept()[0].close()  # the caller in front is done
            with server.accept()[0] as caller:
                caller.makefile("rb").readline()
                caller.sendall(b'{"ok": true, "result": 7}\n')

        threading.Thread(target=serve, daemon=True).start()
        assert client.call("x", timeout=5) == 7

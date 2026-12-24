"""Fixtures for the worker's tests: its three folders under tmp_path, the isolation checks asked
anew, a made-up analysed sample, and one of the benign fixtures from the real inbox."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from perseus.worker import dump, isolation, storage
from perseus.worker.storage import seal

INBOX = storage.INBOX  # the real one, taken before any test puts a folder of its own in its place


@pytest.fixture
def quiet():
    """Where a tool's progress messages go when nobody listens."""
    return lambda info: None


@pytest.fixture
def folders(tmp_path, monkeypatch) -> SimpleNamespace:
    """The worker's inbox, cache and work directory: empty, under tmp_path, in place of the real ones."""
    made = SimpleNamespace(root=tmp_path, inbox=tmp_path / "inbox", cache=tmp_path / "cache", work=tmp_path / "work")
    for name in ("inbox", "cache", "work"):
        getattr(made, name).mkdir()
        monkeypatch.setattr(storage, name.upper(), getattr(made, name))
    monkeypatch.setattr(dump, "_loaded", {})  # no sample in memory out of another test's cache
    monkeypatch.setattr(isolation, "_cache", (0.0, []))  # and no answer about another test's folders
    return made


@pytest.fixture
def anew(monkeypatch):
    """Forgets the answer of the isolation checks, which is otherwise kept for 30 seconds."""
    return lambda: monkeypatch.setattr(isolation, "_cache", (0.0, []))


@pytest.fixture
def failed(folders, anew):
    """The isolation checks that do not pass as things stand now."""

    def ask() -> list[dict]:
        anew()
        return [c for c in isolation.checks() if not c["ok"]]

    return ask


@pytest.fixture
def binaries() -> list[Path]:
    """The benign test binaries of tests/fixture, where they lie in the real inbox."""
    found = sorted(INBOX.glob("fixture-*"))
    if not found:
        pytest.skip("no fixture-* in the inbox: build them first, see Quick start in the README")
    return found


@pytest.fixture
def benign(binaries) -> Path:
    """One of them."""
    return binaries[0]


@pytest.fixture
def made(folders) -> SimpleNamespace:
    """A made-up analysed sample in the cache, with what the tests need to know about its layout."""
    host, key = b"cnc.example.test", 0x54

    def enc(s: bytes) -> bytes:
        return bytes(c ^ key for c in s)

    table = b"\x00".join(enc(s + b"\0") for s in (host, b"/proc/", b"/exe", b"/fd", b"/maps")) + b"\x00"
    long = 0x1000 + 19 + len(table)  # where a run of 3000 printable bytes starts
    mem = b"\x01\x02" + host + b"\x00" + table + b"z" * 3000 + b"\x00" + enc(b"far.example.test\0") + b"\x00"
    # Around that: empty space in front, so that a read can end at the table without starting
    # there. Behind it a string that nothing refers to, and far from both the four that one
    # function refers to, which makes them the credentials.
    pad, creds = 0x900, long + 3001 + 18 + 6 + 3001
    mem = (
        bytes(pad)
        + mem
        + enc(b"other")
        + b"\x00"
        + b"z" * 3000
        + b"\x00"
        + b"".join(enc(s) + b"\x00" for s in (b"root", b"toor", b"pass", b"1234"))
    )
    # three blocks, each starting where the one before stops: "evil." and "duckdns.org" are one string
    joined = (b"\x00evil.", b"duckdns.org\x00", b"next.example\x00")
    code = "void FUN_00001276(void)\n{\n" + "  a = 1;\n" * 5 + "  b = " + "9" * 7000 + ";\n}\n"
    sha = "1" * 64
    (folders.cache / sha).mkdir()
    (folders.cache / sha / "meta.json").write_text("{}")
    (folders.cache / sha / "mem.dat").write_bytes(seal(mem + b"".join(joined)))
    (folders.cache / sha / "dump.json").write_text(
        json.dumps(
            {
                "arch": "demo",
                "data_refs": {str(creds + 5 * i): [0x2000] for i in range(4)},
                "strings": [{"addr": 0x1002, "value": ("a " + "host.example." * 40)[:400]}],
                "blocks": [
                    {"name": "m", "start": 0x1000 - pad, "size": len(mem), "off": 0, "w": False, "x": False},
                    {"name": "a", "start": 0x9000, "size": 6, "off": len(mem), "w": False, "x": False},
                    {"name": "b", "start": 0x9006, "size": 12, "off": len(mem) + 6, "w": False, "x": False},
                    {"name": "c", "start": 0x9012, "size": 13, "off": len(mem) + 18, "w": False, "x": False},
                ],
                "functions": [
                    {"addr": 0x2000, "name": "f", "size": 4, "thunk": False, "callers": [], "callees": [], "c": code}
                ],
            }
        )
    )
    return SimpleNamespace(at={"sha256": sha}, host=host.decode(), table=0x1000 + 19, long=long, creds=creds)

"""The isolation checks, made where they are meant to hold: inside the worker container."""

import os
import signal
import socket
import stat

import pytest

from perseus.worker import ToolError, isolation, tools
from perseus.worker.storage import seal

pytestmark = pytest.mark.worker

ELF = b"\x7fELF" + bytes(60)
HOSTILE = bytes(c ^ 0x5A for c in b"\x7fELF") + bytes(60)  # its masked form starts with the ELF magic
UNREADABLE = [{"check": "inbox_no_raw_elf", "ok": False, "unreadable": True}]


@pytest.fixture
def stored(folders):
    """A sample's folder in the cache with a stored file in it, as the worker writes them."""
    (folders.cache / ("0" * 64)).mkdir()
    (folders.cache / ("0" * 64) / "mem.dat").write_bytes(seal(HOSTILE))
    return folders.cache / ("0" * 64)


def test_confined_and_nothing_runnable_at_rest(stored, failed):
    assert failed() == []


def test_root_is_read_only_if_a_write_fails_for_that_reason(folders, failed, monkeypatch):
    """In a folder that is merely not ours to write to, the same write fails as well, and that shows nothing."""
    (folders.root / "locked").mkdir(mode=0o500)
    monkeypatch.setattr(isolation, "_ROOT_PROBE", str(folders.root / "locked" / "probe"))
    assert [c["check"] for c in failed()] == ["readonly_root"]


def test_raw_elf_in_the_inbox_is_reported_and_work_goes_on(folders, failed):
    """The fixtures are expected there."""
    (folders.inbox / "fixture-demo").write_bytes(ELF)
    assert failed() == []
    (folders.inbox / "sample.elf").write_bytes(ELF)
    assert [c["check"] for c in failed()] == ["inbox_no_raw_elf"]
    isolation.require()


def test_raw_elf_is_found_in_a_folder_of_the_inbox_and_behind_a_link(folders, failed):
    (folders.inbox / "sub").mkdir()
    os.symlink(folders.root / "sample.elf", folders.inbox / "link")
    for hidden in (folders.inbox / "sub" / "sample.elf", folders.root / "sample.elf"):
        hidden.write_bytes(ELF)
        assert failed() == [{"check": "inbox_no_raw_elf", "ok": False}], hidden
        hidden.unlink()
    assert failed() == []  # an empty folder, and a link that now leads nowhere


def test_link_to_a_folder_is_not_followed_so_not_looked_at(folders, failed):
    os.symlink(folders.cache, folders.inbox / "link")
    assert failed() == UNREADABLE


@pytest.mark.parametrize("locked, mode", [("sub/private.zip", 0), ("sub", 0), ("", 0), ("", 0o400)])
def test_what_cannot_be_looked_at_in_the_inbox_is_said_and_work_goes_on(folders, failed, locked, mode):
    """A file that cannot be read, a folder or an inbox that cannot be listed, or one that can be
    listed and not entered: what could not be looked at was not checked."""
    (folders.inbox / "fixture-demo").write_bytes(ELF)
    (folders.inbox / "sub").mkdir()
    (folders.inbox / "sub" / "private.zip").write_bytes(b"PK")
    os.chmod(folders.inbox / locked, mode)
    try:
        assert failed() == UNREADABLE, (locked, mode)
        isolation.require()
    finally:
        os.chmod(folders.inbox / locked, 0o700)


@pytest.mark.parametrize("locked", ["0" * 64 + "/mem.dat", "0" * 64, ""])
def test_what_cannot_be_looked_at_in_the_cache_stops_work(folders, stored, failed, anew, locked):
    """The cache holds only the worker's own files: a stored file, a sample's folder or the cache
    itself that cannot be read counts like a failure."""
    os.chmod(folders.cache / locked, 0)
    anew()
    try:
        with pytest.raises(ToolError, match="nothing_runnable_at_rest"):
            isolation.require()
    finally:
        os.chmod(folders.cache / locked, 0o700)
    assert failed() == []


@pytest.mark.parametrize("hidden", ["fixture-x", "a/b/c/x.bin"])
def test_in_the_cache_nothing_is_exempt_and_no_folder_is_too_deep(folders, anew, hidden):
    """A raw ELF named like a fixture stops work, and so does one three folders down."""
    (folders.cache / "a" / "b" / "c").mkdir(parents=True)
    (folders.cache / hidden).write_bytes(ELF)
    anew()
    with pytest.raises(ToolError, match="nothing_runnable_at_rest"):
        isolation.require()


def test_exemption_is_for_a_file_by_its_own_name_not_for_a_folder_named_like_one(folders, failed):
    (folders.inbox / "fixture-dir").mkdir()
    (folders.inbox / "fixture-dir" / "x.bin").write_bytes(ELF)
    assert failed() == [{"check": "inbox_no_raw_elf", "ok": False}]


def test_scan_does_not_wait_on_a_pipe(folders, failed, monkeypatch):
    """A pipe and a socket are no files, and neither is opened: nobody writes to this pipe, and
    opening it the plain way would wait for good. Nor does the scan wait when a file turns into a
    pipe between its look at the name and its opening it, which is staged here, once with nobody at
    the other end and once with somebody there who writes nothing. Both are passed over as the
    pipes they are."""

    def late(*_):
        raise AssertionError("the isolation scan waited on a pipe")

    looked, held = os.stat, []

    def turning(path, *args, **kwargs):
        found, name = looked(path, *args, **kwargs), os.path.basename(str(path))
        if name in ("turns", "turns-held") and stat.S_ISREG(found.st_mode):
            os.unlink(path)
            os.mkfifo(path)
            if name == "turns-held":
                held.append(os.open(path, os.O_RDWR | os.O_NONBLOCK))
        return found

    os.mkfifo(folders.inbox / "pipe")
    with socket.socket(socket.AF_UNIX) as s:
        s.bind(str(folders.inbox / "sock"))
    for name in ("turns", "turns-held"):
        (folders.inbox / name).write_bytes(b"PK")
    before = signal.signal(signal.SIGALRM, late)
    signal.alarm(10)
    try:
        assert failed() == []
        with monkeypatch.context() as patched:
            patched.setattr(os, "stat", turning)
            assert failed() == []
        assert held and stat.S_ISFIFO(os.stat(folders.inbox / "turns").st_mode), "the files did not turn into pipes"
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)
        for fd in held:
            os.close(fd)


def test_answer_is_kept_for_30_seconds_and_no_longer(folders, failed, monkeypatch):
    """What appears is seen once they have passed."""
    assert failed() == []
    (folders.cache / "new.bin").write_bytes(ELF)
    assert all(c["ok"] for c in isolation.checks()), "the answer was not kept"
    monkeypatch.setattr(isolation, "_cache", (isolation._cache[0] - 31, isolation._cache[1]))
    assert [c["check"] for c in isolation.checks() if not c["ok"]] == ["nothing_runnable_at_rest"]


def test_no_sample_is_taken_in_or_analysed_while_a_check_fails(folders, anew, quiet):
    (folders.cache / "x.bin").write_bytes(ELF)
    anew()
    for tool, args in ((tools.t_ingest, {"name": "fixture-x64"}), (tools.t_analyze, {"sha256": "0" * 64})):
        with pytest.raises(ToolError, match="isolation check failed: nothing_runnable_at_rest"):
            tool(args, quiet)

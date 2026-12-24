"""Ghidra stopped, because its caller went away or at its time limit, leaves no file and no process behind."""

import glob
import shutil
import time
from pathlib import Path

import pytest

from perseus.worker import ToolError, ghidra, tools

pytestmark = pytest.mark.worker


@pytest.fixture
def stored(folders, binaries, quiet) -> str:
    """The largest of the benign fixtures, taken in and not analysed yet. The largest, so that
    Ghidra is still at work on it when the limit passes."""
    largest = max(binaries, key=lambda p: p.stat().st_size)
    shutil.copyfile(largest, folders.inbox / largest.name)
    return tools.t_ingest({"name": largest.name}, quiet)["sha256"]


def running(work: Path) -> bool:
    """True while a process that was started with this test's work directory is alive."""
    for p in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            if str(work).encode() in Path(p).read_bytes():
                return True
        except OSError:  # it ended while the list was being read
            pass
    return False


def nothing_left(work: Path) -> None:
    time.sleep(1)
    assert not running(work), "Ghidra was left running"
    left = sorted(p.name for p in work.iterdir())
    assert left in (["ghidra.log", "home"], ["home"]), left
    assert not glob.glob("/tmp/*/*") + glob.glob("/var/tmp/*/*"), "Ghidra or Java left files outside /work"
    states = [Path(p).read_text().rsplit(")", 1)[1].split()[0] for p in glob.glob("/proc/[0-9]*/stat")]
    assert "Z" not in states, "a killed process was not reaped; the container needs an init (init: true)"


def test_ghidra_is_stopped_when_its_caller_goes_away(folders, stored):
    at_work = []

    def gone(info):  # the fourth progress message finds the connection closed; by then
        at_work.append(running(folders.work))  # Ghidra has loaded the program and would go on without its files
        if len(at_work) == 4:
            raise BrokenPipeError

    try:
        tools.t_analyze({"sha256": stored}, gone)
    except BrokenPipeError:
        assert all(at_work), "Ghidra was not at work when its caller went away"
        # Looked at in here, while the failed call is still held on to: a child that it killed
        # and did not wait for shows only until then.
        nothing_left(folders.work)
        return
    nothing_left(folders.work)
    pytest.skip("Ghidra finished before its caller went away: stopping it was not tested")


def test_ghidra_is_killed_at_its_time_limit(folders, stored, quiet, monkeypatch):
    monkeypatch.setattr(ghidra, "TIMEOUT_S", 20)
    try:
        tools.t_analyze({"sha256": stored}, quiet)
    except ToolError as e:
        assert "timed out" in str(e), e
        nothing_left(folders.work)
        return
    nothing_left(folders.work)
    pytest.skip("Ghidra finished within its time limit: killing it there was not tested")

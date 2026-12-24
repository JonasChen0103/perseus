"""Runs Ghidra headless on a stored sample and keeps what it exports: the dump and the memory image."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

from . import ToolError, storage
from .storage import seal, store, unseal

GHIDRA = "/usr/share/ghidra/support/analyzeHeadless"
TIMEOUT_S = 1500


def run(d: Path, emit) -> None:
    """Analyses the sample stored in d and stores Ghidra's export beside it. The clear copy of the
    sample and Ghidra's own files exist in the work directory for as long as this takes."""
    t0 = time.time()
    proj, outd, clear, tmp = storage.WORK / "proj", storage.WORK / "dump", storage.WORK / "clear", storage.WORK / "tmp"
    for p in (proj, outd, clear, tmp):
        shutil.rmtree(p, ignore_errors=True)
        p.mkdir(parents=True)
    (storage.WORK / "home").mkdir(exist_ok=True)
    log_path = storage.WORK / "ghidra.log"
    # Ghidra keeps parts of the program in files in Java's temp directory and leaves them there
    # when it is killed. Inside /work they are removed with everything else below. The JVM's own
    # counters file in /tmp/hsperfdata_* would be left the same way, so it is not written.
    env = {**os.environ, "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={tmp} -XX:-UsePerfData"}
    try:
        (clear / "sample.elf").write_bytes(unseal((d / "sample.dat").read_bytes()))  # noexec tmpfs only
        cmd = [
            GHIDRA,
            str(proj),
            "perseus",
            "-import",
            str(clear / "sample.elf"),
            "-scriptPath",
            "/app/ghidra_scripts",
            "-postScript",
            "DumpProgram.java",
            str(outd),
            "-deleteProject",
            "-analysisTimeoutPerFile",
            "900",
        ]
        with open(log_path, "w") as log:
            # analyzeHeadless is a script that starts Java as a child. In its own process group,
            # both can be stopped; killing the script alone leaves the JVM running.
            proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True, env=env)
            try:
                while proc.poll() is None:
                    time.sleep(3)
                    emit({"code": "ghidra", "seconds": int(time.time() - t0)})
                    if time.time() - t0 > TIMEOUT_S:
                        raise ToolError("Ghidra timed out")
            finally:
                # Still running here, it is stopped: at its time limit, or because the caller went
                # away and emit() failed. Left alone it would go on past this call, and write the
                # sample's memory image into /work after the directories below are removed.
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
        if not (outd / "dump.json").exists():
            tail = log_path.read_text(errors="replace")[-1500:]
            raise ToolError(f"Ghidra could not analyse the sample:\n{tail}")
        store(d / "mem.dat", seal((outd / "mem.bin").read_bytes()))
        store(d / "dump.json", (outd / "dump.json").read_bytes())  # last: with it, the analysis is done
    finally:  # the clear copy and Ghidra's files, however it ended
        for p in (clear, proj, outd, tmp):
            shutil.rmtree(p, ignore_errors=True)

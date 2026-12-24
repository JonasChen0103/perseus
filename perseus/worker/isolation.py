"""Checks, from the inside, that this process is confined the way docker-compose.yml says. The
worker takes in and analyses a sample only while they hold."""

from __future__ import annotations

import errno
import os
import re
import stat
import time
from pathlib import Path

from . import ToolError, storage

_cache: tuple[float, list[dict]] = (0.0, [])
# Reported like the others but not enforced: the benign test fixtures arrive in the inbox as raw ELF
# files, and a file the analyst put there is the analyst's to remove.
_WARNINGS = {"inbox_no_raw_elf"}
_ROOT_PROBE = "/usr/.perseus-probe"  # a file that checks() tries to create, to see that it cannot


def checks() -> list[dict]:
    """Checks, from the inside, that this process really is confined the way docker-compose.yml says.
    Intake refuses to run if any of them fails, e.g. when the image is started by hand without them."""
    global _cache
    if time.time() - _cache[0] < 30:
        return _cache[1]
    status = Path("/proc/self/status").read_text()
    mounts = {
        f[1]: f[3].split(",") for f in (m.split() for m in Path("/proc/mounts").read_text().splitlines()) if len(f) > 3
    }

    def root_writable() -> bool:
        try:
            open(_ROOT_PROBE, "w").close()
            os.unlink(_ROOT_PROBE)
            return True
        except OSError as e:
            # Only "read-only file system" shows that the root is one. A write refused for want of
            # permission, as it is to anyone but root, says nothing about how the root is mounted.
            return e.errno != errno.EROFS

    def no_elf(top: Path, exempt: str = "") -> bool | None:
        """True if no file anywhere under top starts as an ELF file, False if one does. None if none
        that could be looked at does, but not everything could: a directory that cannot be listed,
        a file that cannot be read, a link to a directory, which is not followed. A link to a file
        is read like the file. Files whose name starts with `exempt` are left out."""
        verdict: bool | None = True
        dirs = [str(top)]
        while dirs:
            try:
                entries = list(os.scandir(dirs.pop()))
            except OSError:
                verdict = None
                continue
            for e in entries:
                try:
                    mode = os.stat(e.path).st_mode  # of what a link leads to
                    if stat.S_ISDIR(mode):
                        if e.is_symlink():
                            verdict = None
                        else:
                            dirs.append(e.path)
                    elif stat.S_ISREG(mode) and not (exempt and e.name.startswith(exempt)):
                        # Opened without waiting, and asked what it is once more when it is open.
                        # Between the look above and this one the name can have gone to a pipe, and
                        # opened the plain way, a pipe that nobody writes to is waited on for good.
                        fd = os.open(e.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
                        try:
                            if stat.S_ISREG(os.fstat(fd).st_mode) and os.read(fd, 4) == b"\x7fELF":
                                return False
                        finally:
                            os.close(fd)
                except FileNotFoundError:  # a link that leads nowhere
                    pass
                except OSError:
                    verdict = None
        return verdict

    checks = [
        ("no_network", sorted(os.listdir("/sys/class/net")) == ["lo"]),
        ("not_root", os.getuid() != 0),
        ("no_capabilities", re.search(r"CapEff:\s*0+\s", status) is not None),
        ("no_new_privileges", re.search(r"NoNewPrivs:\s*1", status) is not None),
        ("readonly_root", not root_writable()),
        ("work_noexec", "noexec" in mounts.get("/work", [])),
        ("nothing_runnable_at_rest", no_elf(storage.CACHE)),
        # A sample belongs in the inbox as the password-protected zip it was shared in. A raw ELF
        # there is a runnable file on a volume that the networked container mounts too.
        ("inbox_no_raw_elf", no_elf(storage.INBOX, exempt="fixture-")),
    ]
    # A check that could not read what it is about was not made. It does not pass, and it says why.
    _cache = (
        time.time(),
        [{"check": name, "ok": bool(ok), **({"unreadable": True} if ok is None else {})} for name, ok in checks],
    )
    return _cache[1]


def require() -> None:
    failed = [c["check"] for c in checks() if not c["ok"] and c["check"] not in _WARNINGS]
    if failed:
        raise ToolError("refusing to handle samples, isolation check failed: " + ", ".join(failed))

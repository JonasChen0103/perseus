"""Where the worker keeps samples, and the form they are kept in.

Samples are kept XOR-masked in the cache, so no runnable malware sits on disk. The clear copy exists
only in the work directory, which is mounted noexec, for as long as Ghidra needs it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

INBOX, CACHE, WORK = Path("/inbox"), Path("/cache"), Path("/work")

MASK = bytes(i ^ 0x5A for i in range(256))
# Every masked file starts with this header, so its first bytes are never the sample's to choose.
# Without it, a memory image that begins with the masked form of an ELF file would be stored as that
# ELF file, byte for byte.
SEALED = b"PERSEUS-MASKED\n"


def seal(data: bytes) -> bytes:
    return SEALED + data.translate(MASK)


def unseal(stored: bytes) -> bytes:
    """Entries written before the header existed are the masked bytes alone; they still load."""
    return (stored[len(SEALED) :] if stored.startswith(SEALED) else stored).translate(MASK)


def store(path: Path, data: bytes) -> None:
    """A file of the cache, written whole or not at all: under another name first, then moved into
    place. A write that is cut short leaves only that other name behind, and the next one starts it
    over. Written straight to its place, half a file would stay there and be taken for a whole one."""
    part = path.with_name(path.name + ".part")
    with open(part, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def meta_of(d: Path) -> dict | None:
    """What intake noted about the sample stored in d, or None if it did not get that far. A note
    that does not read as one was cut short before notes were written whole: it counts as not there."""
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) else None

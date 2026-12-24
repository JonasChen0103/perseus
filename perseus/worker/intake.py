"""Intake: from a file in the inbox to an identified, unpacked sample in the store. Identifies the
ELF, unpacks UPX and, if needed, repairs a tampered UPX header first.

Runs only inside the worker container. Nothing here ever executes a sample.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
from collections import Counter
from pathlib import Path

from . import ToolError, storage
from .storage import meta_of, seal, store

MACHINES = {
    2: "SPARC",
    3: "x86",
    4: "m68k",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    42: "SuperH",
    62: "x86-64",
    93: "ARC",
    183: "AArch64",
    243: "RISC-V",
}
UPX_MAGIC = b"UPX!"
PACKHEADER_TAIL = 36  # pack header (32 bytes) + overlay offset (4) end a UPX-packed ELF
PACKED_ENTROPY = 7.2  # unpacked static ELFs sit around 6.0-6.6, UPX output around 7.9
MAX_SAMPLE = 50 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024  # a packed file can unpack to far more than it weighs
_HASH_ZIP = re.compile(r"([0-9a-f]{64})\.zip")  # how MalwareBazaar and the downloader name an archive


class IntakeError(Exception):
    """The sample cannot be analysed. The message is shown to the user as-is."""


def elf_info(data: bytes) -> dict:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise IntakeError("not an ELF file (Perseus only analyses Linux ELF samples)")
    if data[4] not in (1, 2) or data[5] not in (1, 2):
        raise IntakeError("corrupt ELF header")
    bits = 32 if data[4] == 1 else 64
    e = "<" if data[5] == 1 else ">"
    e_type, e_machine = struct.unpack_from(e + "HH", data, 16)
    if bits == 32:
        (phoff,) = struct.unpack_from(e + "I", data, 28)
        phentsize, phnum, _, shnum = struct.unpack_from(e + "HHHH", data, 42)
    else:
        (phoff,) = struct.unpack_from(e + "Q", data, 32)
        phentsize, phnum, _, shnum = struct.unpack_from(e + "HHHH", data, 54)
    ptypes = [
        struct.unpack_from(e + "I", data, phoff + i * phentsize)[0]
        for i in range(min(phnum, 64))
        if phoff + i * phentsize + 4 <= len(data)
    ]
    return {
        "bits": bits,
        "endian": "little" if e == "<" else "big",
        "machine": MACHINES.get(e_machine, f"unknown ({e_machine})"),
        "type": {2: "executable", 3: "shared object / PIE"}.get(e_type, f"type {e_type}"),
        "static": 3 not in ptypes,  # no PT_INTERP
        "section_headers": shnum,
        "phoff": phoff,
        "phnum": phnum,
        "phentsize": phentsize,
    }


def entropy(data: bytes) -> float:
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def _upx_decompress(src: Path, dst: Path) -> tuple[str, str]:
    """Returns ("ok" | "not_packed" | "failed", upx's message)."""
    dst.unlink(missing_ok=True)
    p = subprocess.run(["upx", "-d", "-q", "-o", str(dst), str(src)], capture_output=True, text=True, timeout=180)
    msg = (p.stdout + p.stderr).strip()
    if p.returncode == 0 and dst.exists():
        return "ok", ""
    if "NotPackedException" in msg or "not packed by UPX" in msg:
        return "not_packed", msg
    return "failed", msg[-300:]


def repair_upx(data: bytes, info: dict) -> bytes | None:
    """Undo the two header tricks common in IoT malware: a replaced magic and a zeroed p_info.

    Layout after the program headers: l_info {checksum, magic, lsize, version, format} (12 bytes)
    then p_info {progid, filesize, blocksize} (12 bytes). The pack header at the end of the file
    still holds the real unpacked size.
    """
    b = bytearray(data)
    l_info = info["phoff"] + info["phnum"] * info["phentsize"]
    if l_info + 24 > len(b) or len(b) < l_info + 24 + PACKHEADER_TAIL:
        return None
    changed = False

    magic = bytes(b[l_info + 4 : l_info + 8])
    if magic != UPX_MAGIC:
        if len(set(magic)) > 1 and b.count(magic) <= 8:
            b = bytearray(bytes(b).replace(magic, UPX_MAGIC))  # same fake magic marks every header
        else:
            b[l_info + 4 : l_info + 8] = UPX_MAGIC
        changed = True

    window = bytes(b[-128:])  # shorter than 128 bytes if the file is
    tail = window.rfind(UPX_MAGIC)
    ph = len(b) - len(window) + tail if tail >= 0 else len(b) - PACKHEADER_TAIL
    if tail < 0:
        b[ph : ph + 4] = UPX_MAGIC
        changed = True

    e = "<" if info["endian"] == "little" else ">"
    p_filesize, p_blocksize = struct.unpack_from(e + "II", b, l_info + 16)
    if (p_filesize == 0 or p_blocksize == 0) and ph + 28 <= len(b):  # the pack header must lie inside the file
        hdr_e = ">" if b[ph + 5] >= 128 else "<"  # pack-header formats >= 128 are big-endian
        (u_file_size,) = struct.unpack_from(hdr_e + "I", b, ph + 24)
        if 0 < u_file_size < 256 * 1024 * 1024:
            struct.pack_into(e + "II", b, l_info + 16, u_file_size, u_file_size)
            changed = True

    return bytes(b) if changed else None


def unpack(src: Path, workdir: Path) -> dict:
    """Leaves an unpacked ELF at workdir/sample.elf and says how it got there."""
    data = src.read_bytes()
    if len(data) > MAX_SAMPLE:
        raise IntakeError("sample is larger than 50 MB")
    info = elf_info(data)
    ent = entropy(data)
    out = workdir / "sample.elf"

    status, msg = _upx_decompress(src, out)
    if status == "ok":
        packer = "UPX"
    else:
        packer = None
        if status == "failed" or ent > PACKED_ENTROPY:
            fixed = repair_upx(data, info)
            if fixed is not None:
                repaired = workdir / "repaired.bin"
                repaired.write_bytes(fixed)
                if _upx_decompress(repaired, out)[0] == "ok":
                    packer = "UPX (tampered header, repaired)"
        if packer is None:
            if status == "failed" or ent > PACKED_ENTROPY:
                raise IntakeError(
                    f"the sample looks packed (entropy {ent:.2f}) but could not be unpacked "
                    f"statically{': ' + msg if msg else ''}"
                )
            shutil.copyfile(src, out)
            packer = "none"

    os.chmod(out, 0o400)
    if out.stat().st_size > MAX_UNPACKED:  # checked before reading: it is on a tmpfs, and reading doubles it
        raise IntakeError(f"the sample unpacks to more than {MAX_UNPACKED // 2**20} MB")
    unpacked = out.read_bytes()
    return {
        "path": out,
        "packer": packer,
        "entropy": round(ent, 2),
        "size": len(data),
        "unpacked_size": len(unpacked),
        "elf": elf_info(unpacked),
    }


def ingest(name: str, sha256: str, emit) -> dict:
    """Takes the file `name` from the inbox into the store and returns what was learned about it.
    sha256, if given, is the sample the file has to hold. The caller has checked isolation."""
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ToolError("bad file name")
    src = storage.INBOX / name
    if not src.is_file():
        raise ToolError(f"{name} is not in the inbox")

    tmp = storage.WORK / "in"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        if name.lower().endswith(".zip"):
            emit({"code": "decrypt"})
            ex = tmp / "x"
            # -tzip: without it 7-Zip tries every format it knows on a file that is not a zip, and
            # each of those parsers would be one more that a hostile file can reach.
            p = subprocess.run(
                ["7z", "x", "-tzip", "-y", "-pinfected", f"-o{ex}", str(src)],
                capture_output=True,
                text=True,
                timeout=180,
            )
            files = [f for f in ex.rglob("*") if f.is_file() and not f.is_symlink()] if ex.exists() else []
            if p.returncode != 0 or len(files) != 1:
                raise ToolError("the archive could not be decrypted or does not hold exactly one file")
            raw = files[0]
        else:
            raw = tmp / "raw"
            shutil.copyfile(src, raw)
        os.chmod(raw, 0o400)
        if raw.stat().st_size > MAX_SAMPLE:
            raise ToolError("sample is larger than 50 MB")

        data = raw.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        # An archive downloaded by hash is stored under the hash that was asked for, unopened. What
        # it holds is first seen here, and anything else is refused before it is kept. The name
        # says which sample was asked for as well as the request does: a refused download stays in
        # the inbox, and picked there by name it must not pass as the sample it is named after.
        named = _HASH_ZIP.fullmatch(name.lower())
        for wanted in (sha256.strip().lower(), named.group(1) if named else ""):
            if wanted and wanted != sha:
                # Only an archive whose own name is wrong has to go. One named rightly and asked for
                # under another hash is as it should be.
                advice = (
                    " The archive stays in the inbox under that name and is not deleted for you. Before that "
                    f"hash can be downloaded again, remove it: docker compose exec app rm -f /inbox/{name}"
                )
                raise ToolError(
                    f"{name} does not hold the sample that was asked for: the file in it has SHA256 "
                    f"{sha}. It was not analysed." + (advice if named and named.group(1) != sha else "")
                )
        out = storage.CACHE / sha
        meta = meta_of(out)
        if meta is not None:
            return meta

        emit({"code": "identify"})
        res = unpack(raw, tmp)
        out.mkdir(exist_ok=True)
        store(out / "sample.dat", seal(res["path"].read_bytes()))  # also over one left read-only by an earlier try
        os.chmod(out / "sample.dat", 0o400)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)  # the clear copy never outlives the call
    elf = res["elf"]
    meta = {
        "sha256": sha,
        "name": name,
        "size": res["size"],
        "unpacked_size": res["unpacked_size"],
        "packer": res["packer"],
        "entropy": res["entropy"],
        "machine": elf["machine"],
        "bits": elf["bits"],
        "endian": elf["endian"],
        "elf_type": elf["type"],
        "static": elf["static"],
        "section_headers": elf["section_headers"],
    }
    store(out / "meta.json", json.dumps(meta).encode())  # last: with it, intake of this sample is done
    return meta

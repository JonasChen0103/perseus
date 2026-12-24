"""Worker: the only process that touches sample bytes. No network. JSON lines over a Unix socket.

Request : {"tool": name, "args": {...}}
Response: zero or more {"progress": text} lines, then
          {"ok": true, "result": ...}  or  {"ok": false, "error": text}

Every tool is read-only with respect to the sample: nothing here executes it.
"""
from __future__ import annotations

import bisect
import errno
import functools
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socketserver
import stat
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

from . import intake, mirai

try:
    import yara
except ImportError:      # only the worker image has it
    yara = None

SOCK = "/ipc/worker.sock"
INBOX, CACHE, WORK = Path("/inbox"), Path("/cache"), Path("/work")
GHIDRA = "/usr/share/ghidra/support/analyzeHeadless"
GHIDRA_TIMEOUT_S = 1500
RULE_BUDGET_S = 120  # one check_rule call, sample and clean files together; an ordinary rule needs a second or two
MAX_CODE = 6000      # characters of decompiled C per call; small on purpose, the model's context is limited
STRING_REACH = 1024  # bytes past a read window that a string is followed to find where it really starts and ends
_SHA = re.compile(r"[0-9a-f]{64}")
_HASH_ZIP = re.compile(r"([0-9a-f]{64})\.zip")     # how MalwareBazaar and the downloader name an archive
_CALL = re.compile(r"\b(FUN_[0-9a-fA-F]+)\s*\(")
_IPV4_TEXT = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URLISH = re.compile(r"https?://|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|ru|cn|cc|su|io|me|pw|tk|ws|biz|club|online|site|live)\b", re.I)
# A whole statement that stores one 32-bit constant, e.g. "local_20 = 0x8080808;"
_ASSIGN_HEX32 = re.compile(r"^[^\n=]*(=)\s*(-?)0x([0-9a-fA-F]{7,8});\s*$", re.M)
_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
# Compiler magic numbers (division by constants, PRNG multipliers) that happen to look like addresses.
_NOT_ADDRESSES = {0x66666667, 0x67666666, 0xCCCCCCCD, 0xCDCCCCCC, 0xAAAAAAAB, 0xABAAAAAA, 0x55555556,
                  0x92492493, 0x51EB851F, 0x10624DD3, 0x38E38E39, 0x41C64E6D, 0x6D4EC641}
_TAIL_WORD = re.compile(r"[0-9A-Za-z_.-]+$")     # the same characters verify.py takes as continuing a word


class ToolError(Exception):
    """Bad request or expected failure; the message goes back to the caller as-is."""


# Samples are kept XOR-masked in /cache, so no runnable malware sits on disk. The clear copy exists
# only in /work, which is mounted noexec, for as long as Ghidra needs it.
_MASK = bytes(i ^ 0x5A for i in range(256))
# Every masked file starts with this header, so its first bytes are never the sample's to choose.
# Without it, a memory image that begins with the masked form of an ELF file would be stored as that
# ELF file, byte for byte.
_SEALED = b"PERSEUS-MASKED\n"


def _seal(data: bytes) -> bytes:
    return _SEALED + data.translate(_MASK)


def _unseal(stored: bytes) -> bytes:
    """Entries written before the header existed are the masked bytes alone; they still load."""
    return (stored[len(_SEALED):] if stored.startswith(_SEALED) else stored).translate(_MASK)


def _store(path: Path, data: bytes) -> None:
    """A file of the cache, written whole or not at all: under another name first, then moved into
    place. A write that is cut short leaves only that other name behind, and the next one starts it
    over. Written straight to its place, half a file would stay there and be taken for a whole one."""
    part = path.with_name(path.name + ".part")
    with open(part, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(part, path)


def _meta_of(d: Path) -> dict | None:
    """What intake noted about the sample stored in d, or None if it did not get that far. A note
    that does not read as one was cut short before notes were written whole: it counts as not there."""
    try:
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return meta if isinstance(meta, dict) else None


def _clip(text: str, n: int) -> str:
    """text cut to n characters. The cut moves back to the end of a word, because a word cut in two
    reads as a different, complete value: half a host name, a shorter number."""
    return text if len(text) <= n else _TAIL_WORD.sub("", text[:n])


_iso_cache: tuple[float, list[dict]] = (0.0, [])
# Reported like the others but not enforced: the benign test fixtures arrive in the inbox as raw ELF
# files, and a file the analyst put there is the analyst's to remove.
_WARNINGS = {"inbox_no_raw_elf"}
_ROOT_PROBE = "/usr/.perseus-probe"     # a file that isolation() tries to create, to see that it cannot


def isolation() -> list[dict]:
    """Checks, from the inside, that this process really is confined the way docker-compose.yml says.
    Intake refuses to run if any of them fails, e.g. when the image is started by hand without them."""
    global _iso_cache
    if time.time() - _iso_cache[0] < 30:
        return _iso_cache[1]
    status = Path("/proc/self/status").read_text()
    mounts = {f[1]: f[3].split(",") for f in (m.split() for m in Path("/proc/mounts").read_text().splitlines())
              if len(f) > 3}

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
                    mode = os.stat(e.path).st_mode      # of what a link leads to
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
                except FileNotFoundError:       # a link that leads nowhere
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
        ("nothing_runnable_at_rest", no_elf(CACHE)),
        # A sample belongs in the inbox as the password-protected zip it was shared in. A raw ELF
        # there is a runnable file on a volume that the networked container mounts too.
        ("inbox_no_raw_elf", no_elf(INBOX, exempt="fixture-")),
    ]
    # A check that could not read what it is about was not made. It does not pass, and it says why.
    _iso_cache = (time.time(), [{"check": name, "ok": bool(ok), **({"unreadable": True} if ok is None else {})}
                                for name, ok in checks])
    return _iso_cache[1]


def _require_isolation() -> None:
    failed = [c["check"] for c in isolation() if not c["ok"] and c["check"] not in _WARNINGS]
    if failed:
        raise ToolError("refusing to handle samples, isolation check failed: " + ", ".join(failed))


def _hex(n: int) -> str:
    return f"0x{n:x}"


def _addr(v) -> int:
    """An address as hex, or as the decompiler's name for what is there (FUN_00401276, DAT_0044f550)."""
    try:
        return int(re.sub(r"^(?:[A-Za-z]+_)+", "", v.strip()), 16) if isinstance(v, str) else int(v)
    except (TypeError, ValueError, OverflowError):      # OverflowError: an infinite number
        raise ToolError(f"bad address: {v!r} (use hex like 0x8048f00)") from None


def _int(args: dict, name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(args.get(name, default))))
    except (TypeError, ValueError, OverflowError):
        raise ToolError(f"{name} must be a number") from None


class Dump:
    """One analysed sample: Ghidra's dump plus the memory image."""

    def __init__(self, d: Path):
        j = json.loads((d / "dump.json").read_text(encoding="utf-8"))
        self.dir = d
        self.meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        self.arch = j["arch"]
        self.big_endian = bool(j.get("big_endian"))
        self.blocks = j["blocks"]
        self.mem = _unseal((d / "mem.dat").read_bytes())
        self.funcs = {f["addr"]: f for f in j["functions"]}
        self.starts = sorted(self.funcs)
        self.strings = j["strings"]
        for s in self.strings:      # dumps made before the export script stopped cutting long strings inside a word
            if len(s["value"]) >= 400:
                s["value"] = _TAIL_WORD.sub("", s["value"])
        self.data_refs = {int(k): v for k, v in j["data_refs"].items()}
        for f in self.funcs.values():
            c = f.get("c") or ""
            body = c.split("{", 1)[1] if "{" in c else c
            f["xor_loop"] = "^" in body and bool(re.search(r"\b(for|while|do)\b", body))
            calls = Counter(_CALL.findall(body)).most_common(1)
            f["repeat"] = calls[0] if calls and calls[0][1] >= 6 else None

    def block_bytes(self) -> list[tuple[int, bytes]]:
        return [(b["start"], self.mem[b["off"]:b["off"] + b["size"]]) for b in self.blocks]

    def read(self, addr: int, n: int) -> bytes:
        for b in self.blocks:
            if b["start"] <= addr < b["start"] + b["size"]:
                o = b["off"] + addr - b["start"]
                return self.mem[o:min(o + n, b["off"] + b["size"])]
        raise ToolError(f"{_hex(addr)} is not in the loaded memory image")

    def func_at(self, addr: int) -> dict:
        if addr in self.funcs:
            return self.funcs[addr]
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0:
            f = self.funcs[self.starts[i]]
            if addr < f["addr"] + max(f["size"], 1):
                return f
        raise ToolError(f"no function at {_hex(addr)}; use list_functions to find one")

    @functools.cached_property
    def config(self) -> dict:
        """What the deterministic extractor finds in this sample. Worked out once: the search tries
        256 keys over the whole image, and try_decode needs the key on every call."""
        res = mirai.extract(self.block_bytes(), sorted(self.data_refs))
        if res.get("found"):
            # Structure check from the disassembler: one function fills the table (table_init) and one
            # registers the credentials. Strings nobody like that references are most likely chance.
            def users(group: str) -> Counter:
                return Counter(f for e in res[group] for f in set(self.data_refs.get(e["addr"], [])))

            table_fn = [f for f, n in users("entries").most_common(1) if n >= 4]
            if table_fn:
                res["table_init_function"] = _hex(table_fn[0])
            cred_fns = {f for f, n in users("other_decoded_strings").items() if n >= 4}
            if cred_fns:
                res["credential_functions"] = [_hex(f) for f in sorted(cred_fns)]
                res["credential_strings"] = [e for e in res["other_decoded_strings"]
                                             if cred_fns & set(self.data_refs.get(e["addr"], []))]
                res["other_decoded_strings"] = [e for e in res["other_decoded_strings"]
                                                if e not in res["credential_strings"]][:25]
        for group in ("entries", "other_decoded_strings", "credential_strings"):
            for e in res.get(group, []):
                e["addr"] = _hex(e["addr"])
        return res

    @functools.cached_property
    def table(self) -> list[int]:
        """Where the table entries and the credentials that the extractor found are stored."""
        return [int(e["addr"], 16) for group in ("entries", "credential_strings") for e in self.config.get(group, [])]

    def whole_strings(self, addr: int, n: int, key: int = 0) -> list[str]:
        """The readable strings that the n bytes at addr are part of, each from its first byte to its last.

        The caller picks the window, so the window must not decide where a string starts or stops:
        read from the middle of "cnc.example.test" it would yield "example.test", as if the sample
        held that. A string ends at an unprintable byte or at the end of its memory block. With a
        key the bytes are decoded first, and a stored zero still ends a string: it terminates the
        literal, whatever it decodes to. (The extractor reads a zero the same way where no code
        reference tells it better, so a string that contains the key's own character comes in
        pieces here too.) A string is left out, not cut, if it runs on for more than STRING_REACH
        bytes past the window, or into another block that begins or ends at the very address
        where this one stops: only the part in this block could be given."""
        b = next(b for b in self.blocks if b["start"] <= addr < b["start"] + b["size"])
        base, top = b["off"], b["off"] + b["size"]
        at = base + addr - b["start"]
        lo, hi = max(base, at - STRING_REACH), min(top, at + n + STRING_REACH)
        decoded = bytes(i ^ key if i else 0 for i in range(256))
        text = self.mem[lo:hi].translate(decoded)

        def runs_on(a: int) -> bool:
            """True if the byte at a, just outside this block, belongs to another one and reads as text."""
            try:
                return 32 <= decoded[self.read(a, 1)[0]] < 127
            except (ToolError, IndexError):
                return False

        out = []
        for m in re.finditer(rb"[\x20-\x7e]{2,}", text):
            touches = m.end() > at - lo and m.start() < at - lo + n
            cut = (m.start() == 0 and (lo > base or runs_on(b["start"] - 1))) or \
                  (m.end() == len(text) and (hi < top or runs_on(b["start"] + b["size"])))
            if touches and not cut:
                out.append(m.group().decode())
        return out


_dumps: dict[str, Dump] = {}


def _sha(args: dict) -> str:
    sha = str(args.get("sha256", ""))
    if not _SHA.fullmatch(sha):
        raise ToolError("sha256 must be 64 lowercase hex characters")
    return sha


def _dump(args: dict) -> Dump:
    sha = _sha(args)
    if sha not in _dumps:
        d = CACHE / sha
        if not (d / "dump.json").exists():
            raise ToolError("sample has not been analysed yet")
        _dumps.clear()          # one sample in memory at a time
        _dumps[sha] = Dump(d)
    return _dumps[sha]


# ---- intake -----------------------------------------------------------------------------------

def t_isolation(a: dict, emit) -> dict:
    return {"checks": isolation()}


def t_ingest(a: dict, emit) -> dict:
    _require_isolation()
    name = str(a.get("name", ""))
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ToolError("bad file name")
    src = INBOX / name
    if not src.is_file():
        raise ToolError(f"{name} is not in the inbox")

    tmp = WORK / "in"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        if name.lower().endswith(".zip"):
            emit({"code": "decrypt"})
            ex = tmp / "x"
            # -tzip: without it 7-Zip tries every format it knows on a file that is not a zip, and
            # each of those parsers would be one more that a hostile file can reach.
            p = subprocess.run(["7z", "x", "-tzip", "-y", "-pinfected", f"-o{ex}", str(src)],
                               capture_output=True, text=True, timeout=180)
            files = [f for f in ex.rglob("*") if f.is_file() and not f.is_symlink()] if ex.exists() else []
            if p.returncode != 0 or len(files) != 1:
                raise ToolError("the archive could not be decrypted or does not hold exactly one file")
            raw = files[0]
        else:
            raw = tmp / "raw"
            shutil.copyfile(src, raw)
        os.chmod(raw, 0o400)
        if raw.stat().st_size > intake.MAX_SAMPLE:
            raise ToolError("sample is larger than 50 MB")

        data = raw.read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        # An archive downloaded by hash is stored under the hash that was asked for, unopened. What
        # it holds is first seen here, and anything else is refused before it is kept. The name
        # says which sample was asked for as well as the request does: a refused download stays in
        # the inbox, and picked there by name it must not pass as the sample it is named after.
        named = _HASH_ZIP.fullmatch(name.lower())
        for wanted in (str(a.get("sha256") or "").strip().lower(), named.group(1) if named else ""):
            if wanted and wanted != sha:
                # Only an archive whose own name is wrong has to go. One named rightly and asked for
                # under another hash is as it should be.
                advice = (" The archive stays in the inbox under that name and is not deleted for you. Before that "
                          f"hash can be downloaded again, remove it: docker compose exec app rm -f /inbox/{name}")
                raise ToolError(f"{name} does not hold the sample that was asked for: the file in it has SHA256 "
                                f"{sha}. It was not analysed." + (advice if named and named.group(1) != sha else ""))
        out = CACHE / sha
        meta = _meta_of(out)
        if meta is not None:
            return meta

        emit({"code": "identify"})
        res = intake.unpack(raw, tmp)
        out.mkdir(exist_ok=True)
        _store(out / "sample.dat", _seal(res["path"].read_bytes()))     # also over one left read-only by an earlier try
        os.chmod(out / "sample.dat", 0o400)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)      # the clear copy never outlives the call
    elf = res["elf"]
    meta = {"sha256": sha, "name": name, "size": res["size"], "unpacked_size": res["unpacked_size"],
            "packer": res["packer"], "entropy": res["entropy"],
            "machine": elf["machine"], "bits": elf["bits"], "endian": elf["endian"],
            "elf_type": elf["type"], "static": elf["static"], "section_headers": elf["section_headers"]}
    _store(out / "meta.json", json.dumps(meta).encode())        # last: with it, intake of this sample is done
    return meta


def t_analyze(a: dict, emit) -> dict:
    _require_isolation()
    sha = _sha(a)
    d = CACHE / sha
    if _meta_of(d) is None:
        raise ToolError("ingest the sample first")
    cached = (d / "dump.json").exists()
    t0 = time.time()
    if not cached:
        proj, outd, clear, tmp = WORK / "proj", WORK / "dump", WORK / "clear", WORK / "tmp"
        for p in (proj, outd, clear, tmp):
            shutil.rmtree(p, ignore_errors=True)
            p.mkdir(parents=True)
        (WORK / "home").mkdir(exist_ok=True)
        log_path = WORK / "ghidra.log"
        # Ghidra keeps parts of the program in files in Java's temp directory and leaves them there
        # when it is killed. Inside /work they are removed with everything else below. The JVM's own
        # counters file in /tmp/hsperfdata_* would be left the same way, so it is not written.
        env = {**os.environ, "JAVA_TOOL_OPTIONS": f"-Djava.io.tmpdir={tmp} -XX:-UsePerfData"}
        try:
            (clear / "sample.elf").write_bytes(_unseal((d / "sample.dat").read_bytes()))   # noexec tmpfs only
            cmd = [GHIDRA, str(proj), "perseus", "-import", str(clear / "sample.elf"),
                   "-scriptPath", "/app/ghidra_scripts", "-postScript", "DumpProgram.java", str(outd),
                   "-deleteProject", "-analysisTimeoutPerFile", "900"]
            with open(log_path, "w") as log:
                # analyzeHeadless is a script that starts Java as a child. In its own process group,
                # both can be stopped; killing the script alone leaves the JVM running.
                proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True, env=env)
                try:
                    while proc.poll() is None:
                        time.sleep(3)
                        emit({"code": "ghidra", "seconds": int(time.time() - t0)})
                        if time.time() - t0 > GHIDRA_TIMEOUT_S:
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
            _store(d / "mem.dat", _seal((outd / "mem.bin").read_bytes()))
            _store(d / "dump.json", (outd / "dump.json").read_bytes())      # last: with it, the analysis is done
        finally:                                    # the clear copy and Ghidra's files, however it ended
            for p in (clear, proj, outd, tmp):
                shutil.rmtree(p, ignore_errors=True)
    dump = _dump(a)
    return {"cached": cached, "seconds": round(time.time() - t0, 1), "arch": dump.arch,
            "functions": len(dump.funcs), "strings": len(dump.strings)}


# ---- read-only analysis tools -------------------------------------------------------------------

def t_sample_info(a: dict, emit) -> dict:
    d = _dump(a)
    return {**d.meta, "ghidra_language": d.arch, "functions": len(d.funcs), "strings": len(d.strings),
            "memory_blocks": [{"name": b["name"], "start": _hex(b["start"]), "size": b["size"],
                               "perm": "r" + ("w" if b["w"] else "-") + ("x" if b["x"] else "-")}
                              for b in d.blocks]}


def t_list_functions(a: dict, emit) -> dict:
    d = _dump(a)
    sort = a.get("sort", "size")
    keys = {
        "size": lambda f: -f["size"],
        "callers": lambda f: -len(f["callers"]),
        "xor": lambda f: (not f["xor_loop"], -f["size"]),
        "repeat": lambda f: -(f["repeat"][1] if f["repeat"] else 0),
        "addr": lambda f: f["addr"],
    }
    if sort not in keys:
        raise ToolError(f"sort must be one of {', '.join(keys)}")
    limit, offset = _int(a, "limit", 30, 1, 60), _int(a, "offset", 0, 0, 10**6)
    funcs = sorted((f for f in d.funcs.values() if not f["thunk"]), key=keys[sort])
    rows = []
    for f in funcs[offset:offset + limit]:
        row = {"addr": _hex(f["addr"]), "size": f["size"],
               "callers": len(f["callers"]), "callees": len(f["callees"])}
        if f["xor_loop"]:
            row["xor_loop"] = True
        if f["repeat"]:
            row["calls_same_function"] = f"{f['repeat'][0]} x{f['repeat'][1]}"
        rows.append(row)
    return {"total": len(funcs), "offset": offset, "functions": rows}


def t_decompile(a: dict, emit) -> dict:
    d = _dump(a)
    f = d.func_at(_addr(a.get("addr")))
    code = f.get("c") or "/* decompilation failed for this function */"
    # Whole lines only. A listing that could start or stop anywhere would let the caller cut a word
    # in two and cite the piece as content of the sample: "1276(void)" out of "FUN_00401276(void)".
    offset = min(_int(a, "offset", 0, 0, 10**7), len(code))
    start = code.rfind("\n", 0, offset) + 1
    if offset - start >= MAX_CODE:      # far into one very long line: going back to its start would never get past it
        start = offset
    end = len(code) if len(code) - start <= MAX_CODE else code.rfind("\n", start, start + MAX_CODE) + 1
    if end <= start:                    # a single line longer than one call may return
        end = start + MAX_CODE
    out = {"function": _hex(f["addr"]), "size": f["size"],
           "callers": [_hex(x) for x in f["callers"][:20]],
           "callees": [_hex(x) for x in f["callees"][:30]], "code": code[start:end]}
    if end < len(code):
        out["truncated"] = f"{len(code) - end} more characters; call again with offset={end}"
    if not f.get("c"):
        out["not_evidence"] = "there is no decompiled code for this function"
    elif (start and code[start - 1] != "\n") or (end < len(code) and code[end - 1] != "\n"):
        out["not_evidence"] = "this part is cut inside a line"
    return out


def t_strings(a: dict, emit) -> dict:
    d = _dump(a)
    needle = str(a.get("contains", "")).lower()
    limit, offset = _int(a, "limit", 60, 1, 200), _int(a, "offset", 0, 0, 10**6)
    hits = [s for s in d.strings if needle in s["value"].lower()]
    return {"total": len(hits), "offset": offset,
            "strings": [{"addr": _hex(s["addr"]), "value": s["value"],
                         "used_by": [_hex(x) for x in d.data_refs.get(s["addr"], [])[:8]]}
                        for s in hits[offset:offset + limit]]}


def t_xrefs(a: dict, emit) -> dict:
    d = _dump(a)
    addr = _addr(a.get("addr"))
    out = {"addr": _hex(addr), "referenced_by_functions": [_hex(x) for x in d.data_refs.get(addr, [])[:50]]}
    if addr in d.funcs:
        out["called_by"] = [_hex(x) for x in d.funcs[addr]["callers"][:50]]
    return out


def _dump_lines(addr: int, data: bytes) -> list[str]:
    lines = []
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        text = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        lines.append(f"{addr + i:08x}  {row.hex(' '):<47}  |{text}|")
    return lines


def t_read_bytes(a: dict, emit) -> dict:
    d = _dump(a)
    addr = _addr(a.get("addr"))
    data = d.read(addr, _int(a, "length", 64, 1, 256))
    return {"addr": _hex(addr), "length": len(data), "hexdump": _dump_lines(addr, data),
            "strings": d.whole_strings(addr, len(data))}


def t_try_decode(a: dict, emit) -> dict:
    d = _dump(a)
    if a.get("algorithm", "xor") != "xor":
        raise ToolError("only algorithm 'xor' is supported; describe other ciphers in the report instead")
    try:
        key = bytes.fromhex(str(a.get("key", "")).lower().removeprefix("0x"))
    except ValueError:
        key = b""
    if not 1 <= len(key) <= 4:
        raise ToolError("key must be 1 to 4 bytes of hex, e.g. '22' or 'deadbeef'")
    addr = _addr(a.get("addr"))
    data = d.read(addr, _int(a, "length", 64, 1, 512))
    dec = bytes(c ^ key[i % len(key)] for i, c in enumerate(data))
    printable = sum(32 <= c < 127 or c == 0 for c in dec) / max(len(dec), 1)
    # With a one-byte key the strings come whole, like those of read_bytes. They count as evidence
    # only under the key the extractor found for this sample: over a short window some other key
    # nearly always "decodes" whatever text is wanted (stored 888888 reads 666666 under a wrong key).
    # And only near the table it found: applied to code or other data, the right key too turns
    # stored bytes into short strings that the sample does not hold.
    one = len(key) == 1
    parts = d.whole_strings(addr, len(data), key[0]) if one else \
        [p.decode() for p in dec.split(b"\x00") if len(p) >= 2 and all(32 <= c < 127 for c in p)]
    out = {"addr": _hex(addr), "key": key.hex(), "key_confirmed": one and d.config.get("key") == f"0x{key[0]:02x}",
           "printable_ratio": round(printable, 2), "decoded_strings": parts[:60],
           "hexdump": _dump_lines(addr, dec)[:12]}
    if out["key_confirmed"] and not all(any(abs(x - e) <= mirai.TABLE_MARGIN for e in d.table)
                                        for x in (addr, addr + len(data) - 1)):
        out["not_evidence"] = "these bytes are not near the table extract_config found"
    if one and 32 <= key[0] < 127:
        out["note"] = (f"the key is the character {chr(key[0])!r}, which is stored as a zero byte, and a stored "
                       f"zero ends a string here: a string that contains that character is shown in pieces")
    return out


def t_extract_config(a: dict, emit) -> dict:
    return _dump(a).config


def _scan(rules, sample: bytes) -> dict:
    """A compiled rule against the sample and the clean files, within RULE_BUDGET_S for all of it.

    The first scan that times out or fails ends the check and is reported. A file the rule did not
    finish on has not been shown to be clean, and with no limit on the whole a slow rule would
    keep the worker, which serves one request at a time, busy for an hour."""
    clean = [p for p in sorted(glob.glob("/usr/bin/*"))[:400] if os.path.isfile(p) and os.access(p, os.R_OK)]
    out = {"matches_sample": False, "clean_files_checked": 0, "false_positives": []}
    deadline = time.time() + RULE_BUDGET_S
    try:
        out["matches_sample"] = bool(rules.match(data=sample, timeout=min(30, RULE_BUDGET_S)))
        for p in clean:
            left = int(deadline - time.time())
            if left < 1:
                raise yara.TimeoutError
            if rules.match(filepath=p, timeout=min(10, left)) and len(out["false_positives"]) < 10:
                out["false_positives"].append(p)
            out["clean_files_checked"] += 1
    except yara.Error:
        out["timed_out"] = True
    return out


def t_check_rule(a: dict, emit) -> dict:
    d = _dump(a)
    try:
        rules = yara.compile(source=str(a.get("rule", "")), includes=False)
    except yara.Error as e:
        return {"compiles": False, "error": str(e)[:400]}
    return {"compiles": True, **_scan(rules, _unseal((d.dir / "sample.dat").read_bytes()))}


def _public_ipv4(n: int) -> bool:
    ip = ipaddress.IPv4Address(n)
    return (1 <= n >> 24 <= 223 and n & 0xFFFFFF not in (0, 0xFFFFFF) and n not in _NOT_ADDRESSES
            and not (ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local))


def t_network_indicators(a: dict, emit) -> dict:
    """Addresses that are not in the encrypted table: plaintext strings, and IPv4 addresses a fork
    hard-codes as a 32-bit constant (INET_ADDR). Every item really is in the binary; which one is
    the C2, and which is a decoy, is for the model to work out from the code."""
    d = _dump(a)
    plaintext = [{"addr": _hex(s["addr"]), "value": _clip(s["value"], 200),
                  "used_by": [_hex(x) for x in d.data_refs.get(s["addr"], [])[:8]]}
                 for s in d.strings if _IPV4_TEXT.search(s["value"]) or _URLISH.search(s["value"])]
    constants = []
    for f in d.funcs.values():
        for m in _ASSIGN_HEX32.finditer(f.get("c") or ""):
            n = int(m.group(3), 16)
            n = -n & 0xFFFFFFFF if m.group(2) else n
            # sin_addr holds network byte order, so the integer's bytes in memory are the address.
            ip = n if d.big_endian else int.from_bytes(n.to_bytes(4, "big"), "little")
            if _public_ipv4(ip):
                item = {"ip": str(ipaddress.IPv4Address(ip)), "constant": f"0x{n:08x}",
                        "function": _hex(f["addr"]), "line": _clip(m.group(0).strip(), 160)}
                if item["ip"] in _RESOLVERS:
                    item["note"] = "well-known public DNS resolver"
                constants.append(item)
    return {"plaintext_strings": plaintext[:40], "ipv4_constants_in_code": constants[:40]}


def t_search_code(a: dict, emit) -> dict:
    d = _dump(a)
    needle = str(a.get("contains", "")).lower()
    if len(needle) < 2:
        raise ToolError("contains must be at least 2 characters")
    hits = []
    for f in d.funcs.values():
        for line in (f.get("c") or "").splitlines():
            if needle in line.lower():
                hits.append({"function": _hex(f["addr"]), "line": _clip(line.strip(), 200)})
                if len(hits) >= 50:
                    return {"matches": hits, "truncated": True}
    return {"matches": hits}


def _cells(mem: bytes, count: int) -> str:
    """A coarse picture of a memory image. Each cell is four hex digits: how much of that slice
    (0-15) is zero bytes, printable ASCII, other values below 0x80, and values >= 0x80."""
    size = max(-(-len(mem) // count), 1)
    cells = []
    for i in range(0, len(mem), size):
        chunk = mem[i:i + size]
        zero = chunk.count(0)
        text = sum(32 <= c < 127 for c in chunk)
        high = sum(c >= 0x80 for c in chunk)
        counts = (zero, text, len(chunk) - zero - text - high, high)
        cells.append("".join(f"{min(15, round(15 * v / len(chunk))):x}" for v in counts))
    return "".join(cells)


THUMB_CELLS = 72     # the small fingerprint shown next to each sample in the viewer


def t_bytemap(a: dict, emit) -> dict:
    d = _dump(a)
    return {"total": len(d.mem), "cells": _cells(d.mem, _int(a, "cells", 960, 64, 2048)),
            "blocks": [{"name": b["name"], "start": b["start"], "size": b["size"], "off": b["off"],
                        "x": b["x"]} for b in d.blocks]}


def t_inventory(a: dict, emit) -> dict:
    """What is already known about the samples that have been through intake."""
    out = []
    for path in sorted(CACHE.glob("*/meta.json")):
        m = _meta_of(path.parent)
        if m is None:                                # cut short; it does not hide the other samples
            continue
        mem = path.parent / "mem.dat"
        if "thumb" not in m and mem.exists():        # samples analysed before fingerprints existed
            m["thumb"] = _cells(_unseal(mem.read_bytes()), THUMB_CELLS)
            _store(path, json.dumps(m).encode())
        out.append({k: m.get(k) for k in ("name", "sha256", "machine", "bits", "endian", "packer", "size", "thumb")}
                   | {"analysed": (path.parent / "dump.json").exists()})
    return {"samples": out}


def t_known_functions(a: dict, emit) -> dict:
    d = _dump(a)

    def known(v) -> bool:
        try:
            return _addr(v) in d.funcs
        except ToolError:
            return False

    return {str(v): known(v) for v in a.get("addrs") or []}


TOOLS = {f.__name__[2:]: f for f in (
    t_ingest, t_analyze, t_sample_info, t_list_functions, t_decompile, t_strings, t_xrefs,
    t_read_bytes, t_try_decode, t_extract_config, t_network_indicators, t_search_code, t_check_rule,
    t_bytemap, t_inventory, t_isolation, t_known_functions)}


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
        except ConnectionError:     # the caller went away, so there is nobody to tell: on to the next one
            pass


class Server(socketserver.UnixStreamServer):
    # Callers wait in this queue while one request is served, and one that finds it full is turned
    # away at once. The default of 5 is filled within seconds by the start page asking for news.
    request_queue_size = 64


def main() -> None:
    (WORK / "home").mkdir(parents=True, exist_ok=True)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    os.umask(0o077)
    with Server(SOCK, Handler) as srv:
        print("worker ready on", SOCK, flush=True)
        srv.serve_forever()


def demo() -> None:
    """Self-check of what only this side can test; run it inside the worker container:
    python3 -m perseus.worker demo. It works in a temporary directory under /work, not in /cache."""
    global INBOX, CACHE, WORK, SOCK, RULE_BUDGET_S, GHIDRA_TIMEOUT_S, _iso_cache, _ROOT_PROBE
    import contextlib
    import io
    import socket
    import tarfile
    import tempfile
    import zipfile

    quiet = lambda info: None  # noqa: E731
    inbox, cache = INBOX, CACHE
    root = Path(tempfile.mkdtemp(prefix="demo-", dir=WORK))
    INBOX, CACHE, WORK = root / "inbox", root / "cache", root / "work"
    try:
        for p in (INBOX, CACHE, WORK):
            p.mkdir()

        # At rest: whatever the content, a stored file does not begin as an ELF file, and entries
        # stored before the header existed still load.
        hostile = bytes(c ^ 0x5A for c in b"\x7fELF") + bytes(60)         # its masked form starts with the ELF magic
        assert _seal(hostile).startswith(_SEALED) and _unseal(_seal(hostile)) == hostile
        assert hostile.translate(_MASK)[:4] == b"\x7fELF" and _unseal(hostile.translate(_MASK)) == hostile
        (CACHE / ("0" * 64)).mkdir()
        (CACHE / ("0" * 64) / "mem.dat").write_bytes(_seal(hostile))
        assert all(c["ok"] for c in isolation()), isolation()
        # The root is read-only if a write to it fails for that reason. In a folder that is merely
        # not ours to write to, the same write fails as well, and that shows nothing.
        (root / "locked").mkdir(mode=0o500)
        probe, _ROOT_PROBE = _ROOT_PROBE, str(root / "locked" / "probe")
        _iso_cache = (0.0, [])
        assert [c["check"] for c in isolation() if not c["ok"]] == ["readonly_root"], isolation()
        _ROOT_PROBE = probe
        # A raw ELF in the inbox is reported, and work goes on; the fixtures are expected there.
        (INBOX / "fixture-demo").write_bytes(b"\x7fELF" + bytes(60))
        _iso_cache = (0.0, [])
        assert all(c["ok"] for c in isolation()), isolation()
        (INBOX / "sample.elf").write_bytes(b"\x7fELF" + bytes(60))
        _iso_cache = (0.0, [])
        assert [c["check"] for c in isolation() if not c["ok"]] == ["inbox_no_raw_elf"], isolation()
        _require_isolation()
        (INBOX / "sample.elf").unlink()
        # One in a folder of the inbox is found too, and so is one that a link in the inbox leads to.
        (INBOX / "sub").mkdir()
        os.symlink(root / "sample.elf", INBOX / "link")
        for hidden in (INBOX / "sub" / "sample.elf", root / "sample.elf"):
            hidden.write_bytes(b"\x7fELF" + bytes(60))
            _iso_cache = (0.0, [])
            assert [c for c in isolation() if not c["ok"]] == [{"check": "inbox_no_raw_elf", "ok": False}], hidden
            hidden.unlink()
        _iso_cache = (0.0, [])
        assert all(c["ok"] for c in isolation()), isolation()       # an empty folder, and a link that now leads nowhere
        (INBOX / "link").unlink()
        os.symlink(CACHE, INBOX / "link")                           # to a folder: not followed, so not looked at
        _iso_cache = (0.0, [])
        assert [c for c in isolation() if not c["ok"]] == [{"check": "inbox_no_raw_elf", "ok": False, "unreadable": True}]
        (INBOX / "link").unlink()
        # What could not be looked at was not checked: a file that cannot be read, an inbox that
        # cannot be listed, or one that can be listed and not entered. In the inbox that is said,
        # and work goes on. The cache holds only the worker's own files, and there it stops work,
        # whether it is a stored file, a sample's folder or the cache itself that cannot be read.
        (INBOX / "sub" / "private.zip").write_bytes(b"PK")
        for locked, mode in ((INBOX / "sub" / "private.zip", 0), (INBOX / "sub", 0), (INBOX, 0), (INBOX, 0o400)):
            os.chmod(locked, mode)
            _iso_cache = (0.0, [])
            try:
                assert [c for c in isolation() if not c["ok"]] == \
                    [{"check": "inbox_no_raw_elf", "ok": False, "unreadable": True}], (locked.name, mode, isolation())
                _require_isolation()
            finally:
                os.chmod(locked, 0o700)
        shutil.rmtree(INBOX / "sub")
        for locked in (CACHE / ("0" * 64) / "mem.dat", CACHE / ("0" * 64), CACHE):
            os.chmod(locked, 0)
            _iso_cache = (0.0, [])
            try:
                _require_isolation()
                raise AssertionError(f"work went on with {locked.name} in the cache that could not be checked")
            except ToolError as e:
                assert "nothing_runnable_at_rest" in str(e), e
            finally:
                os.chmod(locked, 0o700)
        _iso_cache = (0.0, [])
        assert all(c["ok"] for c in isolation()), isolation()
        # In the cache nothing is exempt and no folder is too deep: a raw ELF named like a fixture
        # stops work, and so does one three folders down. In the inbox the exemption is for a file
        # by its own name, not for what lies in a folder named like one.
        (CACHE / "a" / "b" / "c").mkdir(parents=True)
        for hidden in (CACHE / "fixture-x", CACHE / "a" / "b" / "c" / "x.bin"):
            hidden.write_bytes(b"\x7fELF" + bytes(60))
            _iso_cache = (0.0, [])
            try:
                _require_isolation()
                raise AssertionError(f"work went on with a raw ELF in the cache at {hidden.relative_to(CACHE)}")
            except ToolError as e:
                assert "nothing_runnable_at_rest" in str(e), e
            hidden.unlink()
        shutil.rmtree(CACHE / "a")
        (INBOX / "fixture-dir").mkdir()
        (INBOX / "fixture-dir" / "x.bin").write_bytes(b"\x7fELF" + bytes(60))
        _iso_cache = (0.0, [])
        assert [c for c in isolation() if not c["ok"]] == [{"check": "inbox_no_raw_elf", "ok": False}], isolation()
        shutil.rmtree(INBOX / "fixture-dir")

        # A pipe and a socket are no files, and neither is opened: nobody writes to this pipe, and
        # opening it the plain way would wait for good. Nor does the scan wait when a file turns
        # into a pipe between its look at the name and its opening it, which is staged here, once
        # with nobody at the other end and once with somebody there who writes nothing. Both are
        # passed over as the pipes they are.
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

        os.mkfifo(INBOX / "pipe")
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(INBOX / "sock"))
        for name in ("turns", "turns-held"):
            (INBOX / name).write_bytes(b"PK")
        signal.signal(signal.SIGALRM, late)
        signal.alarm(10)
        try:
            _iso_cache = (0.0, [])
            assert all(c["ok"] for c in isolation()), isolation()
            os.stat = turning
            _iso_cache = (0.0, [])
            assert all(c["ok"] for c in isolation()), isolation()
            assert held and stat.S_ISFIFO(looked(INBOX / "turns").st_mode), "the files did not turn into pipes"
        finally:
            os.stat = looked
            signal.alarm(0)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            for fd in held:
                os.close(fd)
        for name in ("pipe", "sock", "turns", "turns-held"):
            (INBOX / name).unlink()
        # The answer is kept for 30 seconds and no longer: what appears is seen once they have passed.
        _iso_cache = (0.0, [])
        assert all(c["ok"] for c in isolation()), isolation()
        (CACHE / "new.bin").write_bytes(b"\x7fELF" + bytes(60))
        assert all(c["ok"] for c in isolation()), "the answer was not kept"
        _iso_cache = (_iso_cache[0] - 31, _iso_cache[1])
        assert [c["check"] for c in isolation() if not c["ok"]] == ["nothing_runnable_at_rest"], isolation()
        (CACHE / "new.bin").unlink()
        _iso_cache = (0.0, [])

        assert _clip("see evil.example.org now", 12) == "see " and _clip("short", 12) == "short"
        for parse in (lambda v: _int({"n": v}, "n", 1, 0, 9), _addr):       # no number: the caller's mistake, not ours
            for v in (float("inf"), float("nan"), None):
                try:
                    parse(v)
                    raise AssertionError(f"{v} was taken for a number")
                except ToolError:
                    pass

        # Callers wait in the server's queue while it is busy, more of them than a few. The server
        # tried is the one main() starts: main() itself is run, with this in place of serving.
        def crowd(srv) -> None:
            for s in [socket.socket(socket.AF_UNIX) for _ in range(20)]:
                s.settimeout(1)
                s.connect(srv.server_address)       # BlockingIOError when the queue is full
                s.close()

        sock, SOCK = SOCK, str(root / "sock")
        serve, socketserver.BaseServer.serve_forever = socketserver.BaseServer.serve_forever, crowd
        mask = os.umask(0o077)                      # main() sets it; here it is put back afterwards
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                main()
        finally:
            os.umask(mask)
            socketserver.BaseServer.serve_forever, SOCK = serve, sock

        # One that has gone away by the time it is answered ends its own connection, quietly, and
        # nothing else, whichever way the system reports that it is gone.
        for gone in (BrokenPipeError, ConnectionResetError):
            class Gone(io.BytesIO):
                def write(self, data, gone=gone):
                    raise gone

            handler = Handler.__new__(Handler)
            handler.rfile, handler.wfile = io.BytesIO(b'{"tool": "isolation"}\n'), Gone()
            handler.handle()

        # A made-up sample: whatever window a read asks for, it never cuts a string or a line of code.
        host, key = b"cnc.example.test", 0x54
        enc = lambda s: bytes(c ^ key for c in s)  # noqa: E731
        table = b"\x00".join(enc(s + b"\0") for s in (host, b"/proc/", b"/exe", b"/fd", b"/maps")) + b"\x00"
        long = 0x1000 + 19 + len(table)                 # where a run of 3000 printable bytes starts
        mem = b"\x01\x02" + host + b"\x00" + table + b"z" * 3000 + b"\x00" + enc(b"far.example.test\0") + b"\x00"
        # Around that: empty space in front, so that a read can end at the table without starting
        # there. Behind it a string that nothing refers to, and far from both the four that one
        # function refers to, which makes them the credentials.
        pad, creds = 0x900, long + 3001 + 18 + 6 + 3001
        mem = bytes(pad) + mem + enc(b"other") + b"\x00" + b"z" * 3000 + b"\x00" \
            + b"".join(enc(s) + b"\x00" for s in (b"root", b"toor", b"pass", b"1234"))
        # three blocks, each starting where the one before stops: "evil." and "duckdns.org" are one string
        joined = (b"\x00evil.", b"duckdns.org\x00", b"next.example\x00")
        code = "void FUN_00001276(void)\n{\n" + "  a = 1;\n" * 5 + "  b = " + "9" * 7000 + ";\n}\n"
        made = CACHE / ("1" * 64)
        made.mkdir()
        (made / "meta.json").write_text("{}")
        (made / "mem.dat").write_bytes(_seal(mem + b"".join(joined)))
        (made / "dump.json").write_text(json.dumps({
            "arch": "demo", "data_refs": {str(creds + 5 * i): [0x2000] for i in range(4)},
            "strings": [{"addr": 0x1002, "value": ("a " + "host.example." * 40)[:400]}],
            "blocks": [{"name": "m", "start": 0x1000 - pad, "size": len(mem), "off": 0, "w": False, "x": False},
                       {"name": "a", "start": 0x9000, "size": 6, "off": len(mem), "w": False, "x": False},
                       {"name": "b", "start": 0x9006, "size": 12, "off": len(mem) + 6, "w": False, "x": False},
                       {"name": "c", "start": 0x9012, "size": 13, "off": len(mem) + 18, "w": False, "x": False}],
            "functions": [{"addr": 0x2000, "name": "f", "size": 4, "thunk": False, "callers": [], "callees": [],
                           "c": code}]}))
        at = {"sha256": "1" * 64}
        assert t_read_bytes({**at, "addr": "0x1006", "length": 4}, quiet)["strings"] == [host.decode()]
        assert t_read_bytes({**at, "addr": hex(long + 1500), "length": 8}, quiet)["strings"] == []    # too long to follow
        assert [t_read_bytes({**at, "addr": a, "length": 4}, quiet)["strings"] for a in ("0x9001", "0x9006", "0x9012")] \
            == [[], [], ["next.example"]], "a string that runs from one block into the next was given in part"
        # A decoding is evidence with the key the extractor found, here the letter T, and near the table it found.
        decoded = t_try_decode({**at, "addr": hex(0x1000 + 19 + 4), "length": 4, "key": "54"}, quiet)
        assert decoded["decoded_strings"] == [host.decode()] and decoded["key_confirmed"], decoded
        assert "not_evidence" not in decoded and "'T'" in decoded["note"], decoded
        assert not t_try_decode({**at, "addr": hex(0x1000 + 19 + 4), "length": 4, "key": "55"}, quiet)["key_confirmed"]
        far = t_try_decode({**at, "addr": hex(long + 3001), "length": 4, "key": "54"}, quiet)
        assert far["decoded_strings"] == ["far.example.test"] and far["key_confirmed"] and far["not_evidence"], far
        # The table is what the extractor listed: its entries and the credentials, wherever those
        # lie, and not the other strings it decoded. A read counts if both its ends are near, so
        # neither of these does: the first starts near the table, the second ends near it.
        listed = t_try_decode({**at, "addr": hex(creds), "length": 4, "key": "54"}, quiet)
        assert listed["decoded_strings"] == ["root"] and "not_evidence" not in listed, listed
        for start in (long + mirai.TABLE_MARGIN - 200, 0x1000 + 19 - mirai.TABLE_MARGIN - 100):
            assert t_try_decode({**at, "addr": hex(start), "length": 512, "key": "54"}, quiet)["not_evidence"], hex(start)
        assert t_strings(at, quiet)["strings"][0]["value"] == "a ", "a string cut at 400 characters keeps no half word"
        first = t_decompile({**at, "addr": "0x2000", "offset": 12}, quiet)          # 12 is inside the function's name
        assert first["code"].startswith("void FUN_00001276") and first["code"].endswith("a = 1;\n"), first["code"][-40:]
        assert "not_evidence" not in first
        second = t_decompile({**at, "addr": "0x2000", "offset": int(first["truncated"].rsplit("=", 1)[1])}, quiet)
        assert second["not_evidence"] and len(second["code"]) == MAX_CODE          # one line longer than a call returns
        third = t_decompile({**at, "addr": "0x2000", "offset": int(second["truncated"].rsplit("=", 1)[1])}, quiet)
        assert third["not_evidence"] and third["code"].endswith(";\n}\n") and "truncated" not in third, third

        # Intake, with one of the benign fixtures if they were built.
        fixture = next(iter(sorted(inbox.glob("fixture-*"))), None)
        if fixture:
            with zipfile.ZipFile(INBOX / "ok.zip", "w") as z:
                z.write(fixture, "sample")
            try:        # asked for by hash, the archive must hold that sample; anything else is not kept
                t_ingest({"name": "ok.zip", "sha256": "0" * 64}, quiet)
                raise AssertionError("an archive that holds another file than the one asked for was accepted")
            except ToolError:
                assert not list(CACHE.glob("*/sample.dat"))
            meta = t_ingest({"name": "ok.zip", "sha256": hashlib.sha256(fixture.read_bytes()).hexdigest().upper()}, quiet)
            stored = (CACHE / meta["sha256"] / "sample.dat").read_bytes()
            assert stored.startswith(_SEALED) and len(_unseal(stored)) == meta["unpacked_size"], meta
            # Intake that was cut short is done over by the next one, whatever it left: the sample
            # stored, read-only, and nothing noted about it yet, or the note begun and not ended.
            # Until then the sample is not listed, and the others still are.
            note = CACHE / meta["sha256"] / "meta.json"
            for left in (None, "", '{"sha256": "'):
                if left is None:
                    note.unlink()
                else:
                    note.write_text(left)
                assert [s["sha256"] for s in t_inventory({}, quiet)["samples"]] == [None], left   # the made-up one
                try:
                    t_analyze({"sha256": meta["sha256"]}, quiet)
                    raise AssertionError("a sample whose intake was cut short was analysed")
                except ToolError as e:
                    assert "ingest" in str(e), e
                assert t_ingest({"name": "ok.zip"}, quiet) == meta and json.loads(note.read_text()) == meta, left
            assert {s["sha256"] for s in t_inventory({}, quiet)["samples"]} == {None, meta["sha256"]}
            # An archive named after a hash is held to its name as well, in whichever case it is
            # written and whatever hash comes with the request. Refused, it stays where it is.
            right, wrong = meta["sha256"], "A" * 64 + ".zip"
            shutil.copyfile(INBOX / "ok.zip", INBOX / wrong)
            for request in ({}, {"sha256": right}):
                try:
                    t_ingest({"name": wrong, **request}, quiet)
                    raise AssertionError("an archive named after one sample and holding another was accepted")
                except ToolError as e:
                    assert f"rm -f /inbox/{wrong}" in str(e) and (INBOX / wrong).exists(), e
            os.rename(INBOX / wrong, INBOX / f"{right}.zip")
            assert t_ingest({"name": f"{right}.zip"}, quiet)["sha256"] == right
            try:        # named rightly and asked for under another hash: refused, with no advice to remove it
                t_ingest({"name": f"{right}.zip", "sha256": "0" * 64}, quiet)
                raise AssertionError("an archive that holds another file than the one asked for was accepted")
            except ToolError as e:
                assert "asked for" in str(e) and "rm -f" not in str(e), e
            with tarfile.open(INBOX / "tar.zip", "w") as z:                # 7-Zip must not fall back to other formats
                z.add(fixture, "sample")
            try:
                t_ingest({"name": "tar.zip"}, quiet)
                raise AssertionError("a tar archive named .zip was unpacked")
            except ToolError:
                pass
            limit, intake.MAX_UNPACKED = intake.MAX_UNPACKED, 1000
            try:
                intake.unpack(fixture, INBOX)
                raise AssertionError("an unpacked size over the limit was accepted")
            except intake.IntakeError:
                intake.MAX_UNPACKED = limit
        header = bytearray(97)                                              # a short ELF header once sent repair_upx
        header[:7] = b"\x7fELF\x01\x01\x01"                                 # to a negative offset
        intake.repair_upx(bytes(header), intake.elf_info(bytes(header)))

        # A rule that is true for every ELF file but slow on each must not pass as free of false positives.
        if yara:
            RULE_BUDGET_S = 2
            slow = "rule r { condition: filesize < 100 or for all i in (1..2147483647) : (uint8(0) == 0x7f) }"
            res = _scan(yara.compile(source=slow), b"\x7fELF" + bytes(60))
            assert res["matches_sample"] and res.get("timed_out") and res["clean_files_checked"] < 300, res
            quick = "rule r { condition: filesize < 100 and uint8(0) == 0x7f }"
            res = _scan(yara.compile(source=quick), b"\x7fELF" + bytes(60))
            assert res["matches_sample"] and "timed_out" not in res and res["clean_files_checked"] > 300, res
            assert not res["false_positives"], res

        # Ghidra stopped, because its caller went away or at its time limit, leaves no file and no
        # process behind. The largest fixture already analysed is used, so that Ghidra is still at
        # work when the limit passes.
        done = [json.loads(m.read_text(encoding="utf-8")) for m in cache.glob("*/meta.json")]
        done = sorted((m for m in done if m["name"].startswith("fixture-")), key=lambda m: m["unpacked_size"])
        killed = "no fixture in the cache, Ghidra time limit not tested"
        if done and os.path.exists(GHIDRA):
            sha = done[-1]["sha256"]
            (CACHE / sha).mkdir(exist_ok=True)
            for name in ("meta.json", "sample.dat"):
                shutil.copyfile(cache / sha / name, CACHE / sha / name)

            def running() -> bool:
                """True while a process that was started with this demo's work directory is alive."""
                for p in glob.glob("/proc/[0-9]*/cmdline"):
                    try:
                        if str(WORK).encode() in Path(p).read_bytes():
                            return True
                    except OSError:         # it ended while the list was being read
                        pass
                return False

            def nothing_left() -> None:
                time.sleep(1)
                assert not running(), "Ghidra was left running"
                left = sorted(p.name for p in WORK.iterdir())
                assert left in (["ghidra.log", "home"], ["home"]), left
                assert not glob.glob("/tmp/*/*") + glob.glob("/var/tmp/*/*"), "Ghidra or Java left files outside /work"
                states = [Path(p).read_text().rsplit(")", 1)[1].split()[0] for p in glob.glob("/proc/[0-9]*/stat")]
                assert "Z" not in states, "a killed process was not reaped; the container needs an init (init: true)"

            at_work = []

            def gone(info):                 # the fourth progress message finds the connection closed; by then
                at_work.append(running())   # Ghidra has loaded the program and would go on without its files
                if len(at_work) == 4:
                    raise BrokenPipeError

            try:
                t_analyze({"sha256": sha}, gone)
                killed = "Ghidra finished before its caller went away, stopping it not tested"
            except BrokenPipeError:
                assert all(at_work), "Ghidra was not at work when its caller went away"
                killed = "Ghidra stopped when its caller went away"
                # Looked at in here, while the failed call is still held on to: a child that it killed
                # and did not wait for shows only until then.
                nothing_left()
            # The time limit is tried whatever became of the first try: had Ghidra finished there,
            # its result is put away, so that it is started again here.
            for name in ("dump.json", "mem.dat"):
                (CACHE / sha / name).unlink(missing_ok=True)
            GHIDRA_TIMEOUT_S = 20
            try:
                t_analyze({"sha256": sha}, quiet)
                killed += "; it finished within its time limit, killing it there not tested"
            except ToolError as e:
                assert "timed out" in str(e), e
                killed += "; killed at its time limit"
                nothing_left()
            nothing_left()
        print(f"worker ok ({killed})")
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    demo() if sys.argv[1:] == ["demo"] else main()

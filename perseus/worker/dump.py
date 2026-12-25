"""One analysed sample in memory: what Ghidra exported about it, and its memory image."""

from __future__ import annotations

import bisect
import functools
import json
import re
from collections import Counter
from pathlib import Path

from . import ToolError, mirai, storage, syscalls
from .storage import unseal

FORMAT = 2  # the version ghidra_scripts/DumpProgram.java writes; a dump of an older one is made again by analyze
STRING_REACH = 1024  # bytes past a read window that a string is followed to find where it really starts and ends
_SHA = re.compile(r"[0-9a-f]{64}")
_CALL = re.compile(r"\b(FUN_[0-9a-fA-F]+)\s*\(")
TAIL_WORD = re.compile(r"[0-9A-Za-z_.-]+$")  # the same characters verify.py takes as continuing a word
# How the decompiler writes a function, a thunk that leads to it, and a slot that holds its address.
_WRITTEN = re.compile(r"\b(?:(PTR_)|thunk_)?FUN_([0-9a-f]+)\b")


def clip(text: str, n: int) -> str:
    """text cut to n characters. The cut moves back to the end of a word, because a word cut in two
    reads as a different, complete value: half a host name, a shorter number."""
    return text if len(text) <= n else TAIL_WORD.sub("", text[:n])


def hex_addr(n: int) -> str:
    return f"0x{n:x}"


class Dump:
    """One analysed sample: Ghidra's dump plus the memory image."""

    def __init__(self, d: Path):
        j = json.loads((d / "dump.json").read_text(encoding="utf-8"))
        self.dir = d
        self.meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        self.version = j.get("version", 1)
        self.arch = j["arch"]
        self.big_endian = bool(j.get("big_endian"))
        self.blocks = j["blocks"]
        self.mem = unseal((d / "mem.dat").read_bytes())
        self.funcs = {f["addr"]: f for f in j["functions"]}
        self.starts = sorted(self.funcs)
        self.strings = j["strings"]
        for s in self.strings:  # dumps made before the export script stopped cutting long strings inside a word
            if len(s["value"]) >= 400:
                s["value"] = TAIL_WORD.sub("", s["value"])
        self.data_refs = {int(k): v for k, v in j["data_refs"].items()}
        for f in self.funcs.values():
            c = f.get("c") or ""
            body = c.split("{", 1)[1] if "{" in c else c
            f["xor_loop"] = "^" in body and bool(re.search(r"\b(for|while|do)\b", body))
            calls = Counter(_CALL.findall(body)).most_common(1)
            f["repeat"] = calls[0] if calls and calls[0][1] >= 6 else None
        # entry address -> the one system call that function is a thin wrapper of
        self.named = syscalls.names(self.arch, self.funcs, j.get("syscalls") or {})

    def block_bytes(self) -> list[tuple[int, bytes]]:
        return [(b["start"], self.mem[b["off"] : b["off"] + b["size"]]) for b in self.blocks]

    def read(self, addr: int, n: int) -> bytes:
        for b in self.blocks:
            if b["start"] <= addr < b["start"] + b["size"]:
                o = b["off"] + addr - b["start"]
                return self.mem[o : min(o + n, b["off"] + b["size"])]
        raise ToolError(f"{hex_addr(addr)} is not in the loaded memory image")

    def func_at(self, addr: int) -> dict:
        if addr in self.funcs:
            return self.funcs[addr]
        i = bisect.bisect_right(self.starts, addr) - 1
        if i >= 0:
            f = self.funcs[self.starts[i]]
            if addr < f["addr"] + max(f["size"], 1):
                return f
        raise ToolError(f"no function at {hex_addr(addr)}; use list_functions to find one")

    def known_calls(self, code: str, within: int = -1) -> list[dict]:
        """The functions written in a piece of decompiled code that are a thin wrapper of one system
        call, each with how the code writes it. A slot (PTR_FUN_...) stands for the function whose
        address the memory image holds there. The function at `within`, whose code this is, is left
        out. The code itself stays as it is: it is evidence, and a name put into it would pass for
        a string of the sample."""
        known: dict[str, dict] = {}
        for m in _WRITTEN.finditer(code) if self.named else ():
            addr = int(m.group(2), 16)
            if m.group(1):
                size = int(self.arch.split(":")[2]) // 8
                try:
                    stored = self.read(addr, size)
                except ToolError:
                    continue
                addr = int.from_bytes(stored, "big" if self.big_endian else "little") if len(stored) == size else -1
            if addr in self.named and addr != within:
                known.setdefault(m.group(), {"written": m.group(), "function": hex_addr(addr), "is": self.named[addr]})
        return list(known.values())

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
                res["table_init_function"] = hex_addr(table_fn[0])
            # A port standing on its own is two bytes: it is an entry only if the function that
            # fills the table is the one that refers to it.
            res["entries"] = [
                e
                for e in res["entries"]
                if e["kind"] != "port" or (table_fn and table_fn[0] in self.data_refs.get(e["addr"], []))
            ]
            cred_fns = {f for f, n in users("other_decoded_strings").items() if n >= 4}
            if cred_fns:
                res["credential_functions"] = [hex_addr(f) for f in sorted(cred_fns)]
                res["credential_strings"] = [
                    e for e in res["other_decoded_strings"] if cred_fns & set(self.data_refs.get(e["addr"], []))
                ]
                res["other_decoded_strings"] = [
                    e for e in res["other_decoded_strings"] if e not in res["credential_strings"]
                ][:25]
        for group in ("entries", "other_decoded_strings", "credential_strings"):
            for e in res.get(group, []):
                e["addr"] = hex_addr(e["addr"])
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
            cut = (m.start() == 0 and (lo > base or runs_on(b["start"] - 1))) or (
                m.end() == len(text) and (hi < top or runs_on(b["start"] + b["size"]))
            )
            if touches and not cut:
                out.append(m.group().decode())
        return out


_loaded: dict[str, Dump] = {}


def sha_of(args: dict) -> str:
    sha = str(args.get("sha256", ""))
    if not _SHA.fullmatch(sha):
        raise ToolError("sha256 must be 64 lowercase hex characters")
    return sha


def forget(sha: str) -> None:
    """Drops a sample's dump from memory, for when the one on disk has been made again."""
    _loaded.pop(sha, None)


def load(args: dict) -> Dump:
    sha = sha_of(args)
    if sha not in _loaded:
        d = storage.CACHE / sha
        if not (d / "dump.json").exists():
            raise ToolError("sample has not been analysed yet")
        _loaded.clear()  # one sample in memory at a time
        _loaded[sha] = Dump(d)
    return _loaded[sha]

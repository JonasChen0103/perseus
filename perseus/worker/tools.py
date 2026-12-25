"""One handler for each tool name of the protocol. A handler takes the request's arguments and a
function to report progress with, and returns the result or raises ToolError."""

from __future__ import annotations

import json
import re
import time

from . import ToolError, ghidra, indicators, intake, isolation, mirai, rules, storage
from .dump import FORMAT, clip, forget, hex_addr, load, sha_of
from .storage import meta_of, store, unseal

MAX_CODE = 6000  # characters of decompiled C per call; small on purpose, the model's context is limited


def _addr(v) -> int:
    """An address as hex, or as the decompiler's name for what is there (FUN_00401276, DAT_0044f550)."""
    try:
        return int(re.sub(r"^(?:[A-Za-z]+_)+", "", v.strip()), 16) if isinstance(v, str) else int(v)
    except (TypeError, ValueError, OverflowError):  # OverflowError: an infinite number
        raise ToolError(f"bad address: {v!r} (use hex like 0x8048f00)") from None


def _int(args: dict, name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(args.get(name, default))))
    except (TypeError, ValueError, OverflowError):
        raise ToolError(f"{name} must be a number") from None


def t_isolation(a: dict, emit) -> dict:
    return {"checks": isolation.checks()}


def t_ingest(a: dict, emit) -> dict:
    isolation.require()
    return intake.ingest(str(a.get("name", "")), str(a.get("sha256") or ""), emit)


def t_analyze(a: dict, emit) -> dict:
    isolation.require()
    sha = sha_of(a)
    d = storage.CACHE / sha
    if meta_of(d) is None:
        raise ToolError("ingest the sample first")
    # A dump of an older format lacks what the tools now read from it, so it counts as not there.
    cached = (d / "dump.json").exists() and load(a).version == FORMAT
    t0 = time.time()
    if not cached:
        ghidra.run(d, emit)
        forget(sha)  # the older dump, if that was in memory
    dump = load(a)
    return {
        "cached": cached,
        "seconds": round(time.time() - t0, 1),
        "arch": dump.arch,
        "functions": len(dump.funcs),
        "strings": len(dump.strings),
    }


# ---- read-only analysis tools -------------------------------------------------------------------


def t_sample_info(a: dict, emit) -> dict:
    d = load(a)
    return {
        **d.meta,
        "ghidra_language": d.arch,
        "functions": len(d.funcs),
        "strings": len(d.strings),
        "memory_blocks": [
            {
                "name": b["name"],
                "start": hex_addr(b["start"]),
                "size": b["size"],
                "perm": "r" + ("w" if b["w"] else "-") + ("x" if b["x"] else "-"),
            }
            for b in d.blocks
        ],
    }


def t_list_functions(a: dict, emit) -> dict:
    d = load(a)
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
    for f in funcs[offset : offset + limit]:
        row = {
            "addr": hex_addr(f["addr"]),
            "size": f["size"],
            "callers": len(f["callers"]),
            "callees": len(f["callees"]),
        }
        if f["addr"] in d.named:
            row["is"] = d.named[f["addr"]]
        if f["xor_loop"]:
            row["xor_loop"] = True
        if f["repeat"]:
            row["calls_same_function"] = f"{f['repeat'][0]} x{f['repeat'][1]}"
        rows.append(row)
    return {"total": len(funcs), "offset": offset, "functions": rows}


def t_decompile(a: dict, emit) -> dict:
    d = load(a)
    f = d.func_at(_addr(a.get("addr")))
    code = f.get("c") or "/* decompilation failed for this function */"
    # Whole lines only. A listing that could start or stop anywhere would let the caller cut a word
    # in two and cite the piece as content of the sample: "1276(void)" out of "FUN_00401276(void)".
    offset = min(_int(a, "offset", 0, 0, 10**7), len(code))
    start = code.rfind("\n", 0, offset) + 1
    if offset - start >= MAX_CODE:  # far into one very long line: going back to its start would never get past it
        start = offset
    end = len(code) if len(code) - start <= MAX_CODE else code.rfind("\n", start, start + MAX_CODE) + 1
    if end <= start:  # a single line longer than one call may return
        end = start + MAX_CODE
    # Which system call this function is, and which of the functions its code calls are which. Beside
    # the code and never in it: the code is what the sample holds, the names are ours.
    names = {"is": d.named.get(f["addr"]), "known_calls": d.known_calls(code[start:end], f["addr"])}
    out = {
        "function": hex_addr(f["addr"]),
        "size": f["size"],
        "callers": [hex_addr(x) for x in f["callers"][:20]],
        "callees": [hex_addr(x) for x in f["callees"][:30]],
        **{k: v for k, v in names.items() if v},
        "code": code[start:end],
    }
    if end < len(code):
        out["truncated"] = f"{len(code) - end} more characters; call again with offset={end}"
    if not f.get("c"):
        out["not_evidence"] = "there is no decompiled code for this function"
    elif (start and code[start - 1] != "\n") or (end < len(code) and code[end - 1] != "\n"):
        out["not_evidence"] = "this part is cut inside a line"
    return out


def t_strings(a: dict, emit) -> dict:
    d = load(a)
    needle = str(a.get("contains", "")).lower()
    limit, offset = _int(a, "limit", 60, 1, 200), _int(a, "offset", 0, 0, 10**6)
    hits = [s for s in d.strings if needle in s["value"].lower()]
    return {
        "total": len(hits),
        "offset": offset,
        "strings": [
            {
                "addr": hex_addr(s["addr"]),
                "value": s["value"],
                "used_by": [hex_addr(x) for x in d.data_refs.get(s["addr"], [])[:8]],
            }
            for s in hits[offset : offset + limit]
        ],
    }


def t_xrefs(a: dict, emit) -> dict:
    d = load(a)
    addr = _addr(a.get("addr"))
    out = {"addr": hex_addr(addr), "referenced_by_functions": [hex_addr(x) for x in d.data_refs.get(addr, [])[:50]]}
    if addr in d.funcs:
        out["called_by"] = [hex_addr(x) for x in d.funcs[addr]["callers"][:50]]
    return out


def _dump_lines(addr: int, data: bytes) -> list[str]:
    lines = []
    for i in range(0, len(data), 16):
        row = data[i : i + 16]
        text = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        lines.append(f"{addr + i:08x}  {row.hex(' '):<47}  |{text}|")
    return lines


def t_read_bytes(a: dict, emit) -> dict:
    d = load(a)
    addr = _addr(a.get("addr"))
    data = d.read(addr, _int(a, "length", 64, 1, 256))
    return {
        "addr": hex_addr(addr),
        "length": len(data),
        "hexdump": _dump_lines(addr, data),
        "strings": d.whole_strings(addr, len(data)),
    }


def t_try_decode(a: dict, emit) -> dict:
    d = load(a)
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
    parts = (
        d.whole_strings(addr, len(data), key[0])
        if one
        else [p.decode() for p in dec.split(b"\x00") if len(p) >= 2 and all(32 <= c < 127 for c in p)]
    )
    out = {
        "addr": hex_addr(addr),
        "key": key.hex(),
        "key_confirmed": one and d.config.get("key") == f"0x{key[0]:02x}",
        "printable_ratio": round(printable, 2),
        "decoded_strings": parts[:60],
        "hexdump": _dump_lines(addr, dec)[:12],
    }
    if out["key_confirmed"] and not all(
        any(abs(x - e) <= mirai.TABLE_MARGIN for e in d.table) for x in (addr, addr + len(data) - 1)
    ):
        out["not_evidence"] = "these bytes are not near the table extract_config found"
    if one and 32 <= key[0] < 127:
        out["note"] = (
            f"the key is the character {chr(key[0])!r}, which is stored as a zero byte, and a stored "
            f"zero ends a string here: a string that contains that character is shown in pieces"
        )
    return out


def t_extract_config(a: dict, emit) -> dict:
    return load(a).config


def t_check_rule(a: dict, emit) -> dict:
    d = load(a)
    return rules.check(str(a.get("rule", "")), d.dir / "sample.dat")


def t_network_indicators(a: dict, emit) -> dict:
    return indicators.find(load(a))


def t_search_code(a: dict, emit) -> dict:
    d = load(a)
    needle = str(a.get("contains", "")).lower()
    if len(needle) < 2:
        raise ToolError("contains must be at least 2 characters")
    hits = []
    for f in d.funcs.values():
        for line in (f.get("c") or "").splitlines():
            if needle in line.lower():
                hits.append({"function": hex_addr(f["addr"]), "line": clip(line.strip(), 200)})
                if len(hits) >= 50:
                    return {"matches": hits, "truncated": True}
    return {"matches": hits}


def _cells(mem: bytes, count: int) -> str:
    """A coarse picture of a memory image. Each cell is four hex digits: how much of that slice
    (0-15) is zero bytes, printable ASCII, other values below 0x80, and values >= 0x80."""
    size = max(-(-len(mem) // count), 1)
    cells = []
    for i in range(0, len(mem), size):
        chunk = mem[i : i + size]
        zero = chunk.count(0)
        text = sum(32 <= c < 127 for c in chunk)
        high = sum(c >= 0x80 for c in chunk)
        counts = (zero, text, len(chunk) - zero - text - high, high)
        cells.append("".join(f"{min(15, round(15 * v / len(chunk))):x}" for v in counts))
    return "".join(cells)


THUMB_CELLS = 72  # the small fingerprint shown next to each sample in the viewer


def t_bytemap(a: dict, emit) -> dict:
    d = load(a)
    return {
        "total": len(d.mem),
        "cells": _cells(d.mem, _int(a, "cells", 960, 64, 2048)),
        "blocks": [
            {"name": b["name"], "start": b["start"], "size": b["size"], "off": b["off"], "x": b["x"]} for b in d.blocks
        ],
    }


def t_inventory(a: dict, emit) -> dict:
    """What is already known about the samples that have been through intake."""
    out = []
    for path in sorted(storage.CACHE.glob("*/meta.json")):
        m = meta_of(path.parent)
        if m is None:  # cut short; it does not hide the other samples
            continue
        mem = path.parent / "mem.dat"
        if "thumb" not in m and mem.exists():  # samples analysed before fingerprints existed
            m["thumb"] = _cells(unseal(mem.read_bytes()), THUMB_CELLS)
            store(path, json.dumps(m).encode())
        out.append(
            {k: m.get(k) for k in ("name", "sha256", "machine", "bits", "endian", "packer", "size", "thumb")}
            | {"analysed": (path.parent / "dump.json").exists()}
        )
    return {"samples": out}


def t_known_functions(a: dict, emit) -> dict:
    d = load(a)

    def known(v) -> bool:
        try:
            return _addr(v) in d.funcs
        except ToolError:
            return False

    return {str(v): known(v) for v in a.get("addrs") or []}


TOOLS = {
    f.__name__[2:]: f
    for f in (
        t_ingest,
        t_analyze,
        t_sample_info,
        t_list_functions,
        t_decompile,
        t_strings,
        t_xrefs,
        t_read_bytes,
        t_try_decode,
        t_extract_config,
        t_network_indicators,
        t_search_code,
        t_check_rule,
        t_bytemap,
        t_inventory,
        t_isolation,
        t_known_functions,
    )
}

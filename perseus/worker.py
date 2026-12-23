"""Worker: the only process that touches sample bytes. No network. JSON lines over a Unix socket.

Request : {"tool": name, "args": {...}}
Response: zero or more {"progress": text} lines, then
          {"ok": true, "result": ...}  or  {"ok": false, "error": text}

Every tool is read-only with respect to the sample: nothing here executes it.
"""
from __future__ import annotations

import bisect
import glob
import hashlib
import ipaddress
import json
import os
import re
import shutil
import signal
import socketserver
import subprocess
import time
from collections import Counter
from pathlib import Path

from . import intake, mirai

SOCK = "/ipc/worker.sock"
INBOX, CACHE, WORK = Path("/inbox"), Path("/cache"), Path("/work")
GHIDRA = "/usr/share/ghidra/support/analyzeHeadless"
GHIDRA_TIMEOUT_S = 1500
MAX_CODE = 6000      # characters of decompiled C per call; small on purpose, the model's context is limited
_SHA = re.compile(r"[0-9a-f]{64}")
_CALL = re.compile(r"\b(FUN_[0-9a-fA-F]+)\s*\(")
_IPV4_TEXT = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URLISH = re.compile(r"https?://|\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|ru|cn|cc|su|io|me|pw|tk|ws|biz|club|online|site|live)\b", re.I)
# A whole statement that stores one 32-bit constant, e.g. "local_20 = 0x8080808;"
_ASSIGN_HEX32 = re.compile(r"^[^\n=]*(=)\s*(-?)0x([0-9a-fA-F]{7,8});\s*$", re.M)
_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222", "208.67.220.220"}
# Compiler magic numbers (division by constants, PRNG multipliers) that happen to look like addresses.
_NOT_ADDRESSES = {0x66666667, 0x67666666, 0xCCCCCCCD, 0xCDCCCCCC, 0xAAAAAAAB, 0xABAAAAAA, 0x55555556,
                  0x92492493, 0x51EB851F, 0x10624DD3, 0x38E38E39, 0x41C64E6D, 0x6D4EC641}


class ToolError(Exception):
    """Bad request or expected failure; the message goes back to the caller as-is."""


# Samples are kept XOR-masked in /cache, so no runnable malware sits on disk. The clear copy exists
# only in /work, which is mounted noexec, for as long as Ghidra needs it.
_MASK = bytes(i ^ 0x5A for i in range(256))


def _mask(data: bytes) -> bytes:
    return data.translate(_MASK)     # XOR is its own inverse: the same call masks and unmasks


_iso_cache: tuple[float, list[dict]] = (0.0, [])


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
            open("/usr/.perseus-probe", "w").close()
            os.unlink("/usr/.perseus-probe")
            return True
        except OSError:
            return False

    def elf_at_rest() -> bool:
        for p in CACHE.glob("*/*"):
            if p.is_file() and not p.is_symlink():
                with open(p, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        return True
        return False

    checks = [
        ("no_network", sorted(os.listdir("/sys/class/net")) == ["lo"]),
        ("not_root", os.getuid() != 0),
        ("no_capabilities", re.search(r"CapEff:\s*0+\s", status) is not None),
        ("no_new_privileges", re.search(r"NoNewPrivs:\s*1", status) is not None),
        ("readonly_root", not root_writable()),
        ("work_noexec", "noexec" in mounts.get("/work", [])),
        ("nothing_runnable_at_rest", not elf_at_rest()),
    ]
    _iso_cache = (time.time(), [{"check": name, "ok": bool(ok)} for name, ok in checks])
    return _iso_cache[1]


def _require_isolation() -> None:
    failed = [c["check"] for c in isolation() if not c["ok"]]
    if failed:
        raise ToolError("refusing to handle samples, isolation check failed: " + ", ".join(failed))


def _hex(n: int) -> str:
    return f"0x{n:x}"


def _addr(v) -> int:
    """An address as hex, or as the decompiler's name for what is there (FUN_00401276, DAT_0044f550)."""
    try:
        return int(re.sub(r"^(?:[A-Za-z]+_)+", "", v.strip()), 16) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        raise ToolError(f"bad address: {v!r} (use hex like 0x8048f00)") from None


def _int(args: dict, name: str, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(args.get(name, default))))
    except (TypeError, ValueError):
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
        self.mem = _mask((d / "mem.dat").read_bytes())
        self.funcs = {f["addr"]: f for f in j["functions"]}
        self.starts = sorted(self.funcs)
        self.strings = j["strings"]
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
            p = subprocess.run(["7z", "x", "-y", "-pinfected", f"-o{ex}", str(src)],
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
        out = CACHE / sha
        if (out / "meta.json").exists():
            return json.loads((out / "meta.json").read_text(encoding="utf-8"))

        emit({"code": "identify"})
        res = intake.unpack(raw, tmp)
        out.mkdir(exist_ok=True)
        (out / "sample.dat").write_bytes(_mask(res["path"].read_bytes()))
        os.chmod(out / "sample.dat", 0o400)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)      # the clear copy never outlives the call
    elf = res["elf"]
    meta = {"sha256": sha, "name": name, "size": res["size"], "unpacked_size": res["unpacked_size"],
            "packer": res["packer"], "entropy": res["entropy"],
            "machine": elf["machine"], "bits": elf["bits"], "endian": elf["endian"],
            "elf_type": elf["type"], "static": elf["static"], "section_headers": elf["section_headers"]}
    (out / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    return meta


def t_analyze(a: dict, emit) -> dict:
    _require_isolation()
    sha = _sha(a)
    d = CACHE / sha
    if not (d / "meta.json").exists():
        raise ToolError("ingest the sample first")
    cached = (d / "dump.json").exists()
    t0 = time.time()
    if not cached:
        proj, outd, clear = WORK / "proj", WORK / "dump", WORK / "clear"
        for p in (proj, outd, clear):
            shutil.rmtree(p, ignore_errors=True)
            p.mkdir(parents=True)
        (WORK / "home").mkdir(exist_ok=True)
        log_path = WORK / "ghidra.log"
        try:
            (clear / "sample.elf").write_bytes(_mask((d / "sample.dat").read_bytes()))   # noexec tmpfs only
            cmd = [GHIDRA, str(proj), "perseus", "-import", str(clear / "sample.elf"),
                   "-scriptPath", "/app/ghidra_scripts", "-postScript", "DumpProgram.java", str(outd),
                   "-deleteProject", "-analysisTimeoutPerFile", "900"]
            with open(log_path, "w") as log:
                # analyzeHeadless is a script that starts Java as a child. In its own process group,
                # a timeout can stop both; killing the script alone leaves the JVM running.
                p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                while p.poll() is None:
                    time.sleep(3)
                    emit({"code": "ghidra", "seconds": int(time.time() - t0)})
                    if time.time() - t0 > GHIDRA_TIMEOUT_S:
                        os.killpg(p.pid, signal.SIGKILL)
                        p.wait()
                        raise ToolError("Ghidra timed out")
            if not (outd / "dump.json").exists():
                tail = log_path.read_text(errors="replace")[-1500:]
                raise ToolError(f"Ghidra could not analyse the sample:\n{tail}")
            (d / "mem.dat").write_bytes(_mask((outd / "mem.bin").read_bytes()))
            shutil.move(str(outd / "dump.json"), str(d / "dump.json"))
        finally:                                    # the clear copy and Ghidra's project, however it ended
            for p in (clear, proj, outd):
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
    offset = _int(a, "offset", 0, 0, 10**7)
    part = code[offset:offset + MAX_CODE]
    out = {"function": _hex(f["addr"]), "size": f["size"],
           "callers": [_hex(x) for x in f["callers"][:20]],
           "callees": [_hex(x) for x in f["callees"][:30]], "code": part}
    if offset + MAX_CODE < len(code):
        out["truncated"] = f"{len(code) - offset - MAX_CODE} more characters; call again with offset={offset + MAX_CODE}"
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
    return {"addr": _hex(addr), "length": len(data), "hexdump": _dump_lines(addr, data)}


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
    parts = [p.decode() for p in dec.split(b"\x00") if len(p) >= 2 and all(32 <= c < 127 for c in p)]
    return {"addr": _hex(addr), "key": key.hex(), "printable_ratio": round(printable, 2),
            "decoded_strings": parts[:60], "hexdump": _dump_lines(addr, dec)[:12]}


def t_extract_config(a: dict, emit) -> dict:
    d = _dump(a)
    res = mirai.extract(d.block_bytes(), sorted(d.data_refs))
    if res.get("found"):
        # Structure check from the disassembler: one function fills the table (table_init) and one
        # registers the credentials. Strings nobody like that references are most likely chance.
        def users(group: str) -> Counter:
            return Counter(f for e in res[group] for f in set(d.data_refs.get(e["addr"], [])))

        table_fn = [f for f, n in users("entries").most_common(1) if n >= 4]
        if table_fn:
            res["table_init_function"] = _hex(table_fn[0])
        cred_fns = {f for f, n in users("other_decoded_strings").items() if n >= 4}
        if cred_fns:
            res["credential_functions"] = [_hex(f) for f in sorted(cred_fns)]
            res["credential_strings"] = [e for e in res["other_decoded_strings"]
                                         if cred_fns & set(d.data_refs.get(e["addr"], []))]
            res["other_decoded_strings"] = [e for e in res["other_decoded_strings"]
                                            if e not in res["credential_strings"]][:25]
    for group in ("entries", "other_decoded_strings", "credential_strings"):
        for e in res.get(group, []):
            e["addr"] = _hex(e["addr"])
    return res


def t_check_rule(a: dict, emit) -> dict:
    import yara  # only the worker image has it

    d = _dump(a)
    try:
        rules = yara.compile(source=str(a.get("rule", "")), includes=False)
    except yara.Error as e:
        return {"compiles": False, "error": str(e)[:400]}
    hit = bool(rules.match(data=_mask((d.dir / "sample.dat").read_bytes()), timeout=30))
    clean = [p for p in sorted(glob.glob("/usr/bin/*"))[:400] if os.path.isfile(p)]
    false_pos = []
    for p in clean:
        try:
            if rules.match(filepath=p, timeout=10):
                false_pos.append(p)
        except yara.Error:
            pass
    return {"compiles": True, "matches_sample": hit,
            "clean_files_checked": len(clean), "false_positives": false_pos[:10]}


def _public_ipv4(n: int) -> bool:
    ip = ipaddress.IPv4Address(n)
    return (1 <= n >> 24 <= 223 and n & 0xFFFFFF not in (0, 0xFFFFFF) and n not in _NOT_ADDRESSES
            and not (ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local))


def t_network_indicators(a: dict, emit) -> dict:
    """Addresses that are not in the encrypted table: plaintext strings, and IPv4 addresses a fork
    hard-codes as a 32-bit constant (INET_ADDR). Every item really is in the binary; which one is
    the C2, and which is a decoy, is for the model to work out from the code."""
    d = _dump(a)
    plaintext = [{"addr": _hex(s["addr"]), "value": s["value"][:200],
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
                        "function": _hex(f["addr"]), "line": m.group(0).strip()[:160]}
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
                hits.append({"function": _hex(f["addr"]), "line": line.strip()[:200]})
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
        m = json.loads(path.read_text(encoding="utf-8"))
        mem = path.parent / "mem.dat"
        if "thumb" not in m and mem.exists():        # samples analysed before fingerprints existed
            m["thumb"] = _cells(_mask(mem.read_bytes()), THUMB_CELLS)
            path.write_text(json.dumps(m), encoding="utf-8")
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


def main() -> None:
    (WORK / "home").mkdir(parents=True, exist_ok=True)
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    os.umask(0o077)
    with socketserver.UnixStreamServer(SOCK, Handler) as srv:
        print("worker ready on", SOCK, flush=True)
        srv.serve_forever()


if __name__ == "__main__":
    main()

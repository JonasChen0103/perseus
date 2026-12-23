"""Deterministic baseline: find a single-byte-XOR Mirai config table by brute force.

Works on the raw memory image, so it does not depend on the decompiler or the CPU architecture.

ponytail: single-byte XOR only. That covers stock Mirai (0xDEADBEEF folds to 0x22) and most forks,
which just change the key. Variants with multi-byte keys, RC4 or ChaCha20 are reported as "not found"
and left to the model (try_decode). Add ciphers here when the eval table shows they matter.
"""
from __future__ import annotations

import bisect
import re

# Strings stock Mirai and its forks keep in the encrypted table.
MARKERS = [b"/proc/", b"/exe", b"/fd", b"/maps", b"/cmdline", b"/status", b"/dev/watchdog",
           b"/dev/misc/watchdog", b"TSource Engine Query", b"/bin/busybox", b"enable", b"system",
           b"shell", b"ncorrect", b"applet not found", b"REPORT %s:%s", b"MIRAI", b"/dev/null",
           b"listening tun0", b"/etc/resolv.conf", b"nameserver", b"User-Agent:", b"Mozilla/",
           b"Connection: keep-alive", b"Content-Type:", b"assword", b"busybox", b"GET /", b"POST /"]
MIN_MARKERS = 4
TABLE_MARGIN = 2048     # bytes around the known strings that still count as the table
STRING_AREA = 8192      # bytes: credentials live in the same string area as the table
MAX_CANDIDATES = 20000  # per memory block. A real image yields tens; one built to yield millions would exhaust memory

_DOMAIN = re.compile(rb"(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}")
_IPV4 = re.compile(rb"(?:\d{1,3}\.){3}\d{1,3}")
_WORDISH = re.compile(rb"[A-Za-z0-9_.@!#$%&*+=/:\- ]{4,40}")


def _xor_table(key: int) -> bytes:
    return bytes(i ^ key for i in range(256))


def best_key(mem: bytes) -> tuple[int, list[str]]:
    """The single-byte key whose decoding reveals the most known Mirai strings."""
    best: tuple[int, list[bytes]] = (0, [])
    for key in range(256):
        dec = mem.translate(_xor_table(key))
        hits = [m for m in MARKERS if m in dec]
        if len(hits) > len(best[1]):
            best = (key, hits)
    return best[0], [m.decode() for m in best[1]]


def _net(text: bytes) -> str | None:
    if _IPV4.fullmatch(text):
        return "ipv4"
    return "domain" if _DOMAIN.fullmatch(text) else None


def _table_entries(start: int, data: bytes, dec: bytes, key: int, refs: list[int]) -> list[dict]:
    """Table entries are stored with their terminator encrypted, so each one ends with the key byte
    followed by the literal's own zero. Scanning is done on the decoded bytes: a plaintext byte equal
    to the key is stored as zero and must not be mistaken for the end of a string."""
    out = []
    term = bytes([key, 0])
    p = data.find(term, 1)
    while p >= 0 and len(out) < MAX_CANDIDATES:
        s = p
        while s > 0 and 32 <= dec[s - 1] < 127:
            s -= 1                      # printable run in front of the terminator
        # The run can start too early: separators decode to the key byte, and stray bytes may sit in
        # front. Code points at the real start; failing that, take what follows the last stored zero.
        i = bisect.bisect_left(refs, start + p) - 1
        if i >= 0 and refs[i] >= start + s:
            b = refs[i] - start
        else:
            b = (data.rfind(b"\x00", s, p) + 1) or s
            if not _net(dec[b:p]):
                for j in range(1, min(4, p - b - 3)):      # 1-3 stray bytes in front of an address
                    if _net(dec[b + j:p]):
                        b += j
                        break
        if b < p:
            text = dec[b:p]
            entry = {"addr": start + b, "text": text.decode(),
                     "kind": _net(text) or ("path" if text.startswith(b"/") else "text")}
            if entry["kind"] in ("domain", "ipv4"):
                # The port, if any, is the next literal: exactly two bytes, network byte order.
                for q in range(p + 2, min(p + 6, len(data) - 2)):
                    if data[q]:
                        if data[q + 1] and not data[q + 2]:
                            entry["port"] = int.from_bytes(dec[q:q + 2], "big")
                        break
            out.append(entry)
        p = data.find(term, p + 1)
    return out


def extract(blocks: list[tuple[int, bytes]], refs: list[int] | None = None) -> dict:
    """blocks: (start address, bytes) of the loaded memory image.
    refs: sorted data addresses that code references (from the disassembler), if known."""
    refs = refs or []
    key, hits = best_key(b"\x00".join(data for _, data in blocks))
    if len(hits) < MIN_MARKERS:
        return {"found": False,
                "reason": f"no single-byte XOR key reveals Mirai strings "
                          f"(best candidate 0x{key:02x} matched only {len(hits)} markers)"}
    if key == 0:
        return {"found": False, "plaintext": True, "markers": hits,
                "reason": "Mirai-style strings are present but not encrypted; use the strings tool"}

    table = _xor_table(key)
    entries: list[dict] = []
    others: list[dict] = []
    for start, data in blocks:
        entries += _table_entries(start, data, data.translate(table), key, refs)
        # Credentials are stored without an encrypted terminator and read with strlen, so for them
        # a stored zero really is the end.
        pos = 0
        for chunk in data.split(b"\x00"):
            if len(chunk) >= 4 and chunk[-1] != key:
                dec = chunk.translate(table)
                if _WORDISH.fullmatch(dec) and sum(c.isalnum() for c in dec.decode()) >= 3:
                    others.append({"addr": start + pos, "text": dec.decode()})
            pos += len(chunk) + 1

    # Code and unrelated data decode to "entries" by chance. The real table is one contiguous string
    # area, located by the entries that hold known Mirai strings; everything outside it is dropped.
    anchors = [e["addr"] for e in entries if any(m.decode() in e["text"] for m in MARKERS)]
    lo, hi = (min(anchors) - TABLE_MARGIN, max(anchors) + TABLE_MARGIN) if anchors else (0, -1)
    kept = [e for e in entries if lo <= e["addr"] <= hi]
    others = [o for o in others if lo - STRING_AREA <= o["addr"] <= hi + STRING_AREA]

    res = {"found": True, "algorithm": "single-byte XOR", "key": f"0x{key:02x}",
           "markers": hits, "entries": kept[:250], "other_decoded_strings": others[:150]}
    if 32 <= key < 127:
        res["note"] = (f"the key is the character {chr(key)!r}, which is stored as a zero byte; an entry "
                       f"that contains it may be cut short where no code reference marks its start")
    return res


def demo() -> None:
    key = 0x54                                                   # the letter T, as in some real forks
    enc = lambda s: bytes(c ^ key for c in s)  # noqa: E731
    strings = (b"/proc/", b"/exe", b"sh", b"TSource Engine Query", b"GET /index", b"shell", b"enable")
    table = (enc(b"P:") + enc(b"cnc.example.test\0") + b"\0" + enc((23).to_bytes(2, "big")) + b"\0"
             + b"\0".join(enc(s + b"\0") for s in strings)
             + b"\0\xd5\xd5" + enc(b"/dev/watchdog\0")               # unprintable bytes run into it
             + b"\0" + enc(b"guest") + b"\0" + enc(b"listening tun0\0")   # a credential right before
             + b"\0" + enc(b"root") + b"\0" + enc(b"xc3511") + b"\0")
    noise = bytes([0x11, 0x7C, key, 0x00] * 4) + bytes(range(1, 200))   # chance "entries", far away

    res = extract([(0x1000, noise), (0x80000, table)])
    assert res["found"] and res["key"] == "0x54" and "note" in res, res
    first = res["entries"][0]
    assert (first["addr"], first["text"], first["kind"], first.get("port")) == \
        (0x80002, "cnc.example.test", "domain", 23), first
    texts = [e["text"] for e in res["entries"]]
    assert all(e["addr"] >= 0x80000 for e in res["entries"]), res["entries"]
    assert {"sh", "/dev/watchdog", "listening tun0", "shell"} <= set(texts), texts
    assert "Source Engine Query" in texts, texts                # no reference: the leading T is lost
    assert {"guest", "root", "xc3511"} <= {o["text"] for o in res["other_decoded_strings"]}, res

    # With the disassembler's references every entry is exact, including the ones containing T.
    refs, pos = [0x80002], 0x80000 + 2 + len(b"cnc.example.test") + 2 + 3
    for s in strings:
        refs.append(pos)
        pos += len(s) + 2
    texts = [e["text"] for e in extract([(0x80000, table)], refs)["entries"]]
    assert {"TSource Engine Query", "GET /index", "cnc.example.test"} <= set(texts), texts

    assert not extract([(0, bytes(range(256)) * 8)])["found"]

    # an image made of nothing but terminators does not grow the candidate list without limit
    flood = (enc(b"A") + bytes([key, 0])) * (MAX_CANDIDATES + 50)
    assert len(_table_entries(0, flood, flood.translate(_xor_table(key)), key, [])) == MAX_CANDIDATES
    print("mirai ok")


if __name__ == "__main__":
    demo()

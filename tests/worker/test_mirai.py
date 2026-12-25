"""The deterministic extractor, on a made-up table."""

from perseus.worker.mirai import MAX_CANDIDATES, _table_entries, _xor_table, extract

KEY = 0x54  # the letter T, as in some real forks


def enc(s: bytes) -> bytes:
    return bytes(c ^ KEY for c in s)


STRINGS = (b"/proc/", b"/exe", b"sh", b"TSource Engine Query", b"GET /index", b"shell", b"enable")
TABLE = (
    enc(b"P:")
    + enc(b"cnc.example.test\0")
    + b"\0"
    + enc((23).to_bytes(2, "big"))
    + b"\0"
    + b"\0".join(enc(s + b"\0") for s in STRINGS)
    + b"\0\xd5\xd5"  # unprintable bytes run into it
    + enc(b"/dev/watchdog\0")
    + b"\0"
    + enc(b"guest")  # a credential right before
    + b"\0"
    + enc(b"listening tun0\0")
    + b"\0"
    + enc(b"root")
    + b"\0"
    + enc(b"xc3511")
    + b"\0"
)
NOISE = bytes([0x11, 0x7C, KEY, 0x00] * 4) + bytes(range(1, 200))  # chance "entries", far away


def test_table_is_found_and_chance_entries_far_from_it_are_dropped():
    res = extract([(0x1000, NOISE), (0x80000, TABLE)])
    assert res["found"] and res["key"] == "0x54" and "note" in res, res
    first = res["entries"][0]
    assert (first["addr"], first["text"], first["kind"], first.get("port")) == (
        0x80002,
        "cnc.example.test",
        "domain",
        23,
    ), first
    texts = [e["text"] for e in res["entries"]]
    assert all(e["addr"] >= 0x80000 for e in res["entries"]), res["entries"]
    assert {"sh", "/dev/watchdog", "listening tun0", "shell"} <= set(texts), texts
    assert "Source Engine Query" in texts, texts  # no reference: the leading T is lost
    assert {"guest", "root", "xc3511"} <= {o["text"] for o in res["other_decoded_strings"]}, res


def test_with_code_references_every_entry_is_exact():
    """Including the ones that contain the key's own character, T."""
    refs, pos = [0x80002], 0x80000 + 2 + len(b"cnc.example.test") + 2 + 3
    for s in STRINGS:
        refs.append(pos)
        pos += len(s) + 2
    texts = [e["text"] for e in extract([(0x80000, TABLE)], refs)["entries"]]
    assert {"TSource Engine Query", "GET /index", "cnc.example.test"} <= set(texts), texts


def test_port_standing_on_its_own_is_an_entry_if_code_refers_to_it():
    """A fork that keeps the C2's address elsewhere still keeps its port in the table."""
    lone = enc((9931).to_bytes(2, "big")) + b"\0\0" + enc((42421).to_bytes(2, "big")) + b"\0\0"
    image, port_of_cnc = lone + TABLE, 0x80000 + len(lone) + 2 + len(b"cnc.example.test") + 2
    ports = lambda refs: [  # noqa: E731
        (e["addr"], e["port"]) for e in extract([(0x80000, image)], refs)["entries"] if e["kind"] == "port"
    ]
    assert ports([0x80000, 0x80004]) == [(0x80000, 9931), (0x80004, 42421)]
    assert ports([0x80004]) == [(0x80004, 42421)]  # two bytes nobody refers to may be anything
    assert ports([]) == []
    # the port that belongs to the address in front of it is that entry's, and is not listed twice
    assert ports([port_of_cnc]) == []
    texts = [e["text"] for e in extract([(0x80000, image)], [0x80000, 0x80004])["entries"]]
    assert "cnc.example.test" in texts and "sh" in texts, texts  # and the strings are found as before


def test_no_table_where_no_key_reveals_one():
    assert not extract([(0, bytes(range(256)) * 8)])["found"]


def test_image_of_nothing_but_terminators_does_not_grow_the_list_without_limit():
    flood = (enc(b"A") + bytes([KEY, 0])) * (MAX_CANDIDATES + 50)
    assert len(_table_entries(0, flood, flood.translate(_xor_table(KEY)), KEY, [])) == MAX_CANDIDATES

"""At rest: whatever the content, a stored file does not begin as an ELF file, and a file of the
cache is there whole or not at all."""

from perseus.worker.storage import MASK, SEALED, meta_of, seal, store, unseal

HOSTILE = bytes(c ^ 0x5A for c in b"\x7fELF") + bytes(60)  # its masked form starts with the ELF magic


def test_stored_file_starts_with_the_header():
    assert seal(HOSTILE).startswith(SEALED) and unseal(seal(HOSTILE)) == HOSTILE


def test_entry_from_before_the_header_still_loads():
    assert HOSTILE.translate(MASK)[:4] == b"\x7fELF" and unseal(HOSTILE.translate(MASK)) == HOSTILE


def test_file_is_written_under_another_name_and_moved(tmp_path):
    store(tmp_path / "meta.json", b"{}")
    store(tmp_path / "meta.json", b'{"sha256": "x"}')
    assert [p.name for p in tmp_path.iterdir()] == ["meta.json"] and meta_of(tmp_path) == {"sha256": "x"}


def test_note_that_is_not_one_counts_as_not_there(tmp_path):
    assert meta_of(tmp_path) is None
    for cut_short in ("", '{"sha256": "', "[]", "7"):
        (tmp_path / "meta.json").write_text(cut_short)
        assert meta_of(tmp_path) is None, cut_short

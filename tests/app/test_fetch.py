"""The downloader given replies it must refuse, and a download that was cut short. No request leaves this machine."""

import json
import os

import pytest

from perseus import fetch


@pytest.fixture(autouse=True)
def inbox(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "INBOX", tmp_path)
    return tmp_path


def replies(monkeypatch, body: bytes) -> None:
    monkeypatch.setattr(fetch, "_post", lambda fields: body)


@pytest.mark.parametrize(
    "body",
    [b"[1]", b'"x"', b"null", b"\xff", b"[" * 100000, json.dumps({"query_status": "x" * 100000}).encode()],
    ids=["a list", "a string", "null", "no text", "nested too deep", "a long status"],
)
@pytest.mark.parametrize("ask", [lambda: fetch.download("0" * 64), fetch.recent], ids=["download", "recent"])
def test_reply_that_is_not_what_was_asked_for_is_refused_in_few_words(monkeypatch, body, ask):
    replies(monkeypatch, body)
    with pytest.raises(fetch.FetchError) as refused:
        ask()
    assert len(str(refused.value)) < 400, len(str(refused.value))


ROWS = json.dumps(
    {
        "query_status": "ok",
        "data": [
            1,
            {"file_type": "elf"},
            {"file_type": "elf", "sha256_hash": 5},
            {"file_type": "elf", "sha256_hash": "| `x` |\n|", "first_seen": "2026"},  # no hash: it breaks a table
            {"file_type": "elf", "sha256_hash": "0" * 64, "first_seen": 5},  # a date is expected there
            {"file_type": "elf", "sha256_hash": "A" * 64},  # and may be missing
        ],
    }
).encode()


@pytest.mark.parametrize(
    "body, listed",
    [
        (b'{"query_status": "ok", "data": "x"}', []),
        (b'{"query_status": "ok"}', []),
        (ROWS, [("0" * 64, "5"), ("A" * 64, "")]),
    ],
    ids=["data is no list", "no data", "rows of every kind"],
)
def test_list_of_recent_samples_holds_only_rows_with_a_hash(monkeypatch, body, listed):
    replies(monkeypatch, body)
    assert [(s["sha256"], s["first_seen"]) for s in fetch.recent()] == listed


@pytest.mark.skipif(os.name == "nt", reason="Windows does not remove a read-only file")
def test_download_that_was_cut_short_is_started_over(monkeypatch, inbox):
    """It leaves <hash>.zip.part behind, read-only."""
    part = inbox / ("0" * 64 + ".zip.part")
    part.write_bytes(b"PK")
    part.chmod(0o444)
    replies(monkeypatch, b"PK\x03\x04 whole")
    assert (inbox / fetch.download("0" * 64)).read_bytes() == b"PK\x03\x04 whole" and not part.exists()

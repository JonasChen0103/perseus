"""Intake: what the archive in the inbox has to hold, what a cut-short intake leaves, and the limits."""

import hashlib
import json
import os
import shutil
import tarfile
import zipfile

import pytest

from perseus.worker import ToolError, intake, tools
from perseus.worker.storage import SEALED, unseal

worker = pytest.mark.worker  # 7-Zip, UPX and one of the benign fixtures


@pytest.fixture
def archive(folders, benign):
    """ok.zip in the inbox: a benign fixture in a zip, the way a sample arrives."""
    with zipfile.ZipFile(folders.inbox / "ok.zip", "w") as z:
        z.write(benign, "sample")
    return folders.inbox / "ok.zip"


def test_short_elf_header_does_not_send_the_repair_to_a_negative_offset():
    header = bytearray(97)
    header[:7] = b"\x7fELF\x01\x01\x01"
    intake.repair_upx(bytes(header), intake.elf_info(bytes(header)))


@worker
def test_asked_for_by_hash_the_archive_must_hold_that_sample(folders, benign, archive, quiet):
    with pytest.raises(ToolError):  # anything else is not kept
        tools.t_ingest({"name": "ok.zip", "sha256": "0" * 64}, quiet)
    assert not list(folders.cache.glob("*/sample.dat"))
    asked = hashlib.sha256(benign.read_bytes()).hexdigest().upper()
    meta = tools.t_ingest({"name": "ok.zip", "sha256": asked}, quiet)
    stored = (folders.cache / meta["sha256"] / "sample.dat").read_bytes()
    assert stored.startswith(SEALED) and len(unseal(stored)) == meta["unpacked_size"], meta


@worker
@pytest.mark.parametrize("left", [None, "", '{"sha256": "'], ids=["no note", "empty note", "note begun"])
def test_intake_that_was_cut_short_is_done_over_by_the_next_one(folders, made, archive, quiet, left):
    """Whatever it left: the sample stored, read-only, and nothing noted about it yet, or the note
    begun and not ended. Until then the sample is not listed, and the others still are."""
    meta = tools.t_ingest({"name": "ok.zip"}, quiet)
    note = folders.cache / meta["sha256"] / "meta.json"
    if left is None:
        note.unlink()
    else:
        note.write_text(left)
    assert [s["sha256"] for s in tools.t_inventory({}, quiet)["samples"]] == [None]  # the made-up one
    with pytest.raises(ToolError, match="ingest"):
        tools.t_analyze({"sha256": meta["sha256"]}, quiet)
    assert tools.t_ingest({"name": "ok.zip"}, quiet) == meta and json.loads(note.read_text()) == meta
    assert {s["sha256"] for s in tools.t_inventory({}, quiet)["samples"]} == {None, meta["sha256"]}


@worker
def test_archive_named_after_a_hash_is_held_to_its_name(folders, archive, quiet):
    """In whichever case the name is written and whatever hash comes with the request. Refused, it
    stays where it is."""
    right, wrong = tools.t_ingest({"name": "ok.zip"}, quiet)["sha256"], "A" * 64 + ".zip"
    shutil.copyfile(archive, folders.inbox / wrong)
    for request in ({}, {"sha256": right}):
        with pytest.raises(ToolError) as refused:
            tools.t_ingest({"name": wrong, **request}, quiet)
        assert f"rm -f /inbox/{wrong}" in str(refused.value) and (folders.inbox / wrong).exists(), refused.value
    os.rename(folders.inbox / wrong, folders.inbox / f"{right}.zip")
    assert tools.t_ingest({"name": f"{right}.zip"}, quiet)["sha256"] == right
    # named rightly and asked for under another hash: refused, with no advice to remove it
    with pytest.raises(ToolError) as refused:
        tools.t_ingest({"name": f"{right}.zip", "sha256": "0" * 64}, quiet)
    assert "asked for" in str(refused.value) and "rm -f" not in str(refused.value), refused.value


@worker
def test_tar_archive_named_zip_is_not_unpacked(folders, benign, quiet):
    """7-Zip must not fall back to other formats."""
    with tarfile.open(folders.inbox / "tar.zip", "w") as z:
        z.add(benign, "sample")
    with pytest.raises(ToolError):
        tools.t_ingest({"name": "tar.zip"}, quiet)


@worker
def test_unpacked_size_over_the_limit_is_refused(folders, benign, monkeypatch):
    monkeypatch.setattr(intake, "MAX_UNPACKED", 1000)
    with pytest.raises(intake.IntakeError):
        intake.unpack(benign, folders.inbox)

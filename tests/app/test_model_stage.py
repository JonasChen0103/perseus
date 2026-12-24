"""End to end: however the model stage ends, the run ends with what the deterministic extractor
found; and a download or a census by hash must not take one sample for another. Needs the worker."""

import json
from pathlib import Path

import pytest

from perseus import agent, census, events, fetch, llm, pipeline, web

from . import scripted

pytestmark = pytest.mark.e2e


@pytest.mark.parametrize(
    "chat, reason, calls",
    [
        (scripted.down, "error", 0),
        (scripted.broken, "error", 0),
        (scripted.garbled, "no_report", 5),
        (scripted.flood, "no_report", agent.MAX_CALLS),
    ],
    ids=["down", "broken", "garbled", "flood"],
)
def test_run_ends_with_what_the_extractor_found(analysed, runs, monkeypatch, chat, reason, calls):
    monkeypatch.setattr(llm, "chat", chat)
    seen: list[dict] = []
    run_id = f"{events.new_run_id()}-{chat.__name__}"
    status = pipeline.run(run_id, "inbox", analysed.name, echo=seen.append)
    ended = [e.get("reason") for e in seen if e["type"] == "stage" and e["status"] == "failed"]
    errors = [e["text"] for e in seen if e["type"] == "error"]
    assert status == "failed" and ended == [reason], (status, ended)
    assert [e["config"]["found"] for e in seen if e["type"] == "fallback"] == [True], errors
    assert len(errors) == (reason == "error") and not any("internal error" in e for e in errors), errors
    assert sum(e["type"] == "tool_call" for e in seen) == calls
    # an argument that is a list or an object is in the event as text, for the viewer to show as it is
    shown = [v for e in seen if e["type"] == "tool_call" for v in e["args"].values()]
    assert all(v is None or isinstance(v, (str, int, float)) for v in shown), shown
    assert ('{"toString": 1}' in shown) == (chat is scripted.garbled), shown
    # splitlines() breaks at more than "\n": the log must be one event to a line for such a reader too
    logged = (runs / run_id / "events.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["type"] for line in logged] == [e["type"] for e in seen]
    json.dumps(seen, allow_nan=False)  # ValueError if an event holds a number that JSON cannot


@pytest.mark.parametrize("its_own", [False, True], ids=["under another hash", "under its own hash"])
def test_archive_that_arrives_must_hold_the_sample_asked_for_by_hash(analysed, monkeypatch, its_own):
    """Whatever is asked for here, the fixture arrives: under another hash it is refused at intake,
    under its own it goes on."""
    monkeypatch.setattr(fetch, "download", lambda sha256: analysed.name)
    monkeypatch.setattr(llm, "chat", scripted.down)
    asked, seen = analysed.sha.upper() if its_own else "0" * 64, []
    pipeline.run(f"{events.new_run_id()}-download-{its_own}", "sha256", asked, echo=seen.append)
    errors = [e["text"] for e in seen if e["type"] == "error"]
    assert any(e["type"] == "sample" for e in seen) == its_own, (asked, errors)
    assert len(errors) == 1 and ("asked for" in errors[0]) != its_own and "internal error" not in errors[0], errors


def test_census_does_not_put_down_as_one_sample_what_it_found_in_another(analysed, monkeypatch):
    """It downloads by hash too."""
    sha = analysed.sha
    monkeypatch.setattr(fetch, "download", lambda sha256: analysed.name)
    monkeypatch.setattr(
        fetch, "recent", lambda signature, count: [{"sha256": h, "first_seen": ""} for h in ("0" * 64, sha)]
    )
    rows = Path(census.census("selftest", 2)).read_text(encoding="utf-8").splitlines()[-2:]
    assert "FAILED" in rows[0] and "FAILED" not in rows[1] and sha[:16] in rows[1], rows


def test_worker_reports_its_isolation_checks_to_the_start_page():
    assert web._isolation(), "the worker did not report its isolation checks"

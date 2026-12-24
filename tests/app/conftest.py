"""Fixtures for the app's tests. No test here reaches a model, and none writes into the real run
folder: both are replaced for every test."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from perseus import events

INBOX = Path("/inbox")
SAMPLES = ["fixture-x64", "fixture-arm", "fixture-arm-upx", "fixture-arm-upx-tampered", "fixture-mips-key54"]
CONFIG = {"model": "scripted", "host": "no model involved", "base_url": "", "api_key": ""}


def unreachable(*args, **kwargs):
    raise AssertionError("a test was about to call the model endpoint")


@pytest.fixture(autouse=True)
def runs(tmp_path, monkeypatch) -> Path:
    """Where the run logs of one test go, in place of the real folder of runs."""
    monkeypatch.setattr(events, "RUNS", tmp_path / "runs")
    events.RUNS.mkdir()
    return events.RUNS


@pytest.fixture(autouse=True)
def no_model(monkeypatch) -> None:
    """The model client fails when called, and its settings name no endpoint."""
    try:
        from perseus import llm
    except ImportError:  # without the openai package nothing can reach an endpoint anyway
        return
    monkeypatch.setattr(llm, "chat", unreachable)
    monkeypatch.setattr(llm, "config", lambda: dict(CONFIG))


@pytest.fixture
def strict_json():
    """json.loads that refuses NaN and Infinity: words Python writes and JSON does not have."""

    def bare_word(word: str):
        raise ValueError(f"{word} is not JSON")

    return lambda text: json.loads(text, parse_constant=bare_word)


@pytest.fixture
def odd_log(runs) -> str:
    """A run whose log holds what an event should never hold: numbers that JSON does not have, and
    half of a surrogate pair, which UTF-8 cannot hold. Logs like it exist from before such values
    were refused on the way in."""
    (runs / "nan").mkdir()
    (runs / "nan" / "events.jsonl").write_text(
        '{"type": "sample", "sha256": "%s", "size": 1e999}\n{"type": "report", "report": '
        '{"credential_strings": ["\\udcff"]}, "verification": {"checks": [{"kind": "credential", '
        '"value": "\\udcff", "ok": true, "at": "credential_strings/0"}]}, "t": -Infinity}\n' % ("0" * 64),
        encoding="utf-8",
    )
    return "nan"


@pytest.fixture(scope="session", params=SAMPLES)
def analysed(request, tmp_path_factory) -> SimpleNamespace:
    """One run of the real pipeline (intake, Ghidra, tools, verification, event log) on a benign
    fixture, with the scripted model of scripted.py. Made once for each fixture."""
    from perseus import llm, pipeline

    from . import scripted

    name = request.param
    if not (INBOX / name).is_file():
        pytest.skip(f"{name} is not in the inbox: build the fixtures first, see Quick start in the README")
    seen: list[dict] = []
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(events, "RUNS", tmp_path_factory.mktemp("runs"))
        patched.setattr(llm, "chat", scripted.chat)
        patched.setattr(llm, "config", lambda: dict(CONFIG))
        status = pipeline.run(events.new_run_id(), "inbox", name, echo=seen.append)
    errors = [e["text"] for e in seen if e["type"] == "error"]
    assert not errors, errors
    sample = next(e for e in seen if e["type"] == "sample")
    table = next(e for e in seen if e["type"] == "tool_result" and e["name"] == "extract_config")["text"]
    report = next(e for e in seen if e["type"] == "report")
    return SimpleNamespace(
        name=name,
        status=status,
        events=seen,
        sample=sample,
        sha=sample["sha256"],
        table=json.loads(table),
        c2=report["report"]["c2"][0]["address"],
    )

"""The viewer's backend, one request at a time and with no socket: what it refuses, what it serves,
and the logs it has to read without failing."""

import io
import os
import re
import sys

import pytest

from perseus import client, llm, web


class Wire:
    """One HTTP request for web.Handler, with no socket and no server."""

    def __init__(self, raw: bytes):
        self.incoming, self.sent = io.BytesIO(raw), io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        return self.incoming if "r" in mode else self.sent

    def sendall(self, data: bytes) -> None:
        self.sent.write(data)


def get(path: str, host: str = "127.0.0.1:8765", site: str = "") -> tuple[int, str, bytes]:
    """The status, the headers and the body that a GET is answered with."""
    headers = {"Host": host, **({"Sec-Fetch-Site": site} if site else {})}
    lines = [f"GET {path} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items()), "", ""]
    wire = Wire("\r\n".join(lines).encode())
    web.Handler(wire, ("127.0.0.1", 0), None)
    head, _, body = wire.sent.getvalue().partition(b"\r\n\r\n")
    return int(head.split()[1]), head.decode(), body


API = "/api/events?run=none"


def test_api_answers_its_own_page_and_clients_that_are_no_page():
    assert [get(API)[0], get(API, site="same-origin")[0], get(API, site="none")[0]] == [200, 200, 200]
    assert get(API, host="localhost:8765")[0] == 200


def test_api_refuses_a_page_of_another_site():
    assert [get(API, site="cross-site")[0], get(API, site="same-site")[0]] == [403, 403], "another site called the API"
    assert get("/", site="cross-site")[0] == 200, "a link from another site still opens the viewer"


@pytest.mark.parametrize(
    "host", ["evil.example", "127.0.0.1.evil.example", "127.0.0.1:8765@evil.example", "localhost:8765x", ""]
)
def test_request_with_a_foreign_host_header_is_refused(host):
    assert get(API, host=host)[0] == 403


def test_headers_do_not_name_python_and_carry_the_policy():
    head = get("/")[1]
    assert "Python" not in head and "base-uri 'none'" in head and "form-action 'none'" in head, head
    assert "default-src 'self'" in head and "unsafe-inline" not in head, head  # no inline script or style runs


def test_the_page_brings_no_inline_script_or_style():
    """The policy above would stop them, and the page would stay empty."""
    page = get("/")[2].decode("utf-8")
    inline = re.search(r"<style|<script(?![^>]*\bsrc=)|\sstyle=|\son[a-z]+=", page)
    assert not inline, f"inline script or style in the page: {inline.group(0)}"
    assert '<script type="module" src="/static/js/main.js">' in page


@pytest.mark.skipif(sys.platform != "linux", reason="a file name that is not UTF-8")
def test_file_name_that_is_not_utf8_does_not_cost_the_start_page_its_answer(tmp_path, monkeypatch):
    """A file name on Linux is any bytes."""
    monkeypatch.setattr(web, "INBOX", tmp_path)
    open(os.path.join(os.fsencode(tmp_path), b"\xff\xfe.zip"), "wb").close()
    assert get("/api/state")[0] == 200


def test_isolation_checks_shown_are_the_last_answer_while_busy_and_none_once_they_fail(monkeypatch):
    """No answer at all is not the same as passing."""

    def unanswered(cause):
        def call(*args, **kwargs):
            raise client.WorkerError("no answer") from cause

        return call

    monkeypatch.setattr(client, "call", lambda *args, **kwargs: {"checks": [{"check": "no_network", "ok": True}]})
    shown = web._isolation()
    assert shown, "the worker's isolation checks were not taken"
    for busy in (TimeoutError(), BlockingIOError()):  # no answer in time, no place in its queue
        monkeypatch.setattr(client, "call", unanswered(busy))
        assert web._isolation() == shown, busy
    monkeypatch.setattr(client, "call", unanswered(None))
    assert web._isolation() is None, "a failed isolation check still shows the earlier result"


def test_nothing_but_the_viewers_files_is_served():
    code, _, body = get("/static/logo.png")  # the tab icon
    assert code == 200 and body.startswith(b"\x89PNG")
    assert get("/static/../web.py")[0] == get("/static/index.html")[0] == 404


@pytest.mark.parametrize("path", ["/api/events?run=nan", "/api/stix?run=nan"])
def test_number_json_cannot_hold_is_sent_as_null_and_half_a_surrogate_pair_as_a_question_mark(
    odd_log, strict_json, path
):
    code, _, body = get(path)
    assert code == 200 and b"?" in body and strict_json(body), path


def test_log_from_before_line_breaks_were_escaped_still_loads_whole(runs):
    """A write that was cut short costs its own line and no more, also when it ends inside a character."""
    (runs / "old").mkdir()
    whole = '{"type": "say", "text": "a\u2028b\u2029c\x85d"}\n{"type": "done", "status": "failed"}\n'
    (runs / "old" / "events.jsonl").write_bytes((whole + '{"type": "say", "text": "\u5b57').encode()[:-1])
    assert [e["type"] for e in web._events("old")] == ["say", "done"], "the log was cut inside an event"


@pytest.mark.parametrize("junk", ["123", "[" * 100000], ids=["a number", "nested too deep"])
def test_line_that_is_no_event_ends_the_log(runs, junk):
    (runs / "old").mkdir()
    (runs / "old" / "events.jsonl").write_text('{"type": "meta"}\n%s\n{"type": "done"}\n' % junk)
    assert [e["type"] for e in web._events("old")] == ["meta"]


def test_log_that_somebody_edited_can_lack_any_field_of_an_event(runs):
    """The list of runs still loads with it in, and a report that is not one gives no export."""
    (runs / "old").mkdir()
    edited = '{"i": 0}\n{"type": "sample"}\n{"type": "report"}\n{"type": "done"}\n'
    (runs / "old" / "events.jsonl").write_text(edited)
    assert [(r["status"], r["steps"], r["seconds"]) for r in web._runs() if r["id"] == "old"] == [("failed", 0, 0)]
    assert get("/api/stix?run=old")[0] == 404


def test_viewer_shows_the_label_for_the_configured_model_and_the_log_keeps_its_name(runs, monkeypatch, tmp_path):
    for run, model in (("now", "scripted"), ("before", "another")):  # "scripted": the model of conftest's CONFIG
        (runs / run).mkdir()
        (runs / run / "events.jsonl").write_text('{"type": "meta", "model": "%s"}\n' % model)
    monkeypatch.setattr(web, "INBOX", tmp_path)
    monkeypatch.setattr(client, "call", lambda tool, **kw: {"samples": [], "checks": []})
    monkeypatch.setenv("PERSEUS_MODEL", "scripted")

    def shown() -> tuple:
        state = web._state()
        return state["model"], {r["id"]: r["model"] for r in state["runs"]}, web._events("now")[0]["model"]

    monkeypatch.setenv("PERSEUS_MODEL_LABEL", " ")  # blank is not set
    assert shown() == ("scripted", {"now": "scripted", "before": "another"}, "scripted")
    monkeypatch.setenv("PERSEUS_MODEL_LABEL", "\u6211\u7684\u6a21\u578b v1")
    label = "\u6211\u7684\u6a21\u578b v1"
    assert shown() == (label, {"now": label, "before": "another"}, label)
    assert "scripted" in (runs / "now" / "events.jsonl").read_text()


def test_viewer_shows_the_label_for_the_configured_endpoint_and_the_log_keeps_its_host(runs, monkeypatch, tmp_path):
    here = "no model involved"  # the host of conftest's CONFIG
    for run, host in (("now", here), ("before", "another.test")):
        (runs / run).mkdir()
        (runs / run / "events.jsonl").write_text('{"type": "meta", "endpoint": "%s"}\n' % host)
    monkeypatch.setattr(web, "INBOX", tmp_path)
    monkeypatch.setattr(client, "call", lambda tool, **kw: {"samples": [], "checks": []})

    def shown() -> list:
        return [web._state()["endpoint"], *(web._events(run)[0]["endpoint"] for run in ("now", "before"))]

    monkeypatch.setenv("PERSEUS_ENDPOINT_LABEL", " ")  # blank is not set
    assert shown() == [here, here, "another.test"]
    monkeypatch.setenv("PERSEUS_ENDPOINT_LABEL", "My server")
    assert shown() == ["My server", "My server", "another.test"]
    assert here in (runs / "now" / "events.jsonl").read_text()

    def unset():
        raise llm.LLMError("not set")

    monkeypatch.setattr(llm, "config", unset)  # the reason is shown, not the label
    assert shown() == ["not set", here, "another.test"]

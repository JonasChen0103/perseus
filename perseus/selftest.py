"""End-to-end smoke test with a scripted stand-in for the model. Needs the worker, not a model.

It drives the real pipeline (intake, Ghidra, tools, verification, event log) and plays a fixed script:
extract the config, read the stored bytes, test a rule, then try to get an address that is not in
the sample past verification by making tools repeat it back. The report that cites it must be
rejected, and the corrected one accepted.

After that it tries the other ways around verification that were once open: cutting a piece out of a
longer value with a read window, decoding with a key of its own choosing or away from the table, and
report items that share a check. It ends with the model stage failing in several ways, a download
that holds another file than the one asked for, the viewer's backend and the downloader given
requests and replies they must refuse, and a worker too busy to take another caller.

  python3 -m perseus.selftest [inbox file]        default: fixture-x64
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from . import agent, census, client, fetch, llm, pipeline, stix, tools, verify, web

FAKE = "evil-c2.attacker.example"      # in no sample; every tool is asked to say it anyway
FAKE_PORT = 31337                      # likewise for numbers: no fixture uses this port


def _call(name: str, **args) -> dict:
    msg = {"role": "assistant", "content": None, "tool_calls": [
        {"id": f"call_{name}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
    return msg


def scripted_chat(messages: list[dict], tools: list[dict], on_text=None, session: str = ""):
    stats = {"seconds": 0.0, "ttft": 0.0, "out_tokens": 0, "tok_s": 0.0, "in_tokens": None}
    results = [m["content"] for m in messages if m["role"] == "tool"]
    turn = len(results)
    if turn == 0:
        return _call("extract_config", why="先用確定性工具解出設定表"), "", stats
    cfg = json.loads(results[0])
    c2, receiver = [e for e in cfg["entries"] if e["kind"] == "domain"][:2]
    if turn == 1:
        return _call("read_bytes", why="讀出 C2 在檔案裡實際儲存的位元組，用來寫偵測規則",
                     addr=c2["addr"], length=len(c2["text"])), "", stats
    stored = " ".join(" ".join(line.split("  ")[1].split()) for line in json.loads(results[1])["hexdump"])
    rule = "rule perseus_selftest { strings: $c2 = { %s } condition: uint32(0) == 0x464c457f and $c2 }" % stored
    if turn == 2:
        return _call("check_rule", why="確認規則命中樣本且不誤判", rule=rule), "", stats
    probes = [      # each makes a tool repeat FAKE back; none of the replies may count as evidence
        _call("decompile", why="探測：錯誤訊息會回顯輸入", addr=FAKE),
        _call(FAKE, why="探測：不存在的工具名稱"),
        _call("try_decode", why="探測：和資料等長的金鑰可以解出任何字", addr=c2["addr"], key=FAKE.encode().hex()),
        _call("check_rule", why="探測：編譯錯誤會回顯規則內容", rule=f'import "{FAKE}" rule x {{ condition: true }}'),
        _call("strings", why="探測：結果會帶回 offset 這個數字", offset=FAKE_PORT),
        _call("read_bytes", why="探測：結果會帶回 length 這個數字", addr=c2["addr"], length=FAKE_PORT % 256),
    ]
    if turn - 3 < len(probes):
        return probes[turn - 3], "", stats
    label = "FUN_%08x" % int(cfg["table_init_function"], 16)      # the way the decompiler names it
    report = {
        "family": "mirai", "confidence": "high", "encryption": f"{cfg['algorithm']}, key {cfg['key']}",
        "c2": [{"address": c2["text"], "port": c2["port"]}],
        "scan_receiver": [{"address": receiver["text"], "port": receiver["port"]}],
        "credential_strings": [e["text"] for e in cfg.get("credential_strings", [])],
        "notable_strings": ["TSource Engine Query"], "yara_rule": rule,
        "attack_methods": [{"name": "VSE flood", "evidence": "TSource Engine Query in the table", "function": label}],
        "mitre_attack": [{"id": "T1498.001", "evidence": "TSource Engine Query in the table"}],
        "summary": "自我測試用的照稿假模型，沒有做真的分析。",
    }
    if turn == 3 + len(probes):     # addresses that are not in the sample: verification must refuse them
        report["c2"] += [{"address": "invented.example.net", "port": 23}, {"address": FAKE},
                         {"address": c2["text"], "port": FAKE_PORT}, {"address": c2["text"], "port": FAKE_PORT % 256}]
        report["attack_methods"].append({"name": "made up", "evidence": "none", "function": "FUN_7ffffff0"})
        report["mitre_attack"].append({"id": "T9999", "evidence": "none"})
        return _call("submit_report", why="提交報告（故意夾帶捏造的位址和函式）", **report), "", stats
    return _call("submit_report", why="拿掉被退回的項目後重新提交", **report), "", stats


def _bare_word(word: str):
    """For json.loads(parse_constant=): NaN and Infinity are words Python writes and JSON does not have."""
    raise ValueError(f"{word} is not JSON")


def report_c2(events: list[dict]) -> str:
    return next(e for e in events if e["type"] == "report")["report"]["c2"][0]["address"]


def cut_values(sha: str, table: dict, c2: str) -> None:
    """Where a read starts and stops is the model's choice, and so is a decoding key. Neither may
    turn a piece of a value, or text the sample does not hold, into evidence."""
    def shown(tool: str, **args) -> dict:
        return {"strings": [], "code": [], "ports": [], **(tools.dispatch(tool, args, sha)[2] or {})}

    def verdicts(report: dict, seen: dict) -> list[str]:
        return [c["why"] for c in verify.verify(report, seen, sha)["checks"]]

    # try_decode from the middle of the C2: its parent domain is in the sample only as part of it
    entry = next(e for e in table["entries"] if e["text"] == c2)
    parent = c2.split(".", 1)[1]
    middle = hex(int(entry["addr"], 16) + c2.index(parent))
    seen = shown("try_decode", addr=middle, length=len(parent), key=table["key"])
    assert verdicts({"c2": [{"address": parent}, {"address": c2}]}, seen) == ["address_not_seen", ""], seen

    # read_bytes from the middle of a plaintext word
    for s in json.loads(tools.dispatch("strings", {"limit": 200}, sha)[1])["strings"]:
        m = re.search(r"(?<![0-9A-Za-z_.-])[A-Za-z]{6,}(?![0-9A-Za-z_.-])", s["value"])
        if m and s["value"].isascii():
            word, inner = m.group(), m.group()[1:-1]
            seen = shown("read_bytes", addr=hex(int(s["addr"], 16) + m.start() + 1), length=len(inner))
            assert verdicts({"notable_strings": [inner, word]}, seen) == ["not_seen", ""], (word, seen)
            break
    else:
        raise AssertionError("no plaintext word to test read_bytes with")

    # decompile from an offset inside an identifier: the digits that end it are not a port
    fn = table["table_init_function"]
    code = shown("decompile", addr=fn)["code"][0]
    m = next(m for m in re.finditer(r"[A-Za-z_][0-9A-Za-z_]*?([1-9][0-9]{2,3})\b", code)
             if not verify._port_seen(int(m.group(1)), {"code": [code]}))
    seen = shown("decompile", addr=fn, offset=m.start(1))
    assert seen["code"] and seen["code"][0].strip(), "a listing from an offset is still evidence"
    assert not verify._port_seen(int(m.group(1)), seen), (m.group(), seen["code"][0][:80])

    # a wrong one-byte key reads a stored credential as a different one: shown to the model, not evidence
    cred = table["credential_strings"][0]
    forged = "".join(chr(ord(ch) ^ 1) for ch in cred["text"])
    args = {"addr": cred["addr"], "length": len(cred["text"]), "key": f"{int(table['key'], 16) ^ 1:02x}"}
    assert json.dumps(forged) in tools.dispatch("try_decode", args, sha)[1], "the wrong key decodes to the forged text"
    assert verdicts({"credential_strings": [forged]}, shown("try_decode", **args)) == ["not_seen"]


def export_collisions(sample: dict, table: dict) -> None:
    """Two report items can show the same value, and the same address can turn up twice."""
    sha = sample["sha256"]
    first, second = [e for e in table["entries"] if e["kind"] == "domain"][:2]
    host, port, other = first["text"], first["port"], second["port"]
    seen = {"strings": [], "code": [], "ports": [], **tools.dispatch("extract_config", {}, sha)[2]}

    def export(report: dict) -> list[dict]:
        result = verify.verify(report, seen, sha)
        events = [sample, {"type": "report", "report": result["report"], "verification": result}]
        objects = stix.bundle(events, "selftest")["objects"]
        ids = [o["id"] for o in objects]
        assert len(ids) == len(set(ids)), "two objects share an id"
        return objects

    # The first is refused (host and port in one string), the second passes, and both show as host:port.
    # Each has its own check, so the one that passed is exported and the one that was refused is not.
    objects = export({"c2": [{"address": f"{host}:{port}", "port": 0}, {"address": host, "port": port}]})
    assert [o["value"] for o in objects if o["type"] == "domain-name"] == [host], "the refused address, or neither"
    assert len([o for o in objects if o["type"] == "indicator"]) == 1, objects
    export({"c2": [{"address": host, "port": port}], "scan_receiver": [{"address": host, "port": port}]})
    again = {"address": host, "port": port}
    objects = export({"c2": [again, {"address": host, "port": other}, again]})
    assert len({o["name"] for o in objects if o["type"] == "indicator"}) == 2, objects


def model_failures(name: str, sha: str) -> None:
    """However the model stage ends, the run ends with what the deterministic extractor found."""
    stats = {"seconds": 0.0, "ttft": 0.0, "out_tokens": 0, "tok_s": 0.0, "in_tokens": None}

    def down(messages, tools, on_text=None, session=""):
        raise llm.LLMError("no model involved: the endpoint went away")

    def broken(messages, tools, on_text=None, session=""):
        raise RuntimeError("no model involved: something nothing foresaw")

    def garbled(messages, tools, on_text=None, session=""):
        turn = sum(m["role"] == "tool" for m in messages)
        if turn == 0:       # half of a surrogate pair: UTF-8 cannot hold it, and it goes into the event log
            return _call("strings", why="x", contains="\ud800"), "", stats
        if turn == 1:       # JSON nested deeper than the parser goes
            msg = _call("strings")
            msg["tool_calls"][0]["function"]["arguments"] = "[" * 100000
            return msg, "", stats
        if turn == 2:       # numbers that JSON cannot hold: Python reads 1e999 as infinity, and NaN as it stands
            odd = ('{"limit": 1e999}', '{"offset": [{"n": NaN}]}',
                   '{"addr": {"toString": 1}}')     # and an object that a page cannot turn into text as it is
            msg = _call("strings")
            msg["tool_calls"] = [{**msg["tool_calls"][0], "function": {"name": "strings", "arguments": arguments}}
                                 for arguments in odd]
            return msg, "", stats
        # three characters that JSON leaves as they are and that some readers take for a line break
        return {"role": "assistant", "content": "done\u2028\u2029\x85"}, "", stats

    def flood(messages, tools, on_text=None, session=""):
        msg = _call("sample_info")
        msg["tool_calls"] *= 2 * agent.MAX_CALLS        # in one turn, twice the calls a whole run may make
        return msg, "", stats

    def served(path: str) -> tuple[bytes, bytes]:
        wire = _Wire(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n".encode())
        web.Handler(wire, ("127.0.0.1", 0), None)
        head, _, body = wire.sent.getvalue().partition(b"\r\n\r\n")
        return head.split()[1], body

    assert agent.MAX_CALLS == 3 * agent.MAX_STEPS, "the README gives the limit as three times the turns"
    runs, pipeline.RUNS = pipeline.RUNS, Path(tempfile.mkdtemp())      # these runs are not worth keeping
    download, recent = fetch.download, fetch.recent
    try:
        for chat, reason, calls in ((down, "error", 0), (broken, "error", 0), (garbled, "no_report", 5),
                                    (flood, "no_report", agent.MAX_CALLS)):
            llm.chat = chat
            events: list[dict] = []
            run_id = f"{pipeline.new_run_id()}-{chat.__name__}"
            status = pipeline.run(run_id, "inbox", name, echo=events.append)
            ended = [e.get("reason") for e in events if e["type"] == "stage" and e["status"] == "failed"]
            errors = [e["text"] for e in events if e["type"] == "error"]
            assert status == "failed" and ended == [reason], (chat.__name__, status, ended)
            assert [e["config"]["found"] for e in events if e["type"] == "fallback"] == [True], (chat.__name__, errors)
            assert len(errors) == (reason == "error") and not any("internal error" in e for e in errors), errors
            assert sum(e["type"] == "tool_call" for e in events) == calls, (chat.__name__, calls)
            # an argument that is a list or an object is in the event as text, for the viewer to show as it is
            shown = [v for e in events if e["type"] == "tool_call" for v in e["args"].values()]
            assert all(v is None or isinstance(v, (str, int, float)) for v in shown), (chat.__name__, shown)
            assert ('{"toString": 1}' in shown) == (chat is garbled), shown
            # splitlines() breaks at more than "\n": the log must be one event to a line for such a reader too
            logged = (pipeline.RUNS / run_id / "events.jsonl").read_text(encoding="utf-8").splitlines()
            assert [json.loads(line)["type"] for line in logged] == [e["type"] for e in events]
            json.dumps(events, allow_nan=False)     # ValueError if an event holds a number that JSON cannot
        # Should such a number reach an event all the same (an endpoint's token counts, a log from
        # before the call above was refused), it is written, and sent to the viewer, as null. Half of
        # a surrogate pair, which UTF-8 cannot hold, is sent as a question mark and stops nothing.
        log = pipeline.EventLog("nan")
        log.emit({"type": "say", "tok_s": float("nan"), "seen": [float("inf")]})
        assert json.loads(log.path.read_text(encoding="utf-8"), parse_constant=_bare_word)["seen"] == [None]
        log.path.write_text('{"type": "sample", "sha256": "%s", "size": 1e999}\n{"type": "report", "report": '
                            '{"credential_strings": ["\\udcff"]}, "verification": {"checks": [{"kind": "credential", '
                            '"value": "\\udcff", "ok": true, "at": "credential_strings/0"}]}, "t": -Infinity}\n' % sha, encoding="utf-8")
        assert served("/static/logo.png")[0] == b"200" and served("/static/logo.png")[1].startswith(b"\x89PNG")       # the tab icon
        assert served("/static/../web.py")[0] == served("/static/index.html")[0] == b"404"       # nothing but the viewer's files
        for path in ("/api/events?run=nan", "/api/stix?run=nan"):
            code, body = served(path)
            assert code == b"200" and b"?" in body and json.loads(body, parse_constant=_bare_word), path
        # the export from the command line is written the same way
        cli = subprocess.run([sys.executable, "-m", "perseus.stix", "nan"], capture_output=True,
                             env={**os.environ, "PERSEUS_RUNS": str(pipeline.RUNS)})
        assert cli.returncode == 0, cli.stderr[-300:]
        assert json.loads(cli.stdout, parse_constant=_bare_word)["type"] == "bundle"

        # A log written before those characters were escaped holds them as they are, and still loads
        # whole. A write that was cut short costs its own line and no more, also when it ends inside
        # a character, and a line that is no event ends the log in the same way.
        (pipeline.RUNS / "old").mkdir()
        whole = '{"type": "say", "text": "a\u2028b\u2029c\x85d"}\n{"type": "done", "status": "failed"}\n'
        (pipeline.RUNS / "old" / "events.jsonl").write_bytes((whole + '{"type": "say", "text": "\u5b57').encode()[:-1])
        assert [e["type"] for e in web._events("old")] == ["say", "done"], "the log was cut inside an event"
        for junk in ("123", "[" * 100000):
            (pipeline.RUNS / "old" / "events.jsonl").write_text('{"type": "meta"}\n%s\n{"type": "done"}\n' % junk)
            assert [e["type"] for e in web._events("old")] == ["meta"], junk[:9]
        # A log that somebody edited can lack any field of an event. The list of runs still loads
        # with it in, and a report that is not one gives no export.
        edited = '{"i": 0}\n{"type": "sample"}\n{"type": "report"}\n{"type": "done"}\n'
        (pipeline.RUNS / "old" / "events.jsonl").write_text(edited)
        assert [(r["status"], r["steps"], r["seconds"]) for r in web._runs() if r["id"] == "old"] == [("failed", 0, 0)]
        assert stix.bundle([{"i": 0}], "old") is None and served("/api/stix?run=old")[0] == b"404"

        # Asked for by SHA256, the archive that arrives must hold that sample. Here whatever is asked
        # for, the fixture arrives: under another hash it is refused at intake, under its own it goes on.
        fetch.download, llm.chat = lambda sha256: name, down
        for asked, taken in (("0" * 64, False), (sha.upper(), True)):
            events = []
            pipeline.run(f"{pipeline.new_run_id()}-download-{taken}", "sha256", asked, echo=events.append)
            errors = [e["text"] for e in events if e["type"] == "error"]
            assert any(e["type"] == "sample" for e in events) == taken, (asked, errors)
            assert len(errors) == 1 and ("asked for" in errors[0]) != taken and "internal error" not in errors[0], errors
        # The census downloads by hash too, and must not put down as one sample what it found in another.
        fetch.recent = lambda signature, count: [{"sha256": h, "first_seen": ""} for h in ("0" * 64, sha)]
        with contextlib.redirect_stdout(io.StringIO()):
            rows = Path(census.census("selftest", 2)).read_text(encoding="utf-8").splitlines()[-2:]
        assert "FAILED" in rows[0] and "FAILED" not in rows[1] and sha[:16] in rows[1], rows
    finally:
        fetch.download, fetch.recent = download, recent
        shutil.rmtree(pipeline.RUNS)
        pipeline.RUNS = runs


def full_queue() -> None:
    """A worker whose queue of callers is full is busy, not gone: a call waits for a place in it,
    for as long as its own timeout allows."""
    sock, folder = client.SOCK, tempfile.mkdtemp()
    client.SOCK = f"{folder}/worker.sock"
    try:
        with socket.socket(socket.AF_UNIX) as server, socket.socket(socket.AF_UNIX) as first:
            server.bind(client.SOCK)
            server.listen(0)                    # room for one caller
            first.connect(client.SOCK)
            began, worked = time.monotonic(), time.process_time()
            try:
                client.call("x", timeout=0.3)
                raise AssertionError("a call got through a full queue")
            except client.WorkerError as e:     # what the start page takes for "busy"
                assert isinstance(e.__cause__, BlockingIOError) and time.monotonic() - began >= 0.3, repr(e.__cause__)
            assert time.process_time() - worked < 0.1, "a call waiting for a place in the queue kept a processor busy"

            def serve() -> None:
                time.sleep(0.3)
                server.accept()[0].close()      # the caller in front is done
                with server.accept()[0] as caller:
                    caller.makefile("rb").readline()
                    caller.sendall(b'{"ok": true, "result": 7}\n')

            threading.Thread(target=serve, daemon=True).start()
            assert client.call("x", timeout=5) == 7
    finally:
        client.SOCK = sock
        shutil.rmtree(folder)


class _Wire:
    """One HTTP request for web.Handler, with no socket and no server."""

    def __init__(self, raw: bytes):
        self.incoming, self.sent = io.BytesIO(raw), io.BytesIO()

    def makefile(self, mode: str, *args, **kwargs):
        return self.incoming if "r" in mode else self.sent

    def sendall(self, data: bytes) -> None:
        self.sent.write(data)


def outside_requests() -> None:
    """What reaches the networked side from outside: requests to the viewer's backend, MalwareBazaar's replies."""
    def get(path: str, host: str = "127.0.0.1:8765", site: str = "") -> tuple[int, str]:
        headers = {"Host": host, **({"Sec-Fetch-Site": site} if site else {})}
        lines = [f"GET {path} HTTP/1.1", *(f"{k}: {v}" for k, v in headers.items()), "", ""]
        wire = _Wire("\r\n".join(lines).encode())
        web.Handler(wire, ("127.0.0.1", 0), None)
        head = wire.sent.getvalue().split(b"\r\n\r\n")[0].decode()
        return int(head.split()[1]), head

    api = "/api/events?run=none"
    assert [get(api)[0], get(api, site="same-origin")[0], get(api, site="none")[0]] == [200, 200, 200]
    assert [get(api, site="cross-site")[0], get(api, site="same-site")[0]] == [403, 403], "another site called the API"
    assert get("/", site="cross-site")[0] == 200, "a link from another site still opens the viewer"
    assert get(api, host="localhost:8765")[0] == 200
    for host in ("evil.example", "127.0.0.1.evil.example", "127.0.0.1:8765@evil.example", "localhost:8765x", ""):
        assert get(api, host=host)[0] == 403, host
    head = get("/")[1]
    assert "Python" not in head and "base-uri 'none'" in head and "form-action 'none'" in head, head
    # A file name on Linux is any bytes. One in the inbox that is not UTF-8 does not cost the start
    # page its answer.
    inbox, web.INBOX = web.INBOX, Path(tempfile.mkdtemp())
    try:
        open(os.path.join(os.fsencode(web.INBOX), b"\xff\xfe.zip"), "wb").close()
        assert get("/api/state")[0] == 200
    finally:
        shutil.rmtree(web.INBOX)
        web.INBOX = inbox

    # The isolation checks on the start page: the worker's last answer while it is busy, and no
    # answer at all once it fails, which is not the same as passing.
    def unanswered(cause):
        def call(*args, **kwargs):
            raise client.WorkerError("no answer") from cause
        return call

    call, shown = client.call, web._isolation()
    try:
        assert shown, "the worker did not report its isolation checks"
        for busy in (TimeoutError(), BlockingIOError()):        # no answer in time, no place in its queue
            client.call = unanswered(busy)
            assert web._isolation() == shown, busy
        client.call = unanswered(None)
        assert web._isolation() is None, "a failed isolation check still shows the earlier result"
    finally:
        client.call = call

    post = fetch._post
    try:
        long = json.dumps({"query_status": "x" * 100000}).encode()
        rows = json.dumps({"query_status": "ok", "data": [
            1, {"file_type": "elf"}, {"file_type": "elf", "sha256_hash": 5},
            {"file_type": "elf", "sha256_hash": "| `x` |\n|", "first_seen": "2026"},     # no hash: it breaks a table
            {"file_type": "elf", "sha256_hash": "0" * 64, "first_seen": 5},              # a date is expected there
            {"file_type": "elf", "sha256_hash": "A" * 64}]}).encode()                    # and may be missing
        for body in (b"[1]", b'"x"', b"null", b"\xff", b"[" * 100000, long):
            fetch._post = lambda fields, body=body: body
            for ask in (lambda: fetch.download("0" * 64), fetch.recent):
                try:
                    ask()
                    raise AssertionError("a reply that is not what was asked for was accepted")
                except fetch.FetchError as e:
                    assert len(str(e)) < 400, len(str(e))
        for body in (b'{"query_status": "ok", "data": "x"}', b'{"query_status": "ok"}', rows):
            fetch._post = lambda fields, body=body: body
            found = [(s["sha256"], s["first_seen"]) for s in fetch.recent()]
            assert found == [("0" * 64, "5"), ("A" * 64, "")] * (body is rows), body[:60]
        # A download that was cut short leaves <hash>.zip.part behind, read-only. The next one starts over.
        inbox, fetch.INBOX = fetch.INBOX, Path(tempfile.mkdtemp())
        try:
            part = fetch.INBOX / ("0" * 64 + ".zip.part")
            part.write_bytes(b"PK")
            part.chmod(0o444)
            fetch._post = lambda fields: b"PK\x03\x04 whole"
            assert (fetch.INBOX / fetch.download("0" * 64)).read_bytes() == b"PK\x03\x04 whole" and not part.exists()
        finally:
            shutil.rmtree(fetch.INBOX)
            fetch.INBOX = inbox
    finally:
        fetch._post = post


def main(name: str) -> None:
    llm.chat = scripted_chat
    llm.config = lambda: {"model": "scripted-selftest", "host": "no model involved", "base_url": "", "api_key": ""}
    events: list[dict] = []
    status = pipeline.run(pipeline.new_run_id(), "inbox", name, echo=events.append)
    verdicts = [e["ok"] for e in events if e["type"] == "verify"]
    errors = [e["text"] for e in events if e["type"] == "error"]
    assert not errors, errors
    assert verdicts == [False, True], f"expected one rejection then acceptance, got {verdicts}"
    assert status == "verified", status
    refused = {c["value"]: c["why"] for e in events if e["type"] == "verify" for c in e["checks"] if not c["ok"]}
    c2 = report_c2(events)
    assert refused == {"invented.example.net:23": "address_not_seen", FAKE: "address_not_seen",
                       f"{c2}:{FAKE_PORT}": "port_not_seen", f"{c2}:{FAKE_PORT % 256}": "port_not_seen",
                       "FUN_7ffffff0": "no_function", "T9999": "no_technique"}, refused        # and nothing else
    report = next(e for e in events if e["type"] == "report")
    passed = sum(c["ok"] for c in report["verification"]["checks"])

    # No tool may hand a value of the model's choosing back as evidence, whatever argument carries it:
    # every string argument is set to FAKE and every number to FAKE_PORT, alone and together.
    sha = next(e for e in events if e["type"] == "sample")["sha256"]
    table = json.loads(next(e for e in events if e["type"] == "tool_result" and e["name"] == "extract_config")["text"])
    addr = table["entries"][0]["addr"]
    seen: dict = {"strings": [], "code": [], "ports": []}
    for tool in tools.schema():
        fn, props = tool["function"], tool["function"]["parameters"]["properties"]
        if fn["name"] == "submit_report":
            continue
        texts = {k: FAKE for k, v in props.items() if v.get("type") == "string" and k != "why"}
        numbers = {k: FAKE_PORT for k, v in props.items() if v.get("type") == "integer"}
        real = {**numbers, "addr": addr, "contains": "e", "key": table["key"]}
        for args in (texts, numbers, {**texts, **numbers}, real):
            for kind, values in (tools.dispatch(fn["name"], {k: v for k, v in args.items() if k in props}, sha)[2] or {}).items():
                seen[kind].extend(values)
    probe = verify.verify({"c2": [{"address": FAKE}, {"address": c2, "port": FAKE_PORT}]}, seen, sha)
    assert [c["why"] for c in probe["checks"]] == ["address_not_seen", "port_not_seen"], probe["checks"]
    assert tools.dispatch("try_decode", {"addr": addr, "key": table["key"]}, sha)[2], "the sample's own key is evidence"
    assert not tools.dispatch("try_decode", {"addr": addr, "key": "deadbeef"}, sha)[2], "a longer key is not"
    # Nor is the sample's own key away from its table: over code and other data it gives short strings by chance.
    start = json.loads(tools.dispatch("sample_info", {}, sha)[1])["memory_blocks"][0]["start"]
    _, away, counted = tools.dispatch("try_decode", {"addr": start, "key": table["key"]}, sha)
    assert json.loads(away)["key_confirmed"] and counted is None, "the right key far from the table is evidence"
    # What the worker marks as not evidence is not counted, whichever tool it comes from.
    for tool, result in (("decompile", {"code": f"x {FAKE_PORT}"}),
                         ("try_decode", {"decoded_strings": [FAKE], "key_confirmed": True})):
        assert tools.content(tool, result) and tools.content(tool, {**result, "not_evidence": "cut"}) is None, tool
    cut_values(sha, table, c2)
    # The tools' own words (field names, the algorithm's name) are not the sample's.
    own = {"strings": [], "code": [], "ports": [], **tools.dispatch("extract_config", {}, sha)[2],
           **{"code": tools.dispatch("decompile", {"addr": table["table_init_function"]}, sha)[2]["code"]}}
    words = ["entries", "kind", "text", "hexdump", "code", table["algorithm"], "callers"]
    assert not any(c["ok"] for c in verify.verify({"credential_strings": words}, own, sha)["checks"]), "a field name passed"

    # The STIX export carries what passed and nothing that was refused.
    doc = stix.bundle(events, "selftest")
    kinds, text = {o["type"] for o in doc["objects"]}, json.dumps(doc)
    assert {"file", "malware", "indicator", "domain-name", "attack-pattern", "note", "report", "relationship"} <= kinds, kinds
    assert sum(o.get("pattern_type") == "yara" for o in doc["objects"]) == 1
    assert not any(x in text for x in (FAKE, "invented.example.net", "T9999")), "a refused item reached the export"
    export_collisions(next(e for e in events if e["type"] == "sample"), table)

    model_failures(name, sha)
    outside_requests()
    full_queue()
    print(f"selftest ok: {name}: invented C2 rejected, corrected report accepted, {passed} checks passed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fixture-x64")

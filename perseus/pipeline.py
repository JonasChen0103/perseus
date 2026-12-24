"""One analysis run, from sample to report. Every step is written to an event log that the viewer
tails live and can replay later. Events carry data and codes, never display text, so the viewer can
show a run in either language.

CLI:  python3 -m perseus.pipeline <file name in the inbox | sha256 to download> [zh|en]
"""
from __future__ import annotations

import json
import math
import os
import re
import sys
import threading
import time
from pathlib import Path

from . import agent, client, fetch, llm

RUNS = Path(os.environ.get("PERSEUS_RUNS", "/runs"))
_SHA = re.compile(r"[0-9a-fA-F]{64}")
# JSON lets these three stand unescaped inside a string, and str.splitlines() and other line-based
# tools take each of them for a line break. They are written escaped, so that an event is one line
# to any reader.
_BREAKS = {ord(c): f"\\u{ord(c):04x}" for c in "\x85\u2028\u2029"}


def _finite(value):
    """value with every number that JSON cannot hold, NaN and the infinities, replaced by None."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _finite(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite(v) for v in value]
    return value


def to_json(obj, **options) -> str:
    """obj as JSON that every parser reads. Left to itself Python writes NaN and the infinities as
    bare words, which JSON does not have, and a browser then refuses the whole document. Whatever
    goes into an event log or out to the viewer is written here, and such a number leaves as null,
    wherever it came from: the model, its endpoint, the worker, a log from before this was so.

    The text can also always be sent as UTF-8. Half of a surrogate pair cannot, and a string may
    hold one: a model can send it, and a file name on Linux that is not UTF-8 reads as such. It
    leaves as a question mark, as it does in the event log."""
    try:
        text = json.dumps(obj, ensure_ascii=False, allow_nan=False, **options)
    except ValueError:
        text = json.dumps(_finite(obj), ensure_ascii=False, allow_nan=False, **options)
    return text.encode("utf-8", "replace").decode("utf-8")


class EventLog:
    def __init__(self, run_id: str, echo=None):
        self.dir = RUNS / run_id
        self.dir.mkdir(parents=True)
        self.path = self.dir / "events.jsonl"
        self.t0 = time.time()
        self.n = 0
        self.echo = echo
        self.lock = threading.Lock()

    def emit(self, ev: dict) -> None:
        with self.lock:
            ev = {"i": self.n, "t": round(time.time() - self.t0, 2), **ev}
            self.n += 1
            # errors="replace": a model can emit half of a surrogate pair, which UTF-8 cannot hold
            with open(self.path, "a", encoding="utf-8", errors="replace") as f:
                f.write(to_json(ev).translate(_BREAKS) + "\n")
        if self.echo:
            self.echo(ev)


def read_events(run_id: str, since: int = 0) -> list[dict]:
    """The events of a run from index `since`, up to a line that is still being written.

    A line ends at "\\n" and nowhere else. Logs written before emit() escaped U+2028, U+2029 and
    U+0085 hold them as they are, and split at one of those a line does not parse: the run would
    stop there for the viewer and never show as finished.

    The file is decoded a line at a time: a write that was cut short can end inside a character,
    and that costs the last line, not the whole log. The log also ends at a line that is no event."""
    out = []
    for line in (RUNS / run_id / "events.jsonl").read_bytes().split(b"\n")[since:]:
        try:
            ev = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):    # UnicodeDecodeError is a ValueError
            break
        if not isinstance(ev, dict):
            break
        out.append(ev)
    return out


def new_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + f"-{os.urandom(2).hex()}"


def run(run_id: str, source: str, value: str, lang: str = "zh", echo=None) -> str:
    """source is "inbox" (value = file name) or "sha256" (value = hash to download).
    lang is the language the model writes the report in. Returns the status."""
    emit = EventLog(run_id, echo).emit
    stage_now = [""]

    def stage(sid: str, status: str, **info) -> None:
        stage_now[0] = sid if status == "running" else ""
        emit({"type": "stage", "id": sid, "status": status, **info})

    def progress(sid: str):
        return lambda info: emit({"type": "progress", "id": sid, **(info if isinstance(info, dict) else {})})

    status = "failed"
    try:
        cfg = llm.config()
        emit({"type": "meta", "model": cfg["model"], "endpoint": cfg["host"], "source": source,
              "sample": value, "lang": lang})

        wanted = {"name": value}
        if source == "sha256":
            stage("fetch", "running")
            # Nothing on this side opens the archive. Intake is told which sample it has to hold.
            wanted = {"name": fetch.download(value), "sha256": value}
            stage("fetch", "done")

        stage("intake", "running")
        meta = client.call("ingest", wanted, on_progress=progress("intake"))
        emit({**meta, "type": "sample"})
        stage("intake", "done")
        sha = meta["sha256"]

        stage("ghidra", "running")
        res = client.call("analyze", {"sha256": sha}, on_progress=progress("ghidra"))
        stage("ghidra", "done", functions=res["functions"], seconds=res["seconds"], cached=res["cached"])
        try:    # the viewer's picture of the sample; the analysis does not depend on it
            emit({"type": "bytemap", **client.call("bytemap", {"sha256": sha})})
        except client.WorkerError:
            pass

        stage("ai", "running")
        reason = "no_report"
        try:
            out = agent.run(sha, meta, emit, session=run_id, lang=lang)
        except Exception as e:      # the endpoint failed, or the model sent something nothing here foresaw
            out, reason = None, "error"
            text = str(e) if isinstance(e, llm.LLMError) else f"{type(e).__name__}: {e}"
            emit({"type": "error", "text": text[:500]})
        if out is None:
            stage("ai", "failed", reason=reason)
            # The deterministic extractor still stands on its own, however the model stage ended.
            emit({"type": "fallback", "config": client.call("extract_config", {"sha256": sha})})
        else:
            status = "verified" if out["verification"]["ok"] else "unverified"
            stage("ai", "done")
            emit({"type": "report", **out})
    except (client.WorkerError, llm.LLMError, fetch.FetchError) as e:
        if stage_now[0]:
            stage(stage_now[0], "failed")
        emit({"type": "error", "text": str(e)})
    except Exception as e:  # never leave a run without a final event
        emit({"type": "error", "text": f"internal error: {type(e).__name__}: {e}"})
    finally:
        emit({"type": "done", "status": status})
    return status


def _print(ev: dict) -> None:
    kind = ev["type"]
    if kind in ("progress", "bytemap"):
        return
    brief = {k: v for k, v in ev.items() if k not in ("i", "t", "type", "thinking")}
    print(f"[{ev['t']:7.1f}s] {kind:11s} {json.dumps(brief, ensure_ascii=False)[:1200]}", flush=True)


if __name__ == "__main__":
    target = sys.argv[1]
    language = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] in ("zh", "en") else "zh"
    is_hash = bool(_SHA.fullmatch(target)) and not (Path("/inbox") / target).exists()
    result = run(new_run_id(), "sha256" if is_hash else "inbox", target, language, echo=_print)
    sys.exit(0 if result == "verified" else 1)

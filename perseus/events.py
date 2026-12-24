"""The run log. Every step of a run is one event: a JSON object on a line of runs/<id>/events.jsonl.
The viewer tails that file live and can replay it later. Events carry data and codes, never display
text, so the viewer can show a run in either language.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
from pathlib import Path

RUNS = Path(os.environ.get("PERSEUS_RUNS", "/runs"))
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
        except (ValueError, RecursionError):  # UnicodeDecodeError is a ValueError
            break
        if not isinstance(ev, dict):
            break
        out.append(ev)
    return out


def new_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + f"-{os.urandom(2).hex()}"

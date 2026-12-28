"""Viewer backend. Standard library only; docker-compose publishes it on 127.0.0.1:8765.

GET  /                      the viewer
GET  /static/...            the viewer's own files: styles, scripts, the emblem
GET  /fonts/...             its fonts, self-hosted
GET  /api/state             model, inbox files, past runs, the active run
GET  /api/events?run=&since= events of one run from index `since`
GET  /api/stix?run=         the verified part of a finished run as a STIX 2.1 bundle
POST /api/run               {"source": "inbox"|"sha256", "value": ..., "lang": "zh"|"en"}  starts a run
"""

from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import client, events, llm, pipeline, stix

PORT = 8765
STATIC = Path(__file__).resolve().with_name("static")  # the viewer: its page, styles, scripts and emblem
FONTS = Path("/app/fonts")  # built into the image, see docker/fonts.sh
FILE_TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}
INBOX = Path("/inbox")
_LOCAL_HOST = re.compile(r"(localhost|127\.0\.0\.1)(:[0-9]{1,5})?")  # Host header check; blocks DNS rebinding
_RUN_ID = re.compile(r"[0-9A-Za-z_-]{1,64}")
_HASH_NAME = re.compile(r"[0-9a-f]{64}\.zip")

_lock = threading.Lock()
_active: str | None = None


def _shown(names: dict) -> dict:
    """`names` with the labels the viewer shows, where they are set, for the configured model and the
    host of its endpoint. Any other keeps its own name, so a run made with an earlier model or
    endpoint does not pass for one of these."""
    try:
        host = llm.config()["host"]
    except llm.LLMError:
        host = ""
    for key, real, setting in (
        ("model", os.environ.get("PERSEUS_MODEL"), "PERSEUS_MODEL_LABEL"),
        ("endpoint", host, "PERSEUS_ENDPOINT_LABEL"),
    ):
        label = os.environ.get(setting, "").strip()
        if label and real and names.get(key) == real:
            names = {**names, key: label}
    return names


def _events(run_id: str, since: int = 0) -> list[dict]:
    if not _RUN_ID.fullmatch(run_id) or not (events.RUNS / run_id / "events.jsonl").is_file():
        return []
    # Labels are put in on the way out only: the log keeps the real names.
    return [_shown(e) if e.get("type") == "meta" else e for e in events.read_events(run_id, since)]


def _runs() -> list[dict]:
    runs = []
    for d in sorted((p for p in events.RUNS.iterdir() if p.is_dir()), reverse=True)[:40]:
        evs = _events(d.name)
        if not evs:
            continue
        # Nothing is taken for granted about an event beyond its being an object: a log that somebody
        # edited can lack any field, and one such log must not cost the start page its list of runs.
        meta = next((e for e in evs if e.get("type") == "meta"), {})
        sample = next((e for e in evs if e.get("type") == "sample"), {})
        done = evs[-1] if evs[-1].get("type") == "done" else None
        runs.append(
            {
                "id": d.name,
                "sample": sample.get("name") or meta.get("sample", ""),
                "sha256": sample.get("sha256", ""),
                "model": meta.get("model", ""),
                "lang": meta.get("lang", "zh"),
                "status": done.get("status", "failed") if done else "running",
                "steps": sum(e.get("type") == "tool_call" for e in evs),
                "seconds": evs[-1].get("t", 0),
            }
        )
    return runs


_known: dict[str, dict] = {}


def _samples() -> list[dict]:
    """Inbox files with whatever intake already learned about them, named files before bare hashes."""
    try:  # short timeout: the worker answers one request at a time and may be busy in Ghidra
        _known.update({m["name"]: m for m in client.call("inventory", timeout=2)["samples"]})
    except client.WorkerError:
        pass
    names = sorted(
        (p.name for p in INBOX.iterdir() if p.is_file() and not p.name.endswith(".part")),
        key=lambda n: (bool(_HASH_NAME.fullmatch(n)), n),
    )
    return [{"name": n, **_known.get(n, {})} for n in names]


_last_isolation: list[dict] | None = None


def _isolation() -> list[dict] | None:
    """The worker's own isolation checks; the last known answer while it is busy."""
    global _last_isolation
    try:
        _last_isolation = client.call("isolation", timeout=2)["checks"]
    except client.WorkerError as e:
        # Busy shows as a timeout, or as a connection that is not taken once its queue is full.
        # Any other failure means the checks were not made, and the earlier answer no longer stands.
        if not isinstance(e.__cause__, (TimeoutError, BlockingIOError)):
            _last_isolation = None
    return _last_isolation


def _state() -> dict:
    try:
        cfg = llm.config()
        names = _shown({"model": cfg["model"], "endpoint": cfg["host"]})
    except llm.LLMError as e:
        names = {"model": "", "endpoint": str(e)}
    return {
        **names,
        "abuse_key": bool(os.environ.get("ABUSE_CH_AUTH_KEY")),
        "samples": _samples(),
        "runs": _runs(),
        "active": _active,
        "isolation": _isolation(),
    }


def _start(source: str, value: str, lang: str) -> str:
    global _active
    if source not in ("inbox", "sha256"):
        raise ValueError("bad source")
    if lang not in ("zh", "en"):
        lang = "zh"
    if source == "inbox" and not (value and "/" not in value and "\\" not in value and (INBOX / value).is_file()):
        raise ValueError("no such file in the inbox")
    if not _lock.acquire(blocking=False):
        raise RuntimeError("another analysis is still running")
    run_id = events.new_run_id()
    _active = run_id

    def work() -> None:
        global _active
        try:
            pipeline.run(run_id, source, value, lang)
        finally:
            _active = None
            _lock.release()

    threading.Thread(target=work, daemon=True).start()
    return run_id


class Handler(BaseHTTPRequestHandler):
    server_version = "perseus"
    sys_version = ""  # the Server header need not name the Python version

    def log_message(self, *args) -> None:
        pass

    def _send(self, code: int, body: bytes, ctype: str, cache: str = "no-store", attachment: str = "") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        if attachment:
            self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            # The viewer is files of its own under /static, so the page needs no inline script or style,
            # and text from a sample that somehow reached the markup could not run as either.
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code: int = 200) -> None:
        self._send(code, events.to_json(obj).encode(), "application/json; charset=utf-8")

    def _file(self, root: Path, name: str, cache: str) -> None:
        """A file from under root, if it is one of the kinds the viewer is made of."""
        target = (root / name).resolve()
        if root in target.parents and target.is_file() and target.suffix in FILE_TYPES:
            self._send(200, target.read_bytes(), FILE_TYPES[target.suffix], cache)
        else:
            self._json({"error": "not found"}, 404)

    def _host_ok(self) -> bool:
        if _LOCAL_HOST.fullmatch(self.headers.get("Host") or ""):
            return True
        self._json({"error": "bad host"}, 403)
        return False

    def _same_site(self) -> bool:
        """A page on another site cannot read the API's answers, but its requests would still make
        the app read run logs and call the worker. Browsers say where a request comes from; a
        client that sends no such header (curl, a script) is not a page."""
        if self.headers.get("Sec-Fetch-Site", "none") in ("same-origin", "none"):
            return True
        self._json({"error": "cross-site request"}, 403)
        return False

    def do_GET(self) -> None:
        if not self._host_ok():
            return
        url = urlparse(self.path)
        if url.path == "/":
            self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
        elif url.path.startswith("/static/"):
            self._file(STATIC, url.path[len("/static/") :], "no-store")
        elif url.path.startswith("/fonts/"):
            self._file(FONTS, url.path[len("/fonts/") :], "public, max-age=604800")
        elif url.path.startswith("/api/") and not self._same_site():
            return
        elif url.path == "/api/state":
            self._json(_state())
        elif url.path == "/api/events":
            q = parse_qs(url.query)
            try:
                since = max(int(q.get("since", ["0"])[0]), 0)
            except ValueError:
                since = 0
            self._json({"events": _events(q.get("run", [""])[0], since)})
        elif url.path == "/api/stix":
            run_id = parse_qs(url.query).get("run", [""])[0]
            try:
                doc = stix.bundle(_events(run_id), run_id) if _RUN_ID.fullmatch(run_id) else None
            except (KeyError, TypeError, AttributeError):  # not a report as a run writes it: the log was edited
                doc = None
            if doc is None:
                self._json({"error": "that run has no report"}, 404)
            else:
                self._send(
                    200,
                    events.to_json(doc, indent=1).encode(),
                    "application/stix+json; version=2.1",
                    attachment=f"perseus-{run_id}.stix.json",
                )
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:
        if not self._host_ok():
            return
        # A custom header cannot be sent cross-site without a CORS preflight, which we never answer.
        if self.path != "/api/run" or self.headers.get("X-Perseus") != "1":
            self._json({"error": "not found"}, 404)
            return
        try:
            body = json.loads(self.rfile.read(max(0, min(int(self.headers.get("Content-Length", 0)), 4096))))
            self._json(
                {
                    "run": _start(
                        str(body.get("source", "")), str(body.get("value", "")).strip(), str(body.get("lang", "zh"))
                    )
                }
            )
        except RuntimeError as e:
            self._json({"error": str(e)}, 409)
        except (ValueError, TypeError, AttributeError) as e:
            self._json({"error": str(e) or "bad request"}, 400)


if __name__ == "__main__":
    events.RUNS.mkdir(parents=True, exist_ok=True)
    print(f"perseus viewer on http://127.0.0.1:{PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()

"""The viewer, driven in headless Chrome against a stand-in for the backend.

The stand-in serves the viewer's files from the working tree, two recorded runs of the benign test fixture and a
fixed /api/state, under the content security policy the real server sends. driver.js, put first in the page, works
the page's own controls and records the text of every pane. Each recording must equal its golden file in expected/,
and the page must raise no script error, no console.error and no violation of the policy.

Skipped when no Chrome or Chromium is found. Needs neither Docker nor the fonts. README.md says how to run this and
how to renew the golden files.
"""

import html
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

HERE = Path(__file__).resolve().parent
STATIC = (HERE.parents[1] / "perseus" / "static").resolve()
RUNS = HERE / "data" / "runs"
STATE = HERE / "data" / "state.json"
EXPECTED = HERE / "expected"
DRIVER = HERE / "driver.js"

# What perseus/web.py sends with every answer. Inline scripts, inline styles and style attributes do not pass it.
CSP = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
}
JSON_TYPE = "application/json; charset=utf-8"


def find_chrome():
    """The path of a Chrome or Chromium: the one CHROME names, else a usual install path, else one on PATH."""
    env = os.environ
    named = env.get("CHROME", "")
    paths = [named, shutil.which(named) if named else None]
    for base in (env.get("PROGRAMFILES"), env.get("PROGRAMFILES(X86)"), env.get("LOCALAPPDATA")):
        if base:
            paths.append(rf"{base}\Google\Chrome\Application\chrome.exe")
            paths.append(rf"{base}\Chromium\Application\chrome.exe")
    paths += [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Chromium.app/Contents/MacOS/Chromium",
        "/usr/bin/google-chrome",
        "/usr/bin/google-chrome-stable",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/snap/bin/chromium",
    ]
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"):
        paths.append(shutil.which(name))
    return next((p for p in paths if p and os.path.isfile(p)), None)


CHROME = find_chrome()
pytestmark = pytest.mark.skipif(CHROME is None, reason="no Chrome or Chromium found; set CHROME to its path")


def events(run):
    """The events of a recorded run as the backend reads them: up to the first line that is no JSON object."""
    out = []
    log = RUNS / run / "events.jsonl"
    if not re.fullmatch(r"[0-9A-Za-z_-]{1,64}", run) or not log.is_file():
        return out
    for line in log.read_bytes().split(b"\n"):
        try:
            event = json.loads(line.decode("utf-8"))
        except ValueError:
            break
        if not isinstance(event, dict):
            break
        out.append(event)
    return out


class StandIn(BaseHTTPRequestHandler):
    """The part of the backend that the viewer needs for looking at recorded runs."""

    def log_message(self, *args):
        pass

    def answer(self, code, body, content_type):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def file(self, name):
        target = (STATIC / name).resolve()
        if STATIC in target.parents and target.is_file() and target.suffix in TYPES:
            self.answer(200, target.read_bytes(), TYPES[target.suffix])
        else:
            self.answer(404, b"{}", JSON_TYPE)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        if url.path == "/":
            # The driver goes in ahead of everything else on the page, so that it also hears of what the policy
            # refuses while the markup is being read: a style attribute, say.
            page = (STATIC / "index.html").read_bytes()
            page = page.replace(b"<head>", b'<head><script src="/__driver.js"></script>', 1)
            self.answer(200, page, "text/html; charset=utf-8")
        elif url.path == "/__driver.js":
            self.answer(200, DRIVER.read_bytes(), TYPES[".js"])
        elif url.path.startswith("/static/"):
            self.file(url.path[len("/static/") :])
        elif url.path == "/api/state":
            self.answer(200, STATE.read_bytes(), JSON_TYPE)
        elif url.path == "/api/events":
            since = int(query.get("since", ["0"])[0])
            body = json.dumps({"events": events(query.get("run", [""])[0])[since:]}, ensure_ascii=False)
            self.answer(200, body.encode("utf-8"), JSON_TYPE)
        else:
            # Nothing else is there, the fonts included: the page then uses the system's typefaces.
            self.answer(404, b"{}", JSON_TYPE)


@pytest.fixture(scope="module")
def origin():
    server = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def record(origin, lang, scenario):
    """Opens the page in headless Chrome under virtual time and returns what the driver recorded."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        command = [
            CHROME,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            f"--user-data-dir={profile}",
            "--lang=en-US",  # the page groups digits the way the browser's language does
            "--virtual-time-budget=3000000",
            "--window-size=1600,900",
            "--hide-scrollbars",
            *shlex.split(os.environ.get("CHROME_ARGS", "")),
            "--dump-dom",
            f"{origin}/#{lang}:{scenario}",
        ]
        done = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=600)
    found = re.search(r'<pre id="drive-out" hidden[^>]*>(.*?)</pre>', done.stdout, re.S)
    assert found, f"the driver left no result; Chrome's errors end:\n{done.stderr[-800:]}"
    return json.loads(html.unescape(found.group(1)))


def differences(want, got, path=""):
    """Every place where two recordings differ, as (path, expected, recorded), each cut down to where they part."""
    if type(want) is not type(got):
        return [(path, repr(want)[:90], repr(got)[:90])]
    if isinstance(want, dict):
        keys = sorted(set(want) | set(got))
        return [d for k in keys for d in differences(want.get(k), got.get(k), f"{path}/{k}")]
    if isinstance(want, list):
        out = [(path, f"{len(want)} items", f"{len(got)} items")] if len(want) != len(got) else []
        pairs = enumerate(zip(want, got, strict=False))
        return out + [d for i, (a, b) in pairs for d in differences(a, b, f"{path}/{i}")]
    if want != got:
        a, b = str(want), str(got)
        i = next((i for i, (c, d) in enumerate(zip(a, b, strict=False)) if c != d), min(len(a), len(b)))
        return [(path, a[max(0, i - 30) : i + 60], b[max(0, i - 30) : i + 60])]
    return []


@pytest.mark.parametrize("lang, scenario", [("en", "all"), ("zh", "all"), ("zh", "controls")])
def test_recording(origin, lang, scenario):
    got = record(origin, lang, scenario)
    assert got["ready"], "the start page never listed the recorded runs"
    assert got["problems"] == []
    if scenario == "all":
        assert len(got["runs"]) == 2 and all(run["ended"] for run in got["runs"])
    else:
        assert got["pauseHolds"] and got["ended"] and got["sameDocument"]

    golden = EXPECTED / f"{scenario}-{lang}.json"
    if os.environ.get("VIEWER_RENEW"):
        golden.write_text(json.dumps(got, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
        return
    diffs = differences(json.loads(golden.read_text(encoding="utf-8")), got)
    shown = "\n".join(f"{path}\n  expected: {a}\n  recorded: {b}" for path, a, b in diffs[:12])
    assert not diffs, f"{len(diffs)} differences from {golden.name}:\n{shown}"

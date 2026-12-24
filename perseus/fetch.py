"""Downloads samples from MalwareBazaar into the inbox as the encrypted zip they arrive in.

This process has network access, so it never decrypts or parses a sample: the zip is written as-is
and only the worker (no network) opens it.
"""

from __future__ import annotations

import json
import os
import re
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API = "https://mb-api.abuse.ch/api/v1/"
INBOX = Path("/inbox")
MAX_ZIP = 60 * 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{64}")


class FetchError(Exception):
    """Download failed; the message is safe to show."""


def _post(fields: dict) -> bytes:
    key = os.environ.get("ABUSE_CH_AUTH_KEY", "")
    if not key:
        raise FetchError("ABUSE_CH_AUTH_KEY is not set in .env (free key from https://auth.abuse.ch/)")
    req = Request(
        API, data=urlencode(fields).encode(), headers={"Auth-Key": key, "User-Agent": "perseus-static-analysis"}
    )
    try:
        with urlopen(req, timeout=120) as r:
            return r.read(MAX_ZIP + 1)
    except (OSError, HTTPException) as e:  # URLError and timeouts are both OSError
        raise FetchError(f"MalwareBazaar request failed: {type(e).__name__}: {e}") from e


def _reply(body: bytes) -> dict:
    """A reply that should be a JSON object. It is not ours to trust: it may be any JSON value, of
    any size, or no JSON at all."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise FetchError("MalwareBazaar: unexpected response")
    return data


def download(sha256: str) -> str:
    """Saves <sha256>.zip to the inbox and returns its file name. Whether the archive holds that
    sample is not known here: pass the hash to the worker's ingest, which checks it."""
    sha256 = sha256.strip().lower()
    if not _SHA.fullmatch(sha256):
        raise FetchError("that is not a SHA256 hash (64 hex characters)")
    name = f"{sha256}.zip"
    if (INBOX / name).exists():
        return name
    body = _post({"query": "get_file", "sha256_hash": sha256})
    if len(body) > MAX_ZIP:
        raise FetchError("sample archive is larger than 60 MB")
    if not body.startswith(b"PK"):
        raise FetchError(f"MalwareBazaar: {str(_reply(body).get('query_status', 'unknown error'))[:200]}")
    tmp = INBOX / (name + ".part")
    tmp.unlink(missing_ok=True)  # left behind, read-only, by a download that was cut short
    tmp.write_bytes(body)
    os.chmod(tmp, 0o444)
    tmp.rename(INBOX / name)
    return name


def recent(signature: str = "Mirai", limit: int = 30) -> list[dict]:
    """Recent ELF samples that MalwareBazaar's signature names as this family, newest first.
    (The tag query times out server-side for a family as large as Mirai; the signature query does not.)"""
    data = _reply(_post({"query": "get_siginfo", "signature": signature, "limit": str(min(limit * 2, 1000))}))
    if data.get("query_status") != "ok":
        raise FetchError(f"MalwareBazaar: {str(data.get('query_status'))[:200]}: {str(data.get('data', ''))[:160]}")
    rows = data.get("data")
    # first_seen is shown as text; a reply may hold any JSON value there. A row whose hash is not
    # one is left out: it cannot be downloaded, and it would be written into the census table as it is.
    return [
        {
            "sha256": d["sha256_hash"],
            "first_seen": str(d.get("first_seen") or ""),
            "size": d.get("file_size"),
            "signature": d.get("signature"),
            "tags": d.get("tags") or [],
        }
        for d in (rows if isinstance(rows, list) else [])
        if isinstance(d, dict)
        and d.get("file_type") == "elf"
        and isinstance(d.get("sha256_hash"), str)
        and _SHA.fullmatch(d["sha256_hash"].lower())
    ][:limit]

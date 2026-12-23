"""Downloads samples from MalwareBazaar into the inbox as the encrypted zip they arrive in.

This process has network access, so it never decrypts or parses a sample: the zip is written as-is
and only the worker (no network) opens it.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from http.client import HTTPException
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
    req = Request(API, data=urlencode(fields).encode(),
                  headers={"Auth-Key": key, "User-Agent": "perseus-static-analysis"})
    try:
        with urlopen(req, timeout=120) as r:
            return r.read(MAX_ZIP + 1)
    except (OSError, HTTPException) as e:       # URLError and timeouts are both OSError
        raise FetchError(f"MalwareBazaar request failed: {type(e).__name__}: {e}") from e


def download(sha256: str) -> str:
    """Saves <sha256>.zip to the inbox and returns its file name."""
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
        try:
            data = json.loads(body)
        except (ValueError, RecursionError):
            data = None
        # The reply is not ours to trust: it may be any JSON value, of any size.
        status = data.get("query_status", "unknown error") if isinstance(data, dict) else "unexpected response"
        raise FetchError(f"MalwareBazaar: {str(status)[:200]}")
    tmp = INBOX / (name + ".part")
    tmp.write_bytes(body)
    os.chmod(tmp, 0o444)
    tmp.rename(INBOX / name)
    return name


def recent(signature: str = "Mirai", limit: int = 30) -> list[dict]:
    """Recent ELF samples that MalwareBazaar's signature names as this family, newest first.
    (The tag query times out server-side for a family as large as Mirai; the signature query does not.)"""
    data = json.loads(_post({"query": "get_siginfo", "signature": signature, "limit": str(min(limit * 2, 1000))}))
    if data.get("query_status") != "ok":
        raise FetchError(f"MalwareBazaar: {data.get('query_status')}: {str(data.get('data', ''))[:160]}")
    return [{"sha256": d["sha256_hash"], "first_seen": d.get("first_seen"), "size": d.get("file_size"),
             "signature": d.get("signature"), "tags": d.get("tags") or []}
            for d in data.get("data", []) if d.get("file_type") == "elf"][:limit]

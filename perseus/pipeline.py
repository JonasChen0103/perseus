"""One analysis run, from sample to report. Every step is written to the run log (events.py).

CLI:  python3 -m perseus.pipeline <file name in the inbox | sha256 to download> [zh|en]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from . import agent, client, events, fetch, llm

_SHA = re.compile(r"[0-9a-fA-F]{64}")


def run(run_id: str, source: str, value: str, lang: str = "zh", echo=None) -> str:
    """source is "inbox" (value = file name) or "sha256" (value = hash to download).
    lang is the language the model writes the report in. Returns the status."""
    emit = events.EventLog(run_id, echo).emit
    stage_now = [""]

    def stage(sid: str, status: str, **info) -> None:
        stage_now[0] = sid if status == "running" else ""
        emit({"type": "stage", "id": sid, "status": status, **info})

    def progress(sid: str):
        return lambda info: emit({"type": "progress", "id": sid, **(info if isinstance(info, dict) else {})})

    status = "failed"
    try:
        cfg = llm.config()
        emit(
            {
                "type": "meta",
                "model": cfg["model"],
                "endpoint": cfg["host"],
                "source": source,
                "sample": value,
                "lang": lang,
            }
        )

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
        try:  # the viewer's picture of the sample; the analysis does not depend on it
            emit({"type": "bytemap", **client.call("bytemap", {"sha256": sha})})
        except client.WorkerError:
            pass

        stage("ai", "running")
        reason = "no_report"
        try:
            out = agent.run(sha, meta, emit, session=run_id, lang=lang)
        except Exception as e:  # the endpoint failed, or the model sent something nothing here foresaw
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
    result = run(events.new_run_id(), "sha256" if is_hash else "inbox", target, language, echo=_print)
    sys.exit(0 if result == "verified" else 1)

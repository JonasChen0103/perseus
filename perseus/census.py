"""How well does the deterministic half hold up on real samples? No model involved.

Downloads recent MalwareBazaar samples of a family and runs intake, Ghidra and the config extractor
on each. The table in /runs is rewritten after every sample, so progress survives an interruption.
This is the go/no-go check for a family.

  python3 -m perseus.census [signature] [count]        e.g.  python3 -m perseus.census Mirai 30
"""

from __future__ import annotations

import sys
import time
from collections import Counter

from . import client, events, fetch


def _table(signature: str, rows: list[dict], wanted: int) -> str:
    total = len(rows)
    packers = Counter(r["packer"] or "not unpacked" for r in rows)
    out = [
        f"# Census: {signature}, {total}/{wanted} samples, {time.strftime('%Y-%m-%d %H:%M')}",
        "",
        f"- identified and unpacked: {sum(bool(r['packer']) for r in rows)}/{total}",
        f"- analysed by Ghidra: {sum(bool(r['functions']) for r in rows)}/{total}",
        f"- config table extracted: {sum(r['config'].startswith('XOR') for r in rows)}/{total}",
        "- packers: " + ", ".join(f"{k} ({v})" for k, v in packers.most_common()),
        "",
        "| sha256 | first seen | cpu | packer | functions | config | C2 |",
        "|---|---|---|---|---|---|---|",
    ]
    out += [
        f"| `{r['sha256'][:16]}` | {r['seen']} | {r['cpu']} | {r['packer']} | {r['functions']} | "
        f"{r['config']} | {r['c2'].replace('|', '/')} |"
        for r in rows
    ]
    return "\n".join(out) + "\n"


def census(signature: str, count: int) -> str:
    samples = fetch.recent(signature, count)
    path = events.RUNS / f"census-{signature}-{time.strftime('%Y%m%d-%H%M%S')}.md"
    rows = []
    for n, s in enumerate(samples, 1):
        row = {
            "sha256": s["sha256"],
            "seen": (s["first_seen"] or "")[:10],
            "cpu": "",
            "packer": "",
            "functions": "",
            "config": "",
            "c2": "",
        }
        try:
            meta = client.call("ingest", {"name": fetch.download(s["sha256"]), "sha256": s["sha256"]})
            row["cpu"], row["packer"] = f"{meta['machine']} {meta['bits']}", meta["packer"]
            row["functions"] = client.call("analyze", {"sha256": meta["sha256"]})["functions"]
            cfg = client.call("extract_config", {"sha256": meta["sha256"]})
            if cfg["found"]:
                nets = [e for e in cfg["entries"] if e["kind"] in ("domain", "ipv4")]
                row["config"] = f"XOR {cfg['key']}, {len(cfg['entries'])} entries"
                row["c2"] = "; ".join(e["text"] + (f":{e['port']}" if "port" in e else "") for e in nets[:2])
            else:
                row["config"] = "plaintext" if cfg.get("plaintext") else "not found"
        except (fetch.FetchError, client.WorkerError) as e:
            row["config"] = "FAILED: " + str(e).splitlines()[0][:90]
        rows.append(row)
        path.write_text(_table(signature, rows, len(samples)), encoding="utf-8")
        print(
            f"[{n}/{len(samples)}] {row['sha256'][:12]} {row['cpu']:14} {row['packer']:32} {row['config']}", flush=True
        )
    return str(path)


if __name__ == "__main__":
    try:
        print(
            "written to",
            census(sys.argv[1] if len(sys.argv) > 1 else "Mirai", int(sys.argv[2]) if len(sys.argv) > 2 else 30),
        )
    except fetch.FetchError as e:
        sys.exit(f"error: {e}")

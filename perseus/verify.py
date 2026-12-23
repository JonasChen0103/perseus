"""Checks a submitted report against what the tools actually returned.

The model's word is never enough: a value counts only if it appears verbatim in tool output from
this run, a cited function must exist, and the YARA rule must really compile and match.

Results carry codes, not prose, so the viewer can show them in any language:
  kind: c2 | scan_receiver | decoy | credential | string | function | rule
  why : address_not_seen | port_not_seen | not_seen | no_function |
        rule_compile | rule_no_match | rule_false_positive
"""
from __future__ import annotations

import json
import re

from . import client

WHY = {
    "address_not_seen": "the address does not appear in any tool output",
    "port_not_seen": "the port does not appear in any tool output",
    "not_seen": "it does not appear in any tool output",
    "no_function": "the sample has no function at that address",
    "rule_compile": "the rule does not compile",
    "rule_no_match": "the rule does not match the sample",
    "rule_false_positive": "the rule also matches clean files",
}


def _seen(value: str, transcript: str) -> bool:
    """True if value appears verbatim in tool output (which is JSON text, so also try it escaped)."""
    return bool(value) and (value in transcript or json.dumps(value, ensure_ascii=False)[1:-1] in transcript)


def _port_seen(port: int, transcript: str) -> bool:
    """A port from the table shows up as "port": N. One read out of code shows up as a number in the
    decompiled C, in decimal or hex, possibly byte-swapped (htons on a little-endian CPU)."""
    swapped = (port & 0xFF) << 8 | port >> 8
    forms = {str(port), f"0x{port:x}", f"0x{swapped:x}", str(swapped)}
    return any(re.search(rf"(?<![0-9A-Za-z_]){re.escape(f)}(?![0-9A-Za-z_])", transcript, re.I) for f in forms)


def verify(report: dict, transcript: str, sha256: str, call=client.call) -> dict:
    checks: list[dict] = []

    def add(kind: str, value, ok: bool, why: str = "", **extra) -> None:
        checks.append({"kind": kind, "value": str(value)[:200], "ok": bool(ok), "why": "" if ok else why, **extra})

    for kind, key in (("c2", "c2"), ("scan_receiver", "scan_receiver"), ("decoy", "decoy_addresses")):
        for ep in report.get(key) or []:
            addr, port = str(ep.get("address", "")), ep.get("port")
            shown = f"{addr}:{port}" if port else addr
            if not _seen(addr, transcript):
                add(kind, shown, False, "address_not_seen")
            elif port and not _port_seen(int(port), transcript):
                add(kind, shown, False, "port_not_seen")
            else:
                add(kind, shown, True)

    for kind, key in (("credential", "credential_strings"), ("string", "notable_strings")):
        for s in report.get(key) or []:
            add(kind, s, _seen(str(s), transcript), "not_seen")

    cited = [m["function"] for m in report.get("attack_methods") or [] if m.get("function")]
    if cited:
        try:
            known = call("known_functions", {"sha256": sha256, "addrs": cited})
        except client.WorkerError:
            known = {}
        for addr in cited:
            add("function", addr, known.get(str(addr), False), "no_function")

    rule = (report.get("yara_rule") or "").strip()
    if rule:
        try:
            r = call("check_rule", {"sha256": sha256, "rule": rule})
        except client.WorkerError as e:
            r = {"compiles": False, "error": str(e)}
        if not r.get("compiles"):
            add("rule", "YARA", False, "rule_compile", detail=str(r.get("error", ""))[:300])
        elif not r.get("matches_sample"):
            add("rule", "YARA", False, "rule_no_match")
        elif r.get("false_positives"):
            add("rule", "YARA", False, "rule_false_positive", detail=", ".join(r["false_positives"][:3]))
        else:
            add("rule", "YARA", True, clean=r.get("clean_files_checked", 0))

    return {"ok": all(c["ok"] for c in checks), "checks": checks}


def feedback(result: dict) -> str:
    """What the model is told when its report is rejected."""
    bad = [f"- {c['kind']} {c['value']!r}: {WHY.get(c['why'], c['why'])}"
           + (f" ({c['detail']})" if c.get("detail") else "") for c in result["checks"] if not c["ok"]]
    return ("Report rejected by automatic verification. These items are not supported:\n" + "\n".join(bad)
            + "\nRemove them or replace them with values copied exactly from a tool result, then call "
              "submit_report again.")


def demo() -> None:
    transcript = json.dumps({"entries": [{"text": "cnc.example.test", "port": 23}]})
    good = verify({"c2": [{"address": "cnc.example.test", "port": 23}]}, transcript, "0" * 64)
    assert good["ok"], good
    invented = verify({"c2": [{"address": "evil.example.net", "port": 23}]}, transcript, "0" * 64)
    assert not invented["ok"] and invented["checks"][0]["why"] == "address_not_seen"
    assert "evil.example.net" in feedback(invented)
    wrong_port = verify({"c2": [{"address": "cnc.example.test", "port": 2323}]}, transcript, "0" * 64)
    assert wrong_port["checks"][0]["why"] == "port_not_seen"
    print("verify ok")


if __name__ == "__main__":
    demo()

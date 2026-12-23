"""Checks a submitted report against what the tools actually returned.

The model's word is never enough: a value counts only if it appears, whole, in content of the
sample that a tool showed during this run; a cited function must exist; and the YARA rule must
really compile and match. The evidence is {"strings", "code", "ports"} as tools.content picks it
out of each result: what the tools themselves add (field names, counts, offsets) is not in it.

Results carry codes, not prose, so the viewer can show them in any language:
  kind: c2 | scan_receiver | decoy | credential | string | function | technique | rule | text | report
  why : address_not_seen | port_not_seen | not_seen | no_function | no_technique | bad_address |
        bad_shape | nothing_checked | rule_compile | rule_no_match | rule_false_positive
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from . import client

WHY = {
    "address_not_seen": "the address does not appear in any tool output",
    "port_not_seen": "the port does not appear in any tool output",
    "not_seen": "it does not appear in any tool output",
    "no_function": "the sample has no function at that address",
    "no_technique": "MITRE ATT&CK has no technique with that ID",
    "bad_address": "give a bare IPv4 address or host name, and the port in its own field",
    "bad_shape": "this field is not in the shape the submit_report schema asks for",
    "nothing_checked": "the report holds nothing that can be checked: put addresses, strings and techniques "
                       "in their own fields, not in the summary",
    "rule_compile": "the rule does not compile",
    "rule_no_match": "the rule does not match the sample",
    "rule_false_positive": "the rule also matches clean files",
}

ENDPOINTS = (("c2", "c2"), ("scan_receiver", "scan_receiver"), ("decoy", "decoy_addresses"))
_WORD = "0-9A-Za-z_.-"      # characters that continue a word, a number or a host name
_IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
_IPV4_IN_PROSE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\.?\d)")
_HOST = re.compile(r"(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")


@lru_cache(maxsize=1)
def techniques() -> dict[str, str]:
    """MITRE ATT&CK Enterprise technique ids and their official names (see attack.json)."""
    return json.loads(Path(__file__).with_name("attack.json").read_text(encoding="utf-8"))["techniques"]


def _seen(value: str, text: str) -> bool:
    """True if value appears in the text as a whole word, not as a piece of a longer word, number or
    host name: "cnc" is not seen in "cnc.example.test"."""
    if not value:
        return False
    before = f"(?<![{_WORD}])" if re.match(f"[{_WORD}]", value) else ""
    after = f"(?![{_WORD}])" if re.search(f"[{_WORD}]$", value) else ""
    return bool(re.search(before + re.escape(value) + after, text))


def _port_seen(port: int, evidence: dict) -> bool:
    """A port from the config table is listed there. One read out of code is a number in the
    decompiled C, in decimal or hex, possibly byte-swapped (htons on a little-endian CPU). Numbers
    anywhere else, such as a string's offset or a length, say nothing about ports."""
    if port in evidence.get("ports", ()):
        return True
    code = "\n".join(evidence.get("code", ()))
    swapped = (port & 0xFF) << 8 | port >> 8
    forms = {str(port), f"0x{port:x}", f"0x{swapped:x}", str(swapped)}
    return any(re.search(rf"(?<![0-9A-Za-z_]){re.escape(f)}(?![0-9A-Za-z_])", code, re.I) for f in forms)


def clean(report) -> tuple[dict, list[str]]:
    """The report in the shape the schema asks for, and the names of the fields that were not.

    Models, small ones above all, send one object where a list belongs, a string where an object
    belongs, or "host:port" in the address. What can be read without guessing is kept; the rest is
    dropped and named, so it is handed back as a rejection instead of breaking the run."""
    report = report if isinstance(report, dict) else {}
    bad: list[str] = []

    def text(v) -> str:
        return v.strip() if isinstance(v, str) else ""

    def items(key: str) -> list:
        v = report.get(key)
        return [] if v is None else v if isinstance(v, list) else [v]

    out: dict = {}
    for key in ("family", "confidence", "encryption", "summary", "yara_rule"):
        out[key] = text(report.get(key))
        if not isinstance(report.get(key), (str, type(None))):
            bad.append(key)

    for _, key in ENDPOINTS:
        out[key] = []
        for ep in items(key):
            ep = {"address": ep} if isinstance(ep, str) else ep if isinstance(ep, dict) else {}
            addr, port = text(ep.get("address")), ep.get("port")
            if port is None and (m := re.fullmatch(r"([^:]+):(\d{1,5})", addr)):     # "host:port" in one string
                addr, port = m.group(1), m.group(2)
            if isinstance(port, str) and port.isdigit():
                port = int(port)
            if not addr or not (port is None or type(port) is int and 0 <= port < 65536):
                bad.append(key)
                continue
            out[key].append({"address": addr, **({"port": port} if port else {}), "evidence": text(ep.get("evidence"))})

    for key in ("credential_strings", "notable_strings", "differences_from_stock_mirai"):
        out[key] = [v for v in items(key) if isinstance(v, str) and v]
        if len(out[key]) != len(items(key)):
            bad.append(key)

    out["attack_methods"] = []
    for m in items("attack_methods"):
        m = {"name": m} if isinstance(m, str) else m if isinstance(m, dict) else {}
        if not text(m.get("name")) or not isinstance(m.get("function"), (str, type(None))):
            bad.append("attack_methods")
            continue
        out["attack_methods"].append({"name": text(m["name"]), "function": text(m.get("function")),
                                      "evidence": text(m.get("evidence"))})

    out["mitre_attack"] = []
    for m in items("mitre_attack"):
        m = {"id": m} if isinstance(m, str) else m if isinstance(m, dict) else {}
        tid = text(m.get("id")).upper()
        if not tid:
            bad.append("mitre_attack")
            continue
        # the name shown is MITRE's, whatever the model called it
        out["mitre_attack"].append({"id": tid, "name": techniques().get(tid, ""), "evidence": text(m.get("evidence"))})
    return out, list(dict.fromkeys(bad))


def verify(report, evidence: dict, sha256: str, call=client.call) -> dict:
    """Returns {"ok", "checks", "report"}; "report" is the cleaned report the checks refer to."""
    report, misshapen = clean(report)
    text = "\n".join([*evidence.get("strings", ()), *evidence.get("code", ())])
    checks: list[dict] = []

    def add(kind: str, value, ok: bool, why: str = "", **extra) -> None:
        checks.append({"kind": kind, "value": str(value)[:200], "ok": bool(ok), "why": "" if ok else why, **extra})

    for field in misshapen:
        add("report", field, False, "bad_shape")

    for kind, key in ENDPOINTS:
        for ep in report[key]:
            addr, port = ep["address"], ep.get("port")
            shown = f"{addr}:{port}" if port else addr
            if not (_IPV4.fullmatch(addr) or _HOST.fullmatch(addr)):
                add(kind, shown, False, "bad_address")
            elif not _seen(addr, text):
                add(kind, shown, False, "address_not_seen")
            elif port and not _port_seen(port, evidence):
                add(kind, shown, False, "port_not_seen")
            else:
                add(kind, shown, True)

    for kind, key in (("credential", "credential_strings"), ("string", "notable_strings")):
        for s in report[key]:
            add(kind, s, _seen(s, text), "not_seen")

    cited = [m["function"] for m in report["attack_methods"] if m["function"]]
    if cited:
        try:
            known = call("known_functions", {"sha256": sha256, "addrs": cited})
        except client.WorkerError:
            known = {}
        for addr in cited:
            add("function", addr, known.get(addr, False), "no_function")

    for tid in dict.fromkeys(m["id"] for m in report["mitre_attack"]):
        add("technique", tid, tid in techniques(), "no_technique")

    rule = report["yara_rule"]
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

    # An address written into the free text is still a claim about the sample.
    prose = [report["summary"], report["encryption"], *report["differences_from_stock_mirai"]]
    prose += [x["evidence"] for key in ("c2", "scan_receiver", "decoy_addresses", "attack_methods", "mitre_attack")
              for x in report[key]]
    for ip in dict.fromkeys(_IPV4_IN_PROSE.findall(" ".join(prose))):
        if not _seen(ip, text):
            add("text", ip, False, "address_not_seen")

    if not checks:      # nothing was checked, so nothing was verified
        add("report", "", False, "nothing_checked")
    return {"ok": all(c["ok"] for c in checks), "checks": checks, "report": report}


def feedback(result: dict) -> str:
    """What the model is told when its report is rejected."""
    bad = [f"- {c['kind']} {c['value']!r}: {WHY.get(c['why'], c['why'])}"
           + (f" ({c['detail']})" if c.get("detail") else "") for c in result["checks"] if not c["ok"]]
    return ("Report rejected by automatic verification. These items are not supported:\n" + "\n".join(bad)
            + "\nRemove them or replace them with values copied whole and exactly from a tool result, then "
              "call submit_report again.")


def demo() -> None:
    sha = "0" * 64
    evidence = {"strings": ["cnc.example.test", "root", "Host:\r\n10.20.30.40\tgw.example.test"],
                "code": ["  local_18.sin_port = 0x5000;"], "ports": [23]}

    def why(report: dict) -> list[str]:
        return [c["why"] for c in verify(report, evidence, sha)["checks"]]

    assert why({"c2": [{"address": "cnc.example.test", "port": 23}]}) == [""]
    invented = verify({"c2": [{"address": "evil.example.net", "port": 23}]}, evidence, sha)
    assert not invented["ok"] and invented["checks"][0]["why"] == "address_not_seen"
    assert "evil.example.net" in feedback(invented)
    assert why({"c2": [{"address": "cnc.example.test", "port": 2323}]}) == ["port_not_seen"]
    assert why({"c2": [{"address": "cnc.example.test", "port": 80}]}) == [""]          # htons(80) in the code
    assert why({"c2": [{"address": "10.20.30.40"}, {"address": "gw.example.test"}]}) == ["", ""]   # after \n and \t

    # nothing checkable is not a verified report, and an address in the prose is still checked
    empty = verify({"family": "mirai", "confidence": "high", "summary": "A Mirai bot."}, evidence, sha)
    assert not empty["ok"] and [c["why"] for c in empty["checks"]] == ["nothing_checked"]
    told = verify({"summary": "The C2 is 203.0.113.7. It also uses 10.20.30.40."}, evidence, sha)
    assert [(c["kind"], c["value"]) for c in told["checks"]] == [("text", "203.0.113.7")], told

    # a piece of a real value is not the value
    assert why({"c2": [{"address": "example.test"}]}) == ["address_not_seen"]
    assert why({"credential_strings": ["roo", "root"]}) == ["not_seen", ""]
    for junk in ("a", "1", "cnc", "http://cnc.example.test/"):
        assert why({"c2": [{"address": junk}]}) == ["bad_address"], junk

    # shapes a model may send instead of the schema's: read where that takes no guessing, else rejected
    assert why({"c2": {"address": "cnc.example.test"}}) == [""]
    assert why({"c2": ["cnc.example.test:23"]}) == [""]
    assert why({"c2": [{"address": "cnc.example.test", "port": "23/tcp"}]}) == ["bad_shape"]
    assert why({"yara_rule": ["rule x { condition: true }"]}) == ["bad_shape"]
    assert why({"attack_methods": ["udp flood"]}) == ["nothing_checked"]
    junk = [None, 0, 1.5, True, "x", [], {}, [None], [1], ["x"], [[]], [{}], [{"address": 5}], {"address": []},
            [{"address": "a", "port": -1}], [{"name": 3}], [{"name": "n", "function": 7}], [{"id": 1498}]]
    for key in ("family", "summary", "yara_rule", "c2", "scan_receiver", "decoy_addresses", "credential_strings",
                "notable_strings", "differences_from_stock_mirai", "attack_methods", "mitre_attack"):
        for value in junk:
            verify({key: value}, evidence, sha, call=lambda *a: {})        # must not raise
    verify("not even an object", evidence, sha)

    # one function written wrongly must not take the others down with it
    table = {"0x401276": True, "FUN_00401000": False}
    cited = verify({"attack_methods": [{"name": "a", "function": "0x401276"}, {"name": "b", "function": "FUN_00401000"}]},
                   evidence, sha, call=lambda tool, args: {a: table[a] for a in args["addrs"]})
    assert [c["ok"] for c in cited["checks"]] == [True, False], cited

    # an ATT&CK id must be one MITRE lists; the name shown is MITRE's
    mapped = verify({"mitre_attack": [{"id": "t1498.001", "evidence": "flood"}, "T9999", {"id": "T1498.001"}]}, evidence, sha)
    assert [(c["value"], c["why"]) for c in mapped["checks"]] == [("T1498.001", ""), ("T9999", "no_technique")], mapped
    assert mapped["report"]["mitre_attack"][0]["name"] == "Network Denial of Service: Direct Network Flood"
    print("verify ok")


if __name__ == "__main__":
    demo()

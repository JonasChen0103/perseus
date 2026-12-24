"""Checks a submitted report against what the tools actually returned.

The model's word is never enough: a value counts only if it appears, whole, in content of the
sample that a tool showed during this run; a cited function must exist; and the YARA rule must
really compile and match. The evidence is {"strings", "code", "ports"} as tools.content picks it
out of each result: what the tools themselves add (field names, counts, offsets) is not in it.

Results carry codes, not prose, so the viewer can show them in any language:
  kind: c2 | scan_receiver | decoy | credential | string | function | technique | rule | text | report
  at  : the report item the check is about, as "field/index" ("c2/0", "credential_strings/3",
        "yara_rule"). A check of the free text or of the report as a whole has none.
  why : address_not_seen | port_not_seen | not_seen | no_function | no_technique | bad_address |
        bad_shape | nothing_checked | rule_compile | rule_slow | rule_no_match | rule_false_positive
"""
from __future__ import annotations

import ipaddress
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
    "rule_slow": "the rule did not finish scanning within the time limit, so it was not shown to be free of false "
                 "positives; make it cheaper to evaluate",
    "rule_no_match": "the rule does not match the sample",
    "rule_false_positive": "the rule also matches clean files",
}

ENDPOINTS = (("c2", "c2"), ("scan_receiver", "scan_receiver"), ("decoy", "decoy_addresses"))
_WORD = "0-9A-Za-z_.-"      # characters that continue a word, a number or a host name
# [0-9] and not \d, which also matches the digits of other scripts: those are not an address
_IPV4 = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
_IPV4_IN_PROSE = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?!\.?[0-9])")
_HOST = re.compile(r"(?=.{4,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
# Decompiled C writes a line break inside a string literal as \n, and that "n" is not the first
# letter of the word after it. Each of these stands for one character that is no part of a word.
# \xNN is left as it is: its two digits cannot be told from hex digits of the text that follows.
_ESCAPE = re.compile(r"""\\[0abtnvfr\\"']""")
_FUNCTION = re.compile(r"(?:FUN_|0x)?[0-9a-fA-F]{1,16}")     # a function's address, as the tools write it


@lru_cache(maxsize=1)
def techniques() -> dict[str, str]:
    """MITRE ATT&CK Enterprise technique ids and their official names (see attack.json)."""
    return json.loads(Path(__file__).with_name("attack.json").read_text(encoding="utf-8"))["techniques"]


def _seen(value: str, text: str) -> bool:
    """True if value appears in the text as a whole word, not as a piece of a longer word, number or
    host name: "cnc" is not seen in "cnc.example.test". A full stop with no word after it ends a
    sentence and the word with it: "10.20.30.40" is seen in "connecting to 10.20.30.40."."""
    if not value:
        return False
    before = f"(?<![{_WORD}])" if re.match(f"[{_WORD}]", value) else ""
    after = r"(?![0-9A-Za-z_-]|\.[0-9A-Za-z_-])" if re.search(f"[{_WORD}]$", value) else ""
    return bool(re.search(before + re.escape(value) + after, text))


def _port_seen(port: int, evidence: dict) -> bool:
    """A port from the config table is listed there. One read out of code is a number in the
    decompiled C, in decimal or hex, possibly byte-swapped (htons on a little-endian CPU). Numbers
    anywhere else, such as a string's offset or a length, say nothing about ports.

    Compilers often store sin_family (AF_INET, 2) and sin_port with one 32-bit write, which the
    decompiler shows as a single constant: 0xa5820002 on a little-endian CPU for port 33445,
    0x20035 on a big-endian one for port 53. A signed variable shows a value with its top bit set
    as a negative number: -0x1a45 for 0xe5bb."""
    if port in evidence.get("ports", ()):
        return True
    code = "\n".join(evidence.get("code", ()))
    swapped = (port & 0xFF) << 8 | port >> 8
    forms = {str(port), str(swapped)}
    for value, bits in ((port, 16), (swapped, 16), (swapped << 16 | 2, 32), (2 << 16 | port, 32)):
        forms.add(f"0x{value:x}")
        if value >> (bits - 1):
            forms.add(f"-0x{(1 << bits) - value:x}")
    # not after a minus sign either: -0x1a45 is not the number 0x1a45
    return any(re.search(rf"(?<![0-9A-Za-z_-]){re.escape(f)}(?![0-9A-Za-z_])", code, re.I) for f in forms)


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
            if port is None and (m := re.fullmatch(r"([^:]+):([0-9]{1,5})", addr)):     # "host:port" in one string
                addr, port = m.group(1), m.group(2)
            # isdigit() alone also accepts characters int() refuses, such as a superscript two
            if isinstance(port, str) and port.isascii() and port.isdigit() and len(port) <= 5:
                port = int(port)
            if not addr or not (port is None or type(port) is int and 0 <= port < 65536):
                bad.append(key)
                continue
            out[key].append({"address": addr, **({"port": port} if port else {}), "evidence": text(ep.get("evidence"))})

    for key in ("credential_strings", "notable_strings", "differences_from_stock_mirai"):
        # Two characters at least, blanks aside: a lone space or line break is in every tool output,
        # and an item like that would make an empty report count as checked.
        out[key] = [v for v in items(key) if isinstance(v, str) and len(v.strip()) >= 2]
        if len(out[key]) != len(items(key)):
            bad.append(key)

    out["attack_methods"] = []
    for m in items("attack_methods"):
        m = {"name": m} if isinstance(m, str) else m if isinstance(m, dict) else {}
        if not text(m.get("name")) or not isinstance(m.get("function"), (str, type(None))):
            bad.append("attack_methods")
            continue
        function = text(m.get("function"))
        if function and not _FUNCTION.fullmatch(function):      # prose in the address field would stand beside a check mark
            bad.append("attack_methods")
            function = ""
        out["attack_methods"].append({"name": text(m["name"]), "function": function, "evidence": text(m.get("evidence"))})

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


def _address(addr: str) -> bool:
    """A bare IPv4 address or host name. Four numbers with dots are an address only if each is 0 to 255."""
    if not _IPV4.fullmatch(addr):
        return bool(_HOST.fullmatch(addr))
    try:
        ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    return True


def verify(report, evidence: dict, sha256: str, call=client.call) -> dict:
    """Returns {"ok", "checks", "report"}; "report" is the cleaned report the checks refer to."""
    report, misshapen = clean(report)
    pieces = [*evidence.get("strings", ()), *(_ESCAPE.sub(" ", c) for c in evidence.get("code", ()))]
    text = "\n".join(pieces)
    checks: list[dict] = []

    def add(kind: str, value, ok: bool, why: str = "", at: str = "", **extra) -> None:
        checks.append({"kind": kind, "value": str(value)[:200], "ok": bool(ok), "why": "" if ok else why,
                       **({"at": at} if at else {}), **extra})

    def unseen(prose: str) -> list[str]:
        """The IPv4 addresses written in a piece of free text that no tool showed."""
        return [ip for ip in dict.fromkeys(_IPV4_IN_PROSE.findall(prose)) if not _seen(ip, text)]

    for field in misshapen:
        add("report", field, False, "bad_shape")

    for kind, key in ENDPOINTS:
        for i, ep in enumerate(report[key]):
            addr, port = ep["address"], ep.get("port")
            why = ("bad_address" if not _address(addr) else "address_not_seen" if not _seen(addr, text)
                   else "port_not_seen" if port and not _port_seen(port, evidence) else "")
            add(kind, f"{addr}:{port}" if port else addr, not why, why, at=f"{key}/{i}")

    for kind, key in (("credential", "credential_strings"), ("string", "notable_strings")):
        for i, s in enumerate(report[key]):
            # The pieces of evidence are joined by line breaks, so a string with one in it could
            # run from the end of one piece into the start of the next. It must lie within one.
            add(kind, s, any(_seen(s, p) for p in pieces) if "\n" in s else _seen(s, text), "not_seen", at=f"{key}/{i}")

    cited = [(i, m["function"]) for i, m in enumerate(report["attack_methods"]) if m["function"]]
    if cited:
        try:
            known = call("known_functions", {"sha256": sha256, "addrs": [addr for _, addr in cited]})
        except client.WorkerError:
            known = {}
        for i, addr in cited:
            add("function", addr, known.get(addr, False), "no_function", at=f"attack_methods/{i}")

    ids = [m["id"] for m in report["mitre_attack"]]
    for tid in dict.fromkeys(ids):      # an id listed twice is one claim, checked where it first stands
        add("technique", tid, tid in techniques(), "no_technique", at=f"mitre_attack/{ids.index(tid)}")

    rule = report["yara_rule"]
    if rule:
        try:
            r = call("check_rule", {"sha256": sha256, "rule": rule})
        except client.WorkerError as e:
            r = {"compiles": False, "error": str(e)}
        why, extra = "", {"clean": r.get("clean_files_checked", 0)}
        if not r.get("compiles"):
            why, extra = "rule_compile", {"detail": str(r.get("error", ""))[:300]}
        elif r.get("timed_out"):        # a scan that did not finish proves nothing about the files it skipped
            why, extra = "rule_slow", {}
        elif not r.get("matches_sample"):
            why, extra = "rule_no_match", {}
        elif r.get("false_positives"):
            why, extra = "rule_false_positive", {"detail": ", ".join(r["false_positives"][:3])}
        elif unseen(rule):              # its meta values and comments are free text, and the rule is exported whole
            why, extra = "address_not_seen", {"detail": ", ".join(unseen(rule)[:3])}
        add("rule", "YARA", not why, why, at="yara_rule", **extra)

    # An address written into the free text is still a claim about the sample. The name of an attack
    # method is free text too.
    prose = [report["summary"], report["encryption"], *report["differences_from_stock_mirai"]]
    prose += [x["evidence"] for key in ("c2", "scan_receiver", "decoy_addresses", "attack_methods", "mitre_attack")
              for x in report[key]]
    prose += [m["name"] for m in report["attack_methods"]]
    for ip in unseen(" ".join(prose)):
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
    # nor are two values that tools showed apart one value; a string may hold a line break of its own
    assert why({"credential_strings": ["cnc.example.test\nroot", "Host:\r\n10.20.30.40"]}) == ["not_seen", ""]
    for junk in ("a", "1", "cnc", "http://cnc.example.test/"):
        assert why({"c2": [{"address": junk}]}) == ["bad_address"], junk
    # four numbers with dots are not always an address, even when the sample holds exactly that text
    odd = {"strings": ["999.999.999.999", "\uff11.\uff12.\uff13.\uff14"], "code": [], "ports": []}
    for junk in odd["strings"]:
        assert [c["why"] for c in verify({"c2": [{"address": junk}]}, odd, sha)["checks"]] == ["bad_address"], junk
    # nor is it one in free text when its digits are those of another script: that leaves no check behind
    assert why({"summary": "C2: \uff11.\uff12.\uff13.\uff14", "credential_strings": ["root"]}) == [""]

    # the end of a sentence and an escape in a C string literal are not part of the word next to them
    edges = {"strings": ["connecting to 10.20.30.40.", "resolve cnc.example.test."],
             "code": ['  send(fd,"GET / HTTP/1.1\\r\\nHost: \\nevil.example.org\\r\\n",0x20);'], "ports": []}
    for whole, part in (("10.20.30.40", "10.20.30"), ("cnc.example.test", "cnc.example"),
                        ("evil.example.org", "example.org")):
        found = verify({"c2": [{"address": whole}], "notable_strings": [part]}, edges, sha)
        assert [c["why"] for c in found["checks"]] == ["", "not_seen"], found

    # a socket address written as one 32-bit constant, on either byte order, and a port shown as a negative short
    stores = {"strings": ["cnc.example.test"], "ports": [],
              "code": ["  local_60 = 0xa5820002;", "  local_28 = 0x20035;", "  local_1a = -0x1a45;"]}
    for port, verdict in ((33445, ""), (53, ""), (48101, ""), (2, "port_not_seen"), (6725, "port_not_seen")):
        found = verify({"c2": [{"address": "cnc.example.test", "port": port}]}, stores, sha)
        assert [c["why"] for c in found["checks"]] == [verdict], (port, found)

    # an address is checked wherever free text is shown: the name of an attack method, the rule's meta and comments
    passing = {"compiles": True, "matches_sample": True, "false_positives": [], "clean_files_checked": 3}
    told = verify({"c2": [{"address": "cnc.example.test"}],
                   "attack_methods": [{"name": "SYN flood against 203.0.113.7:6667", "evidence": "x"}],
                   "yara_rule": 'rule r { meta: c2 = "198.51.100.9:23" condition: true } // also 10.20.30.40'},
                  evidence, sha, call=lambda *a: passing)
    assert [(c["kind"], c["value"], c.get("detail")) for c in told["checks"] if not c["ok"]] == \
        [("rule", "YARA", "198.51.100.9"), ("text", "203.0.113.7", None)], told

    # a rule whose scan did not finish is not a rule without false positives
    slow = verify({"yara_rule": "rule r { condition: true }"}, evidence, sha,
                  call=lambda *a: {**passing, "timed_out": True})
    assert [c["why"] for c in slow["checks"]] == ["rule_slow"] and "time limit" in feedback(slow), slow

    # blanks are in every tool output; a report cannot be made checkable with one
    assert why({"summary": "The C2 is evil.example.org", "credential_strings": ["\n", " ", "x"]}) == ["bad_shape"]

    # shapes a model may send instead of the schema's: read where that takes no guessing, else rejected
    assert why({"c2": {"address": "cnc.example.test"}}) == [""]
    assert why({"c2": ["cnc.example.test:23"]}) == [""]
    assert why({"c2": [{"address": "cnc.example.test", "port": "23/tcp"}]}) == ["bad_shape"]
    for digits in ("\u00b2", "9" * 5000, "\uff12\uff13"):       # isdigit() is true for all three, int() fails on two
        assert why({"c2": [{"address": "cnc.example.test", "port": digits}]}) == ["bad_shape"], digits
    assert why({"yara_rule": ["rule x { condition: true }"]}) == ["bad_shape"]
    assert why({"attack_methods": ["udp flood"]}) == ["nothing_checked"]
    # the function field holds an address and nothing else: prose there would stand beside the check's mark
    for prose in ("the_real_c2_is_evil.example.org_00401276", "0x4_0_1_2_7_6", "\uff10\uff10401276", "FUN_zzzz"):
        assert why({"c2": ["cnc.example.test"], "attack_methods": [{"name": "x", "function": prose}]}) == ["bad_shape", ""], prose
    # each check says which item of the report it is about
    placed = verify({"c2": ["evil.example.net", "cnc.example.test"], "credential_strings": ["root"]}, evidence, sha)["checks"]
    assert [(c.get("at"), c["ok"]) for c in placed] == [("c2/0", False), ("c2/1", True), ("credential_strings/0", True)], placed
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

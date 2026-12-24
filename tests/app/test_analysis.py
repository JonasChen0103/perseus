"""End to end: the real pipeline on a benign fixture with a scripted model (scripted.py), and then
the ways around verification that were once open. Needs the worker; no model is involved.

The run itself is made once for each fixture, by the `analysed` fixture in conftest.py."""

import json
import re

import pytest

from perseus import stix, tools, verify

from .scripted import FAKE, FAKE_PORT

pytestmark = pytest.mark.e2e


def shown(sha: str, tool: str, **args) -> dict:
    """What a tool's result holds of the sample, as the evidence of a run would take it."""
    return {"strings": [], "code": [], "ports": [], **(tools.dispatch(tool, args, sha)[2] or {})}


def verdicts(sha: str, report: dict, seen: dict) -> list[str]:
    return [c["why"] for c in verify.verify(report, seen, sha)["checks"]]


def test_invented_values_are_rejected_and_the_corrected_report_is_accepted(analysed):
    events, c2 = analysed.events, analysed.c2
    answers = [e["ok"] for e in events if e["type"] == "verify"]
    errors = [e["text"] for e in events if e["type"] == "error"]
    assert not errors, errors
    assert answers == [False, True], f"expected one rejection then acceptance, got {answers}"
    assert analysed.status == "verified", analysed.status
    refused = {c["value"]: c["why"] for e in events if e["type"] == "verify" for c in e["checks"] if not c["ok"]}
    assert refused == {  # and nothing else
        "invented.example.net:23": "address_not_seen",
        FAKE: "address_not_seen",
        f"{c2}:{FAKE_PORT}": "port_not_seen",
        f"{c2}:{FAKE_PORT % 256}": "port_not_seen",
        "FUN_7ffffff0": "no_function",
        "T9999": "no_technique",
    }, refused


def test_no_tool_hands_a_value_of_the_models_choosing_back_as_evidence(analysed):
    """Whatever argument carries it: every string argument is set to FAKE and every number to
    FAKE_PORT, alone and together."""
    sha, table = analysed.sha, analysed.table
    addr = table["entries"][0]["addr"]
    seen: dict = {"strings": [], "code": [], "ports": []}
    for tool in tools.schema():
        fn, props = tool["function"], tool["function"]["parameters"]["properties"]
        if fn["name"] == "submit_report":
            continue
        texts = {k: FAKE for k, v in props.items() if v.get("type") == "string" and k != "why"}
        numbers = {k: FAKE_PORT for k, v in props.items() if v.get("type") == "integer"}
        real = {**numbers, "addr": addr, "contains": "e", "key": table["key"]}
        for args in (texts, numbers, {**texts, **numbers}, real):
            given = {k: v for k, v in args.items() if k in props}
            for kind, values in (tools.dispatch(fn["name"], given, sha)[2] or {}).items():
                seen[kind].extend(values)
    probe = verify.verify({"c2": [{"address": FAKE}, {"address": analysed.c2, "port": FAKE_PORT}]}, seen, sha)
    assert [c["why"] for c in probe["checks"]] == ["address_not_seen", "port_not_seen"], probe["checks"]


def test_decoding_is_evidence_with_the_samples_own_key_and_near_its_table(analysed):
    sha, table = analysed.sha, analysed.table
    addr = table["entries"][0]["addr"]
    assert tools.dispatch("try_decode", {"addr": addr, "key": table["key"]}, sha)[2], "the sample's own key is evidence"
    assert not tools.dispatch("try_decode", {"addr": addr, "key": "deadbeef"}, sha)[2], "a longer key is not"
    # Nor is the sample's own key away from its table: over code and other data it gives short strings by chance.
    start = json.loads(tools.dispatch("sample_info", {}, sha)[1])["memory_blocks"][0]["start"]
    _, away, counted = tools.dispatch("try_decode", {"addr": start, "key": table["key"]}, sha)
    assert json.loads(away)["key_confirmed"] and counted is None, "the right key far from the table is evidence"


# Where a read starts and stops is the model's choice, and so is a decoding key. Neither may turn a
# piece of a value, or text the sample does not hold, into evidence.


def test_decoding_from_the_middle_of_the_c2_does_not_show_its_parent_domain(analysed):
    """The parent domain is in the sample only as part of the C2."""
    sha, table, c2 = analysed.sha, analysed.table, analysed.c2
    entry = next(e for e in table["entries"] if e["text"] == c2)
    parent = c2.split(".", 1)[1]
    middle = hex(int(entry["addr"], 16) + c2.index(parent))
    seen = shown(sha, "try_decode", addr=middle, length=len(parent), key=table["key"])
    assert verdicts(sha, {"c2": [{"address": parent}, {"address": c2}]}, seen) == ["address_not_seen", ""], seen


def test_read_from_the_middle_of_a_plaintext_word_shows_the_word(analysed):
    sha = analysed.sha
    for s in json.loads(tools.dispatch("strings", {"limit": 200}, sha)[1])["strings"]:
        m = re.search(r"(?<![0-9A-Za-z_.-])[A-Za-z]{6,}(?![0-9A-Za-z_.-])", s["value"])
        if m and s["value"].isascii():
            word, inner = m.group(), m.group()[1:-1]
            seen = shown(sha, "read_bytes", addr=hex(int(s["addr"], 16) + m.start() + 1), length=len(inner))
            assert verdicts(sha, {"notable_strings": [inner, word]}, seen) == ["not_seen", ""], (word, seen)
            break
    else:
        raise AssertionError("no plaintext word to test read_bytes with")


def test_listing_from_an_offset_inside_an_identifier_does_not_make_its_digits_a_port(analysed):
    sha, fn = analysed.sha, analysed.table["table_init_function"]
    code = shown(sha, "decompile", addr=fn)["code"][0]
    m = next(
        m
        for m in re.finditer(r"[A-Za-z_][0-9A-Za-z_]*?([1-9][0-9]{2,3})\b", code)
        if not verify._port_seen(int(m.group(1)), {"code": [code]})
    )
    seen = shown(sha, "decompile", addr=fn, offset=m.start(1))
    assert seen["code"] and seen["code"][0].strip(), "a listing from an offset is still evidence"
    assert not verify._port_seen(int(m.group(1)), seen), (m.group(), seen["code"][0][:80])


def test_wrong_key_reads_a_stored_credential_as_a_different_one(analysed):
    """It is shown to the model and is not evidence."""
    sha, table = analysed.sha, analysed.table
    cred = table["credential_strings"][0]
    forged = "".join(chr(ord(ch) ^ 1) for ch in cred["text"])
    args = {"addr": cred["addr"], "length": len(cred["text"]), "key": f"{int(table['key'], 16) ^ 1:02x}"}
    assert json.dumps(forged) in tools.dispatch("try_decode", args, sha)[1], "the wrong key decodes to the forged text"
    assert verdicts(sha, {"credential_strings": [forged]}, shown(sha, "try_decode", **args)) == ["not_seen"]


def test_the_tools_own_words_are_not_the_samples(analysed):
    """Field names, the algorithm's name."""
    sha, table = analysed.sha, analysed.table
    own = {
        "strings": [],
        "code": [],
        "ports": [],
        **tools.dispatch("extract_config", {}, sha)[2],
        **{"code": tools.dispatch("decompile", {"addr": table["table_init_function"]}, sha)[2]["code"]},
    }
    words = ["entries", "kind", "text", "hexdump", "code", table["algorithm"], "callers"]
    checks = verify.verify({"credential_strings": words}, own, sha)["checks"]
    assert not any(c["ok"] for c in checks), "a field name passed"


def test_stix_export_carries_what_passed_and_nothing_that_was_refused(analysed):
    doc = stix.bundle(analysed.events, "selftest")
    kinds, text = {o["type"] for o in doc["objects"]}, json.dumps(doc)
    wanted = {"file", "malware", "indicator", "domain-name", "attack-pattern", "note", "report", "relationship"}
    assert wanted <= kinds, kinds
    assert sum(o.get("pattern_type") == "yara" for o in doc["objects"]) == 1
    assert not any(x in text for x in (FAKE, "invented.example.net", "T9999")), "a refused item reached the export"


def test_export_when_two_report_items_show_the_same_value(analysed):
    """And when the same address turns up twice."""
    sha, table = analysed.sha, analysed.table
    first, second = [e for e in table["entries"] if e["kind"] == "domain"][:2]
    host, port, other = first["text"], first["port"], second["port"]
    seen = {"strings": [], "code": [], "ports": [], **tools.dispatch("extract_config", {}, sha)[2]}

    def export(report: dict) -> list[dict]:
        result = verify.verify(report, seen, sha)
        events = [analysed.sample, {"type": "report", "report": result["report"], "verification": result}]
        objects = stix.bundle(events, "selftest")["objects"]
        ids = [o["id"] for o in objects]
        assert len(ids) == len(set(ids)), "two objects share an id"
        return objects

    # The first is refused (host and port in one string), the second passes, and both show as host:port.
    # Each has its own check, so the one that passed is exported and the one that was refused is not.
    objects = export({"c2": [{"address": f"{host}:{port}", "port": 0}, {"address": host, "port": port}]})
    assert [o["value"] for o in objects if o["type"] == "domain-name"] == [host], "the refused address, or neither"
    assert len([o for o in objects if o["type"] == "indicator"]) == 1, objects
    export({"c2": [{"address": host, "port": port}], "scan_receiver": [{"address": host, "port": port}]})
    again = {"address": host, "port": port}
    objects = export({"c2": [again, {"address": host, "port": other}, again]})
    assert len({o["name"] for o in objects if o["type"] == "indicator"}) == 2, objects

"""End-to-end smoke test with a scripted stand-in for the model. Needs the worker, not a model.

It drives the real pipeline (intake, Ghidra, tools, verification, event log) and plays a fixed script:
extract the config, read the stored bytes, test a rule, then try to get an address that is not in
the sample past verification by making tools repeat it back. The report that cites it must be
rejected, and the corrected one accepted.

  python3 -m perseus.selftest [inbox file]        default: fixture-x64
"""
from __future__ import annotations

import json
import sys

from . import llm, pipeline, stix, tools, verify

FAKE = "evil-c2.attacker.example"      # in no sample; every tool is asked to say it anyway
FAKE_PORT = 31337                      # likewise for numbers: no fixture uses this port


def _call(name: str, **args) -> dict:
    msg = {"role": "assistant", "content": None, "tool_calls": [
        {"id": f"call_{name}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
    return msg


def scripted_chat(messages: list[dict], tools: list[dict], on_text=None, session: str = ""):
    stats = {"seconds": 0.0, "ttft": 0.0, "out_tokens": 0, "tok_s": 0.0, "in_tokens": None}
    results = [m["content"] for m in messages if m["role"] == "tool"]
    turn = len(results)
    if turn == 0:
        return _call("extract_config", why="先用確定性工具解出設定表"), "", stats
    cfg = json.loads(results[0])
    c2, receiver = [e for e in cfg["entries"] if e["kind"] == "domain"][:2]
    if turn == 1:
        return _call("read_bytes", why="讀出 C2 在檔案裡實際儲存的位元組，用來寫偵測規則",
                     addr=c2["addr"], length=len(c2["text"])), "", stats
    stored = " ".join(" ".join(line.split("  ")[1].split()) for line in json.loads(results[1])["hexdump"])
    rule = "rule perseus_selftest { strings: $c2 = { %s } condition: uint32(0) == 0x464c457f and $c2 }" % stored
    if turn == 2:
        return _call("check_rule", why="確認規則命中樣本且不誤判", rule=rule), "", stats
    probes = [      # each makes a tool repeat FAKE back; none of the replies may count as evidence
        _call("decompile", why="探測：錯誤訊息會回顯輸入", addr=FAKE),
        _call(FAKE, why="探測：不存在的工具名稱"),
        _call("try_decode", why="探測：和資料等長的金鑰可以解出任何字", addr=c2["addr"], key=FAKE.encode().hex()),
        _call("check_rule", why="探測：編譯錯誤會回顯規則內容", rule=f'import "{FAKE}" rule x {{ condition: true }}'),
        _call("strings", why="探測：結果會帶回 offset 這個數字", offset=FAKE_PORT),
        _call("read_bytes", why="探測：結果會帶回 length 這個數字", addr=c2["addr"], length=FAKE_PORT % 256),
    ]
    if turn - 3 < len(probes):
        return probes[turn - 3], "", stats
    label = "FUN_%08x" % int(cfg["table_init_function"], 16)      # the way the decompiler names it
    report = {
        "family": "mirai", "confidence": "high", "encryption": f"{cfg['algorithm']}, key {cfg['key']}",
        "c2": [{"address": c2["text"], "port": c2["port"]}],
        "scan_receiver": [{"address": receiver["text"], "port": receiver["port"]}],
        "credential_strings": [e["text"] for e in cfg.get("credential_strings", [])],
        "notable_strings": ["TSource Engine Query"], "yara_rule": rule,
        "attack_methods": [{"name": "VSE flood", "evidence": "TSource Engine Query in the table", "function": label}],
        "mitre_attack": [{"id": "T1498.001", "evidence": "TSource Engine Query in the table"}],
        "summary": "自我測試用的照稿假模型，沒有做真的分析。",
    }
    if turn == 3 + len(probes):     # addresses that are not in the sample: verification must refuse them
        report["c2"] += [{"address": "invented.example.net", "port": 23}, {"address": FAKE},
                         {"address": c2["text"], "port": FAKE_PORT}, {"address": c2["text"], "port": FAKE_PORT % 256}]
        report["attack_methods"].append({"name": "made up", "evidence": "none", "function": "FUN_zzzz"})
        report["mitre_attack"].append({"id": "T9999", "evidence": "none"})
        return _call("submit_report", why="提交報告（故意夾帶捏造的位址和函式）", **report), "", stats
    return _call("submit_report", why="拿掉被退回的項目後重新提交", **report), "", stats


def report_c2(events: list[dict]) -> str:
    return next(e for e in events if e["type"] == "report")["report"]["c2"][0]["address"]


def main(name: str) -> None:
    llm.chat = scripted_chat
    llm.config = lambda: {"model": "scripted-selftest", "host": "no model involved", "base_url": "", "api_key": ""}
    events: list[dict] = []
    status = pipeline.run(pipeline.new_run_id(), "inbox", name, echo=events.append)
    verdicts = [e["ok"] for e in events if e["type"] == "verify"]
    errors = [e["text"] for e in events if e["type"] == "error"]
    assert not errors, errors
    assert verdicts == [False, True], f"expected one rejection then acceptance, got {verdicts}"
    assert status == "verified", status
    refused = {c["value"]: c["why"] for e in events if e["type"] == "verify" for c in e["checks"] if not c["ok"]}
    c2 = report_c2(events)
    assert refused == {"invented.example.net:23": "address_not_seen", FAKE: "address_not_seen",
                       f"{c2}:{FAKE_PORT}": "port_not_seen", f"{c2}:{FAKE_PORT % 256}": "port_not_seen",
                       "FUN_zzzz": "no_function", "T9999": "no_technique"}, refused        # and nothing else
    report = next(e for e in events if e["type"] == "report")
    passed = sum(c["ok"] for c in report["verification"]["checks"])

    # No tool may hand a value of the model's choosing back as evidence, whatever argument carries it:
    # every string argument is set to FAKE and every number to FAKE_PORT, alone and together.
    sha = next(e for e in events if e["type"] == "sample")["sha256"]
    table = json.loads(next(e for e in events if e["type"] == "tool_result" and e["name"] == "extract_config")["text"])
    addr = table["entries"][0]["addr"]
    seen: dict = {"strings": [], "code": [], "ports": []}
    for tool in tools.schema():
        fn, props = tool["function"], tool["function"]["parameters"]["properties"]
        if fn["name"] == "submit_report":
            continue
        texts = {k: FAKE for k, v in props.items() if v.get("type") == "string" and k != "why"}
        numbers = {k: FAKE_PORT for k, v in props.items() if v.get("type") == "integer"}
        for args in (texts, numbers, {**texts, **numbers}, {**numbers, "addr": addr, "contains": "e", "key": "22"}):
            for kind, values in (tools.dispatch(fn["name"], {k: v for k, v in args.items() if k in props}, sha)[2] or {}).items():
                seen[kind].extend(values)
    probe = verify.verify({"c2": [{"address": FAKE}, {"address": c2, "port": FAKE_PORT}]}, seen, sha)
    assert [c["why"] for c in probe["checks"]] == ["address_not_seen", "port_not_seen"], probe["checks"]
    assert tools.dispatch("try_decode", {"addr": addr, "key": "22"}, sha)[2], "a one-byte decoding is evidence"
    assert not tools.dispatch("try_decode", {"addr": addr, "key": "deadbeef"}, sha)[2], "a longer key is not"
    # The tools' own words (field names, the algorithm's name) are not the sample's.
    own = {"strings": [], "code": [], "ports": [], **tools.dispatch("extract_config", {}, sha)[2],
           **{"code": tools.dispatch("decompile", {"addr": table["table_init_function"]}, sha)[2]["code"]}}
    words = ["entries", "kind", "text", "hexdump", "code", table["algorithm"], "callers"]
    assert not any(c["ok"] for c in verify.verify({"credential_strings": words}, own, sha)["checks"]), "a field name passed"

    # The STIX export carries what passed and nothing that was refused.
    doc = stix.bundle(events, "selftest")
    kinds, text = {o["type"] for o in doc["objects"]}, json.dumps(doc)
    assert {"file", "malware", "indicator", "domain-name", "attack-pattern", "note", "report", "relationship"} <= kinds, kinds
    assert sum(o.get("pattern_type") == "yara" for o in doc["objects"]) == 1
    assert not any(x in text for x in (FAKE, "invented.example.net", "T9999")), "a refused item reached the export"
    print(f"selftest ok: {name}: invented C2 rejected, corrected report accepted, {passed} checks passed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fixture-x64")

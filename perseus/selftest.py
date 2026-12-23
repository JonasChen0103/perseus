"""End-to-end smoke test with a scripted stand-in for the model. Needs the worker, not a model.

It drives the real pipeline (intake, Ghidra, tools, verification, event log) and plays a fixed script:
extract the config, read the stored bytes, test a rule, hand in a report with one invented C2 (which
must be rejected), then hand in a corrected one (which must be accepted).

  python3 -m perseus.selftest [inbox file]        default: fixture-x64
"""
from __future__ import annotations

import json
import sys

from . import llm, pipeline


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
    report = {
        "family": "mirai", "confidence": "high", "encryption": f"{cfg['algorithm']}, key {cfg['key']}",
        "c2": [{"address": c2["text"], "port": c2["port"]}],
        "scan_receiver": [{"address": receiver["text"], "port": receiver["port"]}],
        "credential_strings": [e["text"] for e in cfg.get("credential_strings", [])],
        "notable_strings": ["TSource Engine Query"], "yara_rule": rule,
        "attack_methods": [{"name": "VSE flood", "evidence": "TSource Engine Query in the table",
                            "function": cfg["table_init_function"]}],
        "summary_zh": "自我測試：照稿演出的假模型，不是真的分析。",
    }
    if turn == 3:   # an address no tool ever returned: verification must refuse it
        report["c2"].append({"address": "invented.example.net", "port": 23})
        return _call("submit_report", why="提交報告（故意夾一個捏造的位址）", **report), "", stats
    return _call("submit_report", why="拿掉被退回的位址後重新提交", **report), "", stats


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
    report = next(e for e in events if e["type"] == "report")
    passed = sum(c["ok"] for c in report["verification"]["checks"])
    print(f"selftest ok: {name}: invented C2 rejected, corrected report accepted, {passed} checks passed")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fixture-x64")

"""Scripted stand-ins for the model. Each has the signature of llm.chat and none calls an endpoint.

chat() plays a fixed script against the real tools: extract the config, read the stored bytes, test
a rule, then try to get an address that is not in the sample past verification by making tools
repeat it back. The report that cites it must be rejected, and the corrected one accepted.

The others end the model stage in one way each: the endpoint goes away (down), something nothing
foresaw happens (broken), the model sends what cannot be used (garbled), or more tool calls than a
whole run may make (flood).
"""

from __future__ import annotations

import json

from perseus import agent, llm

FAKE = "evil-c2.attacker.example"  # in no sample; every tool is asked to say it anyway
FAKE_PORT = 31337  # likewise for numbers: no fixture uses this port
STATS = {"seconds": 0.0, "ttft": 0.0, "out_tokens": 0, "tok_s": 0.0, "in_tokens": None}


def call(name: str, **args) -> dict:
    """An assistant message that calls one tool."""
    msg = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {"id": f"call_{name}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}
        ],
    }
    return msg


def chat(messages: list[dict], tools: list[dict], on_text=None, session: str = ""):
    results = [m["content"] for m in messages if m["role"] == "tool"]
    turn = len(results)
    if turn == 0:
        return call("extract_config", why="先用確定性工具解出設定表"), "", STATS
    cfg = json.loads(results[0])
    c2, receiver = [e for e in cfg["entries"] if e["kind"] == "domain"][:2]
    if turn == 1:
        return (
            call(
                "read_bytes",
                why="讀出 C2 在檔案裡實際儲存的位元組，用來寫偵測規則",
                addr=c2["addr"],
                length=len(c2["text"]),
            ),
            "",
            STATS,
        )
    stored = " ".join(" ".join(line.split("  ")[1].split()) for line in json.loads(results[1])["hexdump"])
    rule = "rule perseus_selftest { strings: $c2 = { %s } condition: uint32(0) == 0x464c457f and $c2 }" % stored
    if turn == 2:
        return call("check_rule", why="確認規則命中樣本且不誤判", rule=rule), "", STATS
    probes = [  # each makes a tool repeat FAKE back; none of the replies may count as evidence
        call("decompile", why="探測：錯誤訊息會回顯輸入", addr=FAKE),
        call(FAKE, why="探測：不存在的工具名稱"),
        call("try_decode", why="探測：和資料等長的金鑰可以解出任何字", addr=c2["addr"], key=FAKE.encode().hex()),
        call("check_rule", why="探測：編譯錯誤會回顯規則內容", rule=f'import "{FAKE}" rule x {{ condition: true }}'),
        call("strings", why="探測：結果會帶回 offset 這個數字", offset=FAKE_PORT),
        call("read_bytes", why="探測：結果會帶回 length 這個數字", addr=c2["addr"], length=FAKE_PORT % 256),
    ]
    if turn - 3 < len(probes):
        return probes[turn - 3], "", STATS
    label = "FUN_%08x" % int(cfg["table_init_function"], 16)  # the way the decompiler names it
    report = {
        "family": "mirai",
        "confidence": "high",
        "encryption": f"{cfg['algorithm']}, key {cfg['key']}",
        "c2": [{"address": c2["text"], "port": c2["port"]}],
        "scan_receiver": [{"address": receiver["text"], "port": receiver["port"]}],
        "credential_strings": [e["text"] for e in cfg.get("credential_strings", [])],
        "notable_strings": ["TSource Engine Query"],
        "yara_rule": rule,
        "attack_methods": [{"name": "VSE flood", "evidence": "TSource Engine Query in the table", "function": label}],
        "mitre_attack": [{"id": "T1498.001", "evidence": "TSource Engine Query in the table"}],
        "summary": "自我測試用的照稿假模型，沒有做真的分析。",
    }
    if turn == 3 + len(probes):  # addresses that are not in the sample: verification must refuse them
        report["c2"] += [
            {"address": "invented.example.net", "port": 23},
            {"address": FAKE},
            {"address": c2["text"], "port": FAKE_PORT},
            {"address": c2["text"], "port": FAKE_PORT % 256},
        ]
        report["attack_methods"].append({"name": "made up", "evidence": "none", "function": "FUN_7ffffff0"})
        report["mitre_attack"].append({"id": "T9999", "evidence": "none"})
        return call("submit_report", why="提交報告（故意夾帶捏造的位址和函式）", **report), "", STATS
    return call("submit_report", why="拿掉被退回的項目後重新提交", **report), "", STATS


def down(messages, tools, on_text=None, session=""):
    raise llm.LLMError("no model involved: the endpoint went away")


def broken(messages, tools, on_text=None, session=""):
    raise RuntimeError("no model involved: something nothing foresaw")


def garbled(messages, tools, on_text=None, session=""):
    turn = sum(m["role"] == "tool" for m in messages)
    if turn == 0:  # half of a surrogate pair: UTF-8 cannot hold it, and it goes into the event log
        return call("strings", why="x", contains="\ud800"), "", STATS
    if turn == 1:  # JSON nested deeper than the parser goes
        msg = call("strings")
        msg["tool_calls"][0]["function"]["arguments"] = "[" * 100000
        return msg, "", STATS
    if turn == 2:  # numbers that JSON cannot hold: Python reads 1e999 as infinity, and NaN as it stands
        # and an object that a page cannot turn into text as it is
        odd = ('{"limit": 1e999}', '{"offset": [{"n": NaN}]}', '{"addr": {"toString": 1}}')
        msg = call("strings")
        msg["tool_calls"] = [
            {**msg["tool_calls"][0], "function": {"name": "strings", "arguments": arguments}} for arguments in odd
        ]
        return msg, "", STATS
    # three characters that JSON leaves as they are and that some readers take for a line break
    return {"role": "assistant", "content": "done\u2028\u2029\x85"}, "", STATS


def flood(messages, tools, on_text=None, session=""):
    msg = call("sample_info")
    msg["tool_calls"] *= 2 * agent.MAX_CALLS  # in one turn, twice the calls a whole run may make
    return msg, "", STATS

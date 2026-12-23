"""The tools the model may call. All read-only; every one except submit_report runs in the worker."""
from __future__ import annotations

import json

from . import client

_ADDR = {"type": "string", "description": "hex address, e.g. 0x8048f00"}
_WHY = {"type": "string", "description": "一句繁體中文：這一步想確認什麼"}


def _fn(name: str, description: str, props: dict | None = None, required: tuple = ()) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": {"why": _WHY, **(props or {})},
                       "required": list(required)}}}


_ENDPOINT = {"type": "array", "items": {"type": "object", "properties": {
    "address": {"type": "string"}, "port": {"type": "integer"},
    "evidence": {"type": "string", "description": "一句繁體中文：憑什麼認定是它（哪個函式、怎麼用）"}},
    "required": ["address"]}}

REPORT = {
    "family": {"type": "string", "enum": ["mirai", "mirai-variant", "not-mirai", "unknown"]},
    "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
    "encryption": {"type": "string",
                   "description": "how the config is protected, e.g. 'single-byte XOR, key 0x22'"},
    "c2": {**_ENDPOINT, "description": "command-and-control servers, copied exactly from tool output"},
    "decoy_addresses": {**_ENDPOINT, "description": "addresses planted to mislead analysts, if you found any"},
    "scan_receiver": {**_ENDPOINT, "description": "where the bot reports devices it found"},
    "credential_strings": {"type": "array", "items": {"type": "string"},
                           "description": "decoded user names / passwords, exactly as a tool showed them"},
    "attack_methods": {"type": "array", "items": {"type": "object", "properties": {
        "name": {"type": "string"}, "function": _ADDR, "evidence": {"type": "string"}},
        "required": ["name", "evidence"]}},
    "notable_strings": {"type": "array", "items": {"type": "string"},
                        "description": "other decoded strings worth knowing, copied exactly"},
    "differences_from_stock_mirai": {"type": "array", "items": {"type": "string"}},
    "yara_rule": {"type": "string", "description": "a rule that passed check_rule"},
    "summary_zh": {"type": "string",
                   "description": "給非技術讀者的繁體中文摘要，3 到 6 句：這是什麼、會做什麼、連到哪裡"},
}

TOOLS = [
    _fn("sample_info", "File facts: CPU, packer, sizes, memory layout."),
    _fn("extract_config",
        "Runs the deterministic Mirai config extractor (single-byte XOR brute force). "
        "Returns the key and the decoded table, or the reason it failed."),
    _fn("network_indicators",
        "Addresses outside the encrypted table: plaintext IP/domain/URL strings, and public IPv4 addresses "
        "hard-coded as 32-bit constants, each with the function that uses it. Call this when the table "
        "holds no C2. Not every address is the C2: forks keep a decoy, and DNS resolvers show up too."),
    _fn("search_code", "Finds lines of decompiled code containing a substring, with their functions.",
        {"contains": {"type": "string"}}, ("contains",)),
    _fn("list_functions",
        "Ranked list of functions. sort=repeat puts functions that call one helper many times first "
        "(table_init, scanner setup); sort=xor puts functions with an XOR loop first.",
        {"sort": {"type": "string", "enum": ["size", "callers", "xor", "repeat", "addr"]},
         "limit": {"type": "integer"}, "offset": {"type": "integer"}}),
    _fn("decompile", "Decompiled C of one function, by its entry address or any address inside it.",
        {"addr": _ADDR, "offset": {"type": "integer", "description": "continue a truncated listing"}},
        ("addr",)),
    _fn("strings", "Plaintext strings in the binary and the functions that use them.",
        {"contains": {"type": "string", "description": "case-insensitive substring filter"},
         "limit": {"type": "integer"}, "offset": {"type": "integer"}}),
    _fn("xrefs", "Functions that reference a data address, or that call a function.", {"addr": _ADDR}, ("addr",)),
    _fn("read_bytes", "Hexdump of up to 256 bytes stored at an address.",
        {"addr": _ADDR, "length": {"type": "integer"}}, ("addr",)),
    _fn("try_decode",
        "XOR-decodes bytes at an address with a key you propose (hex, any length) and shows the result. "
        "Use it to test a hypothesis about the key.",
        {"addr": _ADDR, "length": {"type": "integer"}, "key": {"type": "string", "description": "hex, e.g. 22"}},
        ("addr", "key")),
    _fn("check_rule",
        "Compiles a YARA rule and runs it against the sample and about 400 clean system binaries.",
        {"rule": {"type": "string"}}, ("rule",)),
    _fn("submit_report", "Hands in the final report. It is checked automatically; fix it if rejected.",
        REPORT, ("family", "confidence", "summary_zh")),
]
NAMES = {t["function"]["name"] for t in TOOLS}


def dispatch(name: str, args: dict, sha256: str) -> tuple[bool, str]:
    """Runs one worker tool. Returns (ok, text for the model)."""
    if name not in NAMES or name == "submit_report":
        return False, f"ERROR: unknown tool {name!r}. Available: {', '.join(sorted(NAMES))}"
    args = {k: v for k, v in args.items() if k != "why"}
    try:
        return True, json.dumps(client.call(name, {**args, "sha256": sha256}), ensure_ascii=False)
    except client.WorkerError as e:
        return False, f"ERROR: {e}"

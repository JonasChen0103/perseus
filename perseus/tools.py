"""The tools the model may call. All read-only; every one except submit_report runs in the worker."""
from __future__ import annotations

import json

from . import client

# What the model writes for people (reasons, evidence, the summary) is in the run's language.
LANGUAGES = {"zh": "Traditional Chinese as written in Taiwan (繁體中文)", "en": "English"}
_ADDR = {"type": "string", "description": "hex address, e.g. 0x8048f00"}


def schema(lang: str = "zh") -> list[dict]:
    language = LANGUAGES.get(lang, LANGUAGES["zh"])
    why = {"type": "string", "description": f"one short sentence in {language}: what this step is meant to establish"}

    def fn(name: str, description: str, props: dict | None = None, required: tuple = ()) -> dict:
        return {"type": "function", "function": {
            "name": name, "description": description,
            "parameters": {"type": "object", "properties": {"why": why, **(props or {})},
                           "required": list(required)}}}

    endpoint = {"type": "array", "items": {"type": "object", "properties": {
        "address": {"type": "string"}, "port": {"type": "integer"},
        "evidence": {"type": "string",
                     "description": f"one sentence in {language}: which function shows it and how the address is used"}},
        "required": ["address"]}}
    listed = {"type": "array", "items": {"type": "string"}}
    report = {
        "family": {"type": "string", "enum": ["mirai", "mirai-variant", "not-mirai", "unknown"]},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "encryption": {"type": "string",
                       "description": f"how the config is protected, in {language}, e.g. single-byte XOR with key 0x22"},
        "c2": {**endpoint, "description": "command-and-control servers, copied exactly from tool output"},
        "decoy_addresses": {**endpoint, "description": "addresses planted to mislead analysts, if you found any"},
        "scan_receiver": {**endpoint, "description": "where the bot reports devices it found"},
        "credential_strings": {**listed, "description": "decoded user names and passwords, exactly as a tool showed them"},
        "attack_methods": {"type": "array", "items": {"type": "object", "properties": {
            "name": {"type": "string"}, "function": _ADDR,
            "evidence": {"type": "string", "description": f"in {language}"}}, "required": ["name", "evidence"]}},
        "mitre_attack": {"type": "array", "items": {"type": "object", "properties": {
            "id": {"type": "string", "description": "MITRE ATT&CK technique ID, e.g. T1498.001"},
            "evidence": {"type": "string", "description": f"one sentence in {language}: what in the sample shows it"}},
            "required": ["id", "evidence"]},
            "description": "ATT&CK techniques the sample implements; only ones a tool result shows"},
        "notable_strings": {**listed, "description": "other decoded strings worth knowing, copied exactly"},
        "differences_from_stock_mirai": {**listed, "description": f"short statements in {language}"},
        "yara_rule": {"type": "string", "description": "a rule that passed check_rule"},
        "summary": {"type": "string",
                    "description": f"3 to 5 short sentences in {language} for a reader who is not a specialist: "
                                   "what the sample is, what it does, where it connects"},
    }
    return [
        fn("sample_info", "File facts: CPU, packer, sizes, memory layout."),
        fn("extract_config",
           "Runs the deterministic Mirai config extractor (single-byte XOR brute force). "
           "Returns the key and the decoded table, or the reason it failed."),
        fn("network_indicators",
           "Addresses outside the encrypted table: plaintext IP/domain/URL strings, and public IPv4 addresses "
           "hard-coded as 32-bit constants, each with the function that uses it. Call this when the table "
           "holds no C2. Not every address is the C2: forks keep a decoy, and DNS resolvers show up too."),
        fn("search_code", "Finds lines of decompiled code containing a substring, with their functions.",
           {"contains": {"type": "string"}}, ("contains",)),
        fn("list_functions",
           "Ranked list of functions. sort=repeat puts functions that call one helper many times first "
           "(table_init, scanner setup); sort=xor puts functions with an XOR loop first.",
           {"sort": {"type": "string", "enum": ["size", "callers", "xor", "repeat", "addr"]},
            "limit": {"type": "integer"}, "offset": {"type": "integer"}}),
        fn("decompile", "Decompiled C of one function, by its entry address or any address inside it.",
           {"addr": _ADDR, "offset": {"type": "integer", "description": "continue a truncated listing"}}, ("addr",)),
        fn("strings", "Plaintext strings in the binary and the functions that use them.",
           {"contains": {"type": "string", "description": "case-insensitive substring filter"},
            "limit": {"type": "integer"}, "offset": {"type": "integer"}}),
        fn("xrefs", "Functions that reference a data address, or that call a function.", {"addr": _ADDR}, ("addr",)),
        fn("read_bytes", "Hexdump of up to 256 bytes stored at an address.",
           {"addr": _ADDR, "length": {"type": "integer"}}, ("addr",)),
        fn("try_decode",
           "XOR-decodes bytes at an address with a key you propose (hex, 1 to 4 bytes) and shows the result. "
           "Use it to test a hypothesis about the key. Only a decoding with a one-byte key counts as "
           "evidence for the report.",
           {"addr": _ADDR, "length": {"type": "integer"}, "key": {"type": "string", "description": "hex, e.g. 22"}},
           ("addr", "key")),
        fn("check_rule", "Compiles a YARA rule and runs it against the sample and about 400 clean system binaries.",
           {"rule": {"type": "string"}}, ("rule",)),
        fn("submit_report", "Hands in the final report. It is checked automatically; fix it if rejected.",
           report, ("family", "confidence", "summary")),
    ]


NAMES = {t["function"]["name"] for t in schema()}
# Tools whose results show content of the sample itself. A report may only cite what these returned.
# The others answer about structure (sizes, who calls what, a rule's verdict) and would let system
# paths or the model's own words pass for sample content.
EVIDENCE = {"extract_config", "network_indicators", "strings", "search_code", "decompile", "read_bytes", "try_decode"}


def dispatch(name: str, args: dict, sha256: str) -> tuple[bool, str, bool]:
    """Runs one worker tool. Returns (ok, text for the model, whether that text is evidence).

    An error is never evidence: it repeats what the model sent. Neither is a decoding with a key
    longer than one byte, because such a key can turn stored bytes into text of the model's choosing."""
    if name not in NAMES or name == "submit_report":
        return False, f"ERROR: unknown tool {name!r}. Available: {', '.join(sorted(NAMES))}", False
    args = {k: v for k, v in args.items() if k != "why"}
    try:
        result = client.call(name, {**args, "sha256": sha256})
    except client.WorkerError as e:
        return False, f"ERROR: {e}", False
    evidence = name in EVIDENCE and not (name == "try_decode" and len(str(result.get("key", ""))) != 2)
    return True, json.dumps(result, ensure_ascii=False), evidence

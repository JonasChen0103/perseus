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
        return {
            "type": "function",
            "function": {
                "name": name,
                "description": description,
                "parameters": {
                    "type": "object",
                    "properties": {"why": why, **(props or {})},
                    "required": list(required),
                },
            },
        }

    endpoint = {
        "type": "array",
        "items": {
            "type": "object",
            "properties": {
                "address": {"type": "string"},
                "port": {"type": "integer"},
                "evidence": {
                    "type": "string",
                    "description": f"one sentence in {language}: which function shows it and how the address is used",
                },
            },
            "required": ["address"],
        },
    }
    listed = {"type": "array", "items": {"type": "string"}}
    report = {
        "family": {"type": "string", "enum": ["mirai", "mirai-variant", "not-mirai", "unknown"]},
        "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
        "encryption": {
            "type": "string",
            "description": f"how the config is protected, in {language}, e.g. single-byte XOR with key 0x22",
        },
        "c2": {**endpoint, "description": "command-and-control servers, copied exactly from tool output"},
        "decoy_addresses": {**endpoint, "description": "addresses planted to mislead analysts, if you found any"},
        "scan_receiver": {**endpoint, "description": "where the bot reports devices it found"},
        "credential_strings": {
            **listed,
            "description": "decoded user names and passwords, exactly as a tool showed them",
        },
        "attack_methods": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "function": _ADDR,
                    "evidence": {"type": "string", "description": f"in {language}"},
                },
                "required": ["name", "evidence"],
            },
        },
        "mitre_attack": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "MITRE ATT&CK technique ID, e.g. T1498.001"},
                    "evidence": {
                        "type": "string",
                        "description": f"one sentence in {language}: what in the sample shows it",
                    },
                },
                "required": ["id", "evidence"],
            },
            "description": "ATT&CK techniques the sample implements; only ones a tool result shows",
        },
        "notable_strings": {**listed, "description": "other decoded strings worth knowing, copied exactly"},
        "differences_from_stock_mirai": {**listed, "description": f"short statements in {language}"},
        "yara_rule": {"type": "string", "description": "a rule that passed check_rule"},
        "summary": {
            "type": "string",
            "description": f"3 to 5 short sentences in {language} for a reader who is not a specialist: "
            "what the sample is, what it does, where it connects",
        },
    }
    return [
        fn("sample_info", "File facts: CPU, packer, sizes, memory layout."),
        fn(
            "extract_config",
            "Runs the deterministic Mirai config extractor (single-byte XOR brute force). "
            "Returns the key and the decoded table, or the reason it failed.",
        ),
        fn(
            "network_indicators",
            "Addresses outside the encrypted table: plaintext IP/domain/URL strings, and public IPv4 addresses "
            "hard-coded as 32-bit constants, each with the function that uses it. Call this when the table "
            "holds no C2. Not every address is the C2: forks keep a decoy, and DNS resolvers show up too.",
        ),
        fn(
            "search_code",
            "Finds lines of decompiled code containing a substring, with their functions.",
            {"contains": {"type": "string"}},
            ("contains",),
        ),
        fn(
            "list_functions",
            "Ranked list of functions. sort=repeat puts functions that call one helper many times first "
            "(table_init, scanner setup); sort=xor puts functions with an XOR loop first.",
            {
                "sort": {"type": "string", "enum": ["size", "callers", "xor", "repeat", "addr"]},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
            },
        ),
        fn(
            "decompile",
            "Decompiled C of one function, by its entry address or any address inside it. Where the code calls "
            "a libc wrapper that makes exactly one system call, known_calls in the result says which: 'written' "
            "is the function as the code writes it (FUN_..., or a PTR_FUN_... pointer slot), 'is' the system "
            "call, e.g. connect. An 'is' on the result itself says the same of the function shown. These names "
            "are the tool's own, not strings of the sample.",
            {"addr": _ADDR, "offset": {"type": "integer", "description": "continue a truncated listing"}},
            ("addr",),
        ),
        fn(
            "strings",
            "Plaintext strings in the binary and the functions that use them.",
            {
                "contains": {"type": "string", "description": "case-insensitive substring filter"},
                "limit": {"type": "integer"},
                "offset": {"type": "integer"},
            },
        ),
        fn("xrefs", "Functions that reference a data address, or that call a function.", {"addr": _ADDR}, ("addr",)),
        fn(
            "read_bytes",
            "Hexdump of up to 256 bytes stored at an address, and the readable strings those bytes "
            "are part of, each one whole.",
            {"addr": _ADDR, "length": {"type": "integer"}},
            ("addr",),
        ),
        fn(
            "try_decode",
            "XOR-decodes bytes at an address with a key you propose (hex, 1 to 4 bytes) and shows the result. "
            "Use it to test a hypothesis about the key. A decoding counts as evidence for the report only "
            "with the key that extract_config found (key_confirmed in the result) and only for bytes near "
            "the table it found (the result says not_evidence otherwise).",
            {"addr": _ADDR, "length": {"type": "integer"}, "key": {"type": "string", "description": "hex, e.g. 22"}},
            ("addr", "key"),
        ),
        fn(
            "check_rule",
            "Compiles a YARA rule and runs it against the sample and about 400 clean system binaries. "
            "A rule that does not finish within the time limit is rejected.",
            {"rule": {"type": "string"}},
            ("rule",),
        ),
        fn(
            "submit_report",
            "Hands in the final report. It is checked automatically; fix it if rejected.",
            report,
            ("family", "confidence", "summary"),
        ),
    ]


NAMES = {t["function"]["name"] for t in schema()}


def content(name: str, r: dict) -> dict | None:
    """What in a tool's result is content of the sample, as {"strings", "code", "ports"}.

    A report may cite only this. Everything else in a result is the tool talking: field names,
    counts, offsets, lengths, arguments repeated back. None means the result holds no content, which
    is the case for tools that answer about structure (sizes, who calls what, a rule's verdict).

    The content must also be whole: where one piece of it starts and stops is never for the model
    to choose. The worker sees to that. It returns strings from their first byte to their last and
    code in whole lines, whatever window was asked for. A result it could not keep whole it marks
    not_evidence, and so it marks a decoding of bytes away from the config table: there the
    sample's own key, too, turns stored bytes into short strings that the sample does not hold."""

    def col(rows, key: str) -> list[str]:
        return [str(x[key]) for x in rows or [] if x.get(key) not in (None, "")]

    if r.get("not_evidence"):
        return None
    if name == "extract_config":
        rows = [e for g in ("entries", "other_decoded_strings", "credential_strings") for e in r.get(g) or []]
        return {"strings": col(rows, "text"), "ports": [e["port"] for e in rows if e.get("port")]}
    if name == "strings":
        return {"strings": col(r.get("strings"), "value")}
    if name == "network_indicators":
        consts = r.get("ipv4_constants_in_code")
        return {"strings": col(r.get("plaintext_strings"), "value") + col(consts, "ip"), "code": col(consts, "line")}
    if name == "search_code":
        return {"code": col(r.get("matches"), "line")}
    if name == "decompile":
        return {"code": [str(r.get("code", ""))]}
    if name == "read_bytes":  # the strings, not the hexdump: a dump stops where the model told it to
        return {"strings": [str(x) for x in r.get("strings") or []]}
    # A decoding counts only with the key the extractor found for this sample. Any other key is the
    # model's choice, and a chosen key can turn stored bytes into text the sample does not hold.
    if name == "try_decode" and r.get("key_confirmed"):
        return {"strings": [str(x) for x in r.get("decoded_strings") or []]}
    return None


def dispatch(name: str, args: dict, sha256: str) -> tuple[bool, str, dict | None]:
    """Runs one worker tool. Returns (ok, text for the model, the sample content in the result).
    An error carries no content: it repeats what the model sent."""
    if name not in NAMES or name == "submit_report":
        return False, f"ERROR: unknown tool {name!r}. Available: {', '.join(sorted(NAMES))}", None
    args = {k: v for k, v in args.items() if k != "why"}
    try:
        result = client.call(name, {**args, "sha256": sha256})
    except client.WorkerError as e:
        return False, f"ERROR: {e}", None
    return True, json.dumps(result, ensure_ascii=False), content(name, result)

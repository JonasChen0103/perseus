"""Checks a submitted report against what the tools actually returned.

The model's word is never enough: a value counts only if it appears verbatim in tool output from
this run, a cited function must exist, and the YARA rule must really compile and match.
"""
from __future__ import annotations

import json
import re

from . import client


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

    def add(kind: str, value: str, ok: bool, why: str = "") -> None:
        checks.append({"kind": kind, "value": str(value)[:200], "ok": bool(ok), "why": "" if ok else why})

    for kind, key in (("C2", "c2"), ("回報位址", "scan_receiver"), ("誘餌位址", "decoy_addresses")):
        for ep in report.get(key) or []:
            addr, port = str(ep.get("address", "")), ep.get("port")
            shown = f"{addr}:{port}" if port else addr
            if not _seen(addr, transcript):
                add(kind, shown, False, "位址沒有出現在任何工具輸出中")
            elif port and not _port_seen(int(port), transcript):
                add(kind, shown, False, "埠號沒有出現在工具輸出中")
            else:
                add(kind, shown, True)

    for kind, key in (("帳密字串", "credential_strings"), ("字串", "notable_strings")):
        for s in report.get(key) or []:
            add(kind, s, _seen(str(s), transcript), "沒有出現在任何工具輸出中")

    cited = [m["function"] for m in report.get("attack_methods") or [] if m.get("function")]
    if cited:
        try:
            known = call("known_functions", {"sha256": sha256, "addrs": cited})
        except client.WorkerError:
            known = {}
        for addr in cited:
            add("函式位址", addr, known.get(str(addr), False), "樣本裡沒有這個函式")

    rule = (report.get("yara_rule") or "").strip()
    if rule:
        try:
            r = call("check_rule", {"sha256": sha256, "rule": rule})
        except client.WorkerError as e:
            r = {"compiles": False, "error": str(e)}
        if not r.get("compiles"):
            add("偵測規則", "YARA", False, f"無法編譯：{r.get('error', '')}")
        elif not r.get("matches_sample"):
            add("偵測規則", "YARA", False, "沒有命中樣本")
        elif r.get("false_positives"):
            add("偵測規則", "YARA", False, f"誤判了乾淨檔案：{', '.join(r['false_positives'][:3])}")
        else:
            add("偵測規則", f"命中樣本，{r.get('clean_files_checked', 0)} 個乾淨檔案無誤判", True)

    return {"ok": all(c["ok"] for c in checks), "checks": checks}


def feedback(result: dict) -> str:
    """What the model is told when its report is rejected."""
    bad = [f"- {c['kind']} {c['value']!r}: {c['why']}" for c in result["checks"] if not c["ok"]]
    return ("Report REJECTED by automatic verification. These items are not supported by tool output:\n"
            + "\n".join(bad)
            + "\nRemove them or replace them with values copied exactly from a tool result, then call "
              "submit_report again.")


def demo() -> None:
    transcript = json.dumps({"entries": [{"text": "cnc.example.test", "port": 23}]})
    good = verify({"c2": [{"address": "cnc.example.test", "port": 23}]}, transcript, "0" * 64)
    assert good["ok"], good
    invented = verify({"c2": [{"address": "evil.example.net", "port": 23}]}, transcript, "0" * 64)
    assert not invented["ok"] and "evil.example.net" in feedback(invented)
    wrong_port = verify({"c2": [{"address": "cnc.example.test", "port": 2323}]}, transcript, "0" * 64)
    assert not wrong_port["ok"]
    print("verify ok")


if __name__ == "__main__":
    demo()

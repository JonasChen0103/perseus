"""STIX 2.1 export of a finished run, built from its event log.

Only what verification accepted goes in, plus the file's own identity: an address, a rule or a
technique the model reported but could not support is left out. Roles (which address is the C2)
are still the model's reading of the code, and the descriptions say so.

  python3 -m perseus.stix <run id>          prints the bundle
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import uuid

from . import verify
from .events import read_events, to_json

# The STIX 2.1 specification fixes this namespace so that the same observable gets the same id everywhere.
_SCO = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
_ARCH = {"ARM": "arm", "MIPS": "mips", "x86": "x86", "x86-64": "x86-64", "PowerPC": "powerpc", "SPARC": "sparc"}
_ROLE = {"c2": "command-and-control server", "scan_receiver": "scan report receiver"}
_HOW = "Found in the sample by static analysis; the role is the analysing model's reading of the code."


def _own(kind: str, *key: str) -> str:
    """An id for an object of ours. The specification asks for UUIDv4 here; deriving it from the run
    and the object's role keeps it the same every time the same run is exported."""
    return f"{kind}--{uuid.UUID(bytes=hashlib.sha256(':'.join(key).encode()).digest()[:16], version=4)}"


def _observable(kind: str, **props) -> dict:
    canonical = json.dumps(props, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{uuid.uuid5(_SCO, canonical)}", **props}


def bundle(events: list[dict], run_id: str) -> dict | None:
    """The run as a STIX 2.1 bundle, or None if it has no report."""
    sample = next((e for e in events if e.get("type") == "sample"), None)
    final = next((e for e in events if e.get("type") == "report"), None)
    if not sample or not final:
        return None
    report = final["report"]
    # Each check names the report item it is about ("c2/0"). An item is exported if its own check passed.
    passed = {c.get("at") for c in final["verification"]["checks"] if c["ok"]}
    m = re.match(r"(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)(\d\d)", run_id)
    when = "{}-{}-{}T{}:{}:{}.000Z".format(*m.groups()) if m else time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
    objects: list[dict] = []

    def made(kind: str, key: str, **props) -> str:
        """Adds an object of ours, once; the same run always gives it the same id."""
        obj = {
            "type": kind,
            "spec_version": "2.1",
            "id": _own(kind, run_id, key),
            "created": when,
            "modified": when,
            **props,
        }
        if all(o["id"] != obj["id"] for o in objects):  # e.g. the link to an address that has two roles
            objects.append(obj)
        return obj["id"]

    def link(source: str, verb: str, target: str) -> None:
        made("relationship", f"{source}:{verb}:{target}", relationship_type=verb, source_ref=source, target_ref=target)

    file = _observable("file", hashes={"SHA-256": sample["sha256"]})
    file["size"] = sample["size"]
    objects.append(file)
    mirai = report.get("family") in ("mirai", "mirai-variant")
    arch = _ARCH.get(sample.get("machine", ""))
    malware = made(
        "malware",
        "sample",
        name={"mirai": "Mirai", "mirai-variant": "Mirai variant"}.get(report.get("family"), "Unclassified ELF sample"),
        is_family=False,
        malware_types=["bot", "ddos"] if mirai else ["unknown"],
        sample_refs=[file["id"]],
        description="Linux ELF sample analysed statically by Perseus. The family is the analysing model's "
        "judgement. Every indicator in this bundle was checked against the sample.",
        **({"architecture_execution_envs": [arch]} if arch else {}),
    )

    for kind, key in verify.ENDPOINTS:
        if kind not in _ROLE:  # a decoy is there to mislead; it is not an indicator
            continue
        listed: set = set()
        for i, ep in enumerate(report.get(key) or []):
            addr, port = ep["address"], ep.get("port")
            if f"{key}/{i}" not in passed or (addr, port) in listed:
                continue
            sco = "ipv4-addr" if re.fullmatch(r"[0-9.]+", addr) else "domain-name"
            seen = _observable(sco, value=addr)
            if seen not in objects:
                objects.append(seen)
            # The same address on a second port is a second indicator and needs its own id. The
            # first keeps the id that earlier exports of this run gave it.
            again = f":{port}" if any(a == addr for a, _ in listed) else ""
            listed.add((addr, port))
            indicator = made(
                "indicator",
                f"{kind}:{addr}{again}",
                name=f"{_ROLE[kind]} {addr}" + (f":{port}" if port else ""),
                description=(f"TCP port {port}. " if port else "") + _HOW,
                indicator_types=["malicious-activity"],
                pattern=f"[{sco}:value = '{addr}']",
                pattern_type="stix",
                valid_from=when,
            )
            link(indicator, "indicates", malware)
            link(malware, "communicates-with", seen["id"])

    if report.get("yara_rule") and "yara_rule" in passed:
        rule = made(
            "indicator",
            "yara",
            name="YARA rule for this sample",
            indicator_types=["malicious-activity"],
            description="Compiles, matches the sample and matched none of the clean system binaries it was tried on.",
            pattern=report["yara_rule"],
            pattern_type="yara",
            valid_from=when,
        )
        link(rule, "indicates", malware)

    names = verify.techniques()
    ids = [item["id"] for item in report.get("mitre_attack") or []]
    for tid in dict.fromkeys(ids):
        if f"mitre_attack/{ids.index(tid)}" in passed and tid in names:
            pattern = made(
                "attack-pattern",
                tid,
                name=names[tid],
                external_references=[{"source_name": "mitre-attack", "external_id": tid}],
            )
            link(malware, "uses", pattern)

    creds = [s for i, s in enumerate(report.get("credential_strings") or []) if f"credential_strings/{i}" in passed]
    if creds:
        made(
            "note",
            "credentials",
            abstract="Credential strings built into the sample",
            content="\n".join(creds),
            object_refs=[malware],
        )

    made(
        "report",
        "report",
        name=f"Perseus analysis of {sample['sha256']}",
        report_types=["malware"],
        published=when,
        object_refs=[o["id"] for o in objects],
    )
    return {"type": "bundle", "id": _own("bundle", run_id), "objects": objects}


if __name__ == "__main__":
    run = sys.argv[1]
    print(to_json(bundle(read_events(run), run), indent=1))

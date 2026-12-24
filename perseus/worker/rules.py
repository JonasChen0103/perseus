"""A YARA rule tried on the sample and on clean files, within a time limit for all of it."""

from __future__ import annotations

import glob
import os
import time
from pathlib import Path

from .storage import unseal

try:
    import yara
except ImportError:  # only the worker image has it
    yara = None

BUDGET_S = 120  # one check_rule call, sample and clean files together; an ordinary rule needs a second or two


def scan(rules, sample: bytes) -> dict:
    """A compiled rule against the sample and the clean files, within BUDGET_S for all of it.

    The first scan that times out or fails ends the check and is reported. A file the rule did not
    finish on has not been shown to be clean, and with no limit on the whole a slow rule would
    keep the worker, which serves one request at a time, busy for an hour."""
    clean = [p for p in sorted(glob.glob("/usr/bin/*"))[:400] if os.path.isfile(p) and os.access(p, os.R_OK)]
    out = {"matches_sample": False, "clean_files_checked": 0, "false_positives": []}
    deadline = time.time() + BUDGET_S
    try:
        out["matches_sample"] = bool(rules.match(data=sample, timeout=min(30, BUDGET_S)))
        for p in clean:
            left = int(deadline - time.time())
            if left < 1:
                raise yara.TimeoutError
            if rules.match(filepath=p, timeout=min(10, left)) and len(out["false_positives"]) < 10:
                out["false_positives"].append(p)
            out["clean_files_checked"] += 1
    except yara.Error:
        out["timed_out"] = True
    return out


def check(source: str, stored: Path) -> dict:
    """What becomes of a rule given as text: whether it compiles, and if so what scan() finds with
    the sample that is kept masked in the file `stored`."""
    try:
        rules = yara.compile(source=source, includes=False)
    except yara.Error as e:
        return {"compiles": False, "error": str(e)[:400]}
    return {"compiles": True, **scan(rules, unseal(stored.read_bytes()))}

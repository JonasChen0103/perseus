"""A YARA rule has a time limit for the sample and the clean files together."""

import time
from types import SimpleNamespace

import pytest

from perseus.worker import rules

pytestmark = pytest.mark.worker

ELF = b"\x7fELF" + bytes(60)


@pytest.fixture(autouse=True)
def two_seconds(monkeypatch):
    monkeypatch.setattr(rules, "BUDGET_S", 2)


def test_rule_true_for_every_elf_but_slow_on_each_does_not_pass_as_free_of_false_positives():
    slow = "rule r { condition: filesize < 100 or for all i in (1..2147483647) : (uint8(0) == 0x7f) }"
    res = rules.scan(rules.yara.compile(source=slow), ELF)
    assert res["matches_sample"] and res.get("timed_out") and res["clean_files_checked"] < 300, res


def test_quick_rule_is_tried_on_all_the_clean_files():
    quick = "rule r { condition: filesize < 100 and uint8(0) == 0x7f }"
    res = rules.scan(rules.yara.compile(source=quick), ELF)
    assert res["matches_sample"] and "timed_out" not in res and res["clean_files_checked"] > 300, res
    assert not res["false_positives"], res


def test_time_limit_is_for_all_the_files_together_and_not_for_each(monkeypatch):
    """A rule that is quick on every file has still run out of time once the whole has taken too
    long. Here the clock jumps to the limit as soon as the sample has been scanned."""
    start = time.time()
    clock = iter([start])
    monkeypatch.setattr(rules, "time", SimpleNamespace(time=lambda: next(clock, start + rules.BUDGET_S)))
    quick = "rule r { condition: filesize < 100 and uint8(0) == 0x7f }"
    res = rules.scan(rules.yara.compile(source=quick), ELF)
    assert res.get("timed_out") and res["clean_files_checked"] == 0, res

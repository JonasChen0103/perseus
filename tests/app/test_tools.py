"""What of a tool's result counts as content of the sample."""

import pytest

from perseus import tools, verify

from .scripted import FAKE, FAKE_PORT


@pytest.mark.parametrize(
    "tool, result",
    [
        ("decompile", {"code": f"x {FAKE_PORT}"}),
        ("try_decode", {"decoded_strings": [FAKE], "key_confirmed": True}),
    ],
)
def test_what_the_worker_marks_as_not_evidence_is_not_counted(tool, result):
    """Whichever tool it comes from."""
    assert tools.content(tool, result) and tools.content(tool, {**result, "not_evidence": "cut"}) is None


def test_names_of_system_calls_are_the_tools_own_words_and_no_evidence():
    """The decompiled code counts and nothing beside it: "connect" is in no part of the sample."""
    code = "  (*(code *)PTR_FUN_00084f20)(fd,addr,0x10);\n"
    known = [{"written": "PTR_FUN_00084f20", "function": "0x55060", "is": "connect"}]
    seen = tools.content("decompile", {"function": "0x2a6e0", "is": "socket", "known_calls": known, "code": code})
    assert seen == {"code": [code]}
    assert tools.content("list_functions", {"functions": [{"addr": "0x55060", "is": "connect"}]}) is None
    cited = {"notable_strings": ["connect", "socket", "PTR_FUN_00084f20"]}
    checks = verify.verify(cited, {"strings": [], "ports": [], **seen}, "0" * 64)["checks"]
    assert [c["ok"] for c in checks] == [False, False, True], checks


def test_model_is_told_that_the_field_exists():
    described = {t["function"]["name"]: t["function"]["description"] for t in tools.schema()}
    assert "known_calls" in described["decompile"]

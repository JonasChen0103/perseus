"""The read-only tools on a made-up sample: whatever window a read asks for, it never cuts a string
or a line of code, and a decoding counts only with the sample's own key near its own table."""

import pytest

from perseus.worker import ToolError, mirai, tools
from perseus.worker.dump import clip


def test_read_gives_strings_whole_or_not_at_all(made, quiet):
    at = made.at
    assert tools.t_read_bytes({**at, "addr": "0x1006", "length": 4}, quiet)["strings"] == [made.host]
    # too long to follow
    assert tools.t_read_bytes({**at, "addr": hex(made.long + 1500), "length": 8}, quiet)["strings"] == []
    assert [
        tools.t_read_bytes({**at, "addr": a, "length": 4}, quiet)["strings"] for a in ("0x9001", "0x9006", "0x9012")
    ] == [[], [], ["next.example"]], "a string that runs from one block into the next was given in part"


def test_decoding_is_evidence_with_the_key_the_extractor_found_and_near_its_table(made, quiet):
    """The key here is the letter T."""
    at = made.at
    decoded = tools.t_try_decode({**at, "addr": hex(made.table + 4), "length": 4, "key": "54"}, quiet)
    assert decoded["decoded_strings"] == [made.host] and decoded["key_confirmed"], decoded
    assert "not_evidence" not in decoded and "'T'" in decoded["note"], decoded
    other = tools.t_try_decode({**at, "addr": hex(made.table + 4), "length": 4, "key": "55"}, quiet)
    assert not other["key_confirmed"]
    far = tools.t_try_decode({**at, "addr": hex(made.long + 3001), "length": 4, "key": "54"}, quiet)
    assert far["decoded_strings"] == ["far.example.test"] and far["key_confirmed"] and far["not_evidence"], far


def test_table_is_the_entries_and_credentials_the_extractor_listed(made, quiet):
    """Wherever those lie, and not the other strings it decoded. A read counts if both its ends are
    near, so neither of the two long ones does: the first starts near the table, the second ends near it."""
    at = made.at
    listed = tools.t_try_decode({**at, "addr": hex(made.creds), "length": 4, "key": "54"}, quiet)
    assert listed["decoded_strings"] == ["root"] and "not_evidence" not in listed, listed
    for start in (made.long + mirai.TABLE_MARGIN - 200, made.table - mirai.TABLE_MARGIN - 100):
        decoded = tools.t_try_decode({**at, "addr": hex(start), "length": 512, "key": "54"}, quiet)
        assert decoded["not_evidence"], hex(start)


def test_string_cut_at_400_characters_keeps_no_half_word(made, quiet):
    assert tools.t_strings(made.at, quiet)["strings"][0]["value"] == "a "


def test_decompile_gives_whole_lines(made, quiet):
    at = {**made.at, "addr": "0x2000"}
    first = tools.t_decompile({**at, "offset": 12}, quiet)  # 12 is inside the function's name
    assert first["code"].startswith("void FUN_00001276") and first["code"].endswith("a = 1;\n"), first["code"][-40:]
    assert "not_evidence" not in first
    second = tools.t_decompile({**at, "offset": int(first["truncated"].rsplit("=", 1)[1])}, quiet)
    assert second["not_evidence"] and len(second["code"]) == tools.MAX_CODE  # one line longer than a call returns
    third = tools.t_decompile({**at, "offset": int(second["truncated"].rsplit("=", 1)[1])}, quiet)
    assert third["not_evidence"] and third["code"].endswith(";\n}\n") and "truncated" not in third, third


def test_text_is_cut_at_the_end_of_a_word():
    assert clip("see evil.example.org now", 12) == "see " and clip("short", 12) == "short"


@pytest.mark.parametrize("parse", [lambda v: tools._int({"n": v}, "n", 1, 0, 9), tools._addr], ids=["_int", "_addr"])
@pytest.mark.parametrize("value", [float("inf"), float("nan"), None])
def test_no_number_is_the_callers_mistake_and_not_ours(parse, value):
    with pytest.raises(ToolError):
        parse(value)

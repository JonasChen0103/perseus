"""Verification of a report against what the tools showed. None of these reports makes it ask the worker."""

import pytest

from perseus.verify import feedback, verify

SHA = "0" * 64
EVIDENCE = {
    "strings": ["cnc.example.test", "root", "Host:\r\n10.20.30.40\tgw.example.test"],
    "code": ["  local_18.sin_port = 0x5000;"],
    "ports": [23],
}
PASSING = {"compiles": True, "matches_sample": True, "false_positives": [], "clean_files_checked": 3}


def why(report: dict, evidence: dict = EVIDENCE) -> list[str]:
    return [c["why"] for c in verify(report, evidence, SHA)["checks"]]


def test_address_must_have_been_seen_whole():
    assert why({"c2": [{"address": "cnc.example.test", "port": 23}]}) == [""]
    invented = verify({"c2": [{"address": "evil.example.net", "port": 23}]}, EVIDENCE, SHA)
    assert not invented["ok"] and invented["checks"][0]["why"] == "address_not_seen"
    assert "evil.example.net" in feedback(invented)
    assert why({"c2": [{"address": "10.20.30.40"}, {"address": "gw.example.test"}]}) == ["", ""]  # after \n and \t


def test_one_address_and_port_has_one_role():
    """Which role is the model's reading. That it gave two is plain from the report alone."""
    cnc, gw = {"address": "cnc.example.test", "port": 23}, {"address": "gw.example.test"}
    assert why({"c2": [cnc], "scan_receiver": [cnc]}) == ["two_roles", "two_roles"]
    assert why({"c2": [gw], "decoy_addresses": [gw]}) == ["two_roles", "two_roles"]
    # a host name reads the same in any case: the first is refused for its second role, the second for its spelling
    assert why({"c2": [gw], "decoy_addresses": [{"address": "GW.example.test"}]}) == ["two_roles", "address_not_seen"]
    told = verify({"c2": [cnc], "decoy_addresses": [cnc]}, EVIDENCE, SHA)
    assert not told["ok"] and "two roles" in feedback(told)
    # the same host on another port is another service, and twice in one list is no contradiction
    assert why({"c2": [cnc], "scan_receiver": [{"address": "cnc.example.test", "port": 80}]}) == ["", ""]
    assert why({"c2": [cnc, cnc]}) == ["", ""]


def test_port_must_be_in_the_table_or_in_the_code():
    assert why({"c2": [{"address": "cnc.example.test", "port": 2323}]}) == ["port_not_seen"]
    assert why({"c2": [{"address": "cnc.example.test", "port": 80}]}) == [""]  # htons(80) in the code


def test_nothing_checkable_is_not_a_verified_report():
    empty = verify({"family": "mirai", "confidence": "high", "summary": "A Mirai bot."}, EVIDENCE, SHA)
    assert not empty["ok"] and [c["why"] for c in empty["checks"]] == ["nothing_checked"]


def test_address_in_the_prose_is_still_checked():
    told = verify({"summary": "The C2 is 203.0.113.7. It also uses 10.20.30.40."}, EVIDENCE, SHA)
    assert [(c["kind"], c["value"]) for c in told["checks"]] == [("text", "203.0.113.7")], told


def test_piece_of_a_real_value_is_not_the_value():
    assert why({"c2": [{"address": "example.test"}]}) == ["address_not_seen"]
    assert why({"credential_strings": ["roo", "root"]}) == ["not_seen", ""]


def test_two_values_that_tools_showed_apart_are_not_one_value():
    """A string may hold a line break of its own."""
    assert why({"credential_strings": ["cnc.example.test\nroot", "Host:\r\n10.20.30.40"]}) == ["not_seen", ""]


@pytest.mark.parametrize("junk", ["a", "1", "cnc", "http://cnc.example.test/"])
def test_address_is_a_bare_ipv4_address_or_host_name(junk):
    assert why({"c2": [{"address": junk}]}) == ["bad_address"]


def test_four_numbers_with_dots_are_not_always_an_address():
    """Even when the sample holds exactly that text."""
    odd = {"strings": ["999.999.999.999", "\uff11.\uff12.\uff13.\uff14"], "code": [], "ports": []}
    for junk in odd["strings"]:
        assert why({"c2": [{"address": junk}]}, odd) == ["bad_address"], junk
    # nor is it one in free text when its digits are those of another script: that leaves no check behind
    assert why({"summary": "C2: \uff11.\uff12.\uff13.\uff14", "credential_strings": ["root"]}) == [""]


@pytest.mark.parametrize(
    "whole, part",
    [("10.20.30.40", "10.20.30"), ("cnc.example.test", "cnc.example"), ("evil.example.org", "example.org")],
)
def test_end_of_a_sentence_and_an_escape_in_c_are_not_part_of_the_word_next_to_them(whole, part):
    edges = {
        "strings": ["connecting to 10.20.30.40.", "resolve cnc.example.test."],
        "code": ['  send(fd,"GET / HTTP/1.1\\r\\nHost: \\nevil.example.org\\r\\n",0x20);'],
        "ports": [],
    }
    assert why({"c2": [{"address": whole}], "notable_strings": [part]}, edges) == ["", "not_seen"]


@pytest.mark.parametrize(
    "port, verdict", [(33445, ""), (53, ""), (48101, ""), (2, "port_not_seen"), (6725, "port_not_seen")]
)
def test_port_in_a_socket_address_written_as_one_constant(port, verdict):
    """On either byte order, and a port shown as a negative short."""
    stores = {
        "strings": ["cnc.example.test"],
        "ports": [],
        "code": ["  local_60 = 0xa5820002;", "  local_28 = 0x20035;", "  local_1a = -0x1a45;"],
    }
    assert why({"c2": [{"address": "cnc.example.test", "port": port}]}, stores) == [verdict]


def test_address_is_checked_wherever_free_text_is_shown():
    """The name of an attack method, the rule's meta values and its comments."""
    told = verify(
        {
            "c2": [{"address": "cnc.example.test"}],
            "attack_methods": [{"name": "SYN flood against 203.0.113.7:6667", "evidence": "x"}],
            "yara_rule": 'rule r { meta: c2 = "198.51.100.9:23" condition: true } // also 10.20.30.40',
        },
        EVIDENCE,
        SHA,
        call=lambda *a: PASSING,
    )
    assert [(c["kind"], c["value"], c.get("detail")) for c in told["checks"] if not c["ok"]] == [
        ("rule", "YARA", "198.51.100.9"),
        ("text", "203.0.113.7", None),
    ], told


def test_rule_whose_scan_did_not_finish_is_not_a_rule_without_false_positives():
    slow = verify(
        {"yara_rule": "rule r { condition: true }"}, EVIDENCE, SHA, call=lambda *a: {**PASSING, "timed_out": True}
    )
    assert [c["why"] for c in slow["checks"]] == ["rule_slow"] and "time limit" in feedback(slow), slow


def test_report_cannot_be_made_checkable_with_a_blank():
    """Blanks are in every tool output."""
    assert why({"summary": "The C2 is evil.example.org", "credential_strings": ["\n", " ", "x"]}) == ["bad_shape"]


def test_other_shapes_are_read_where_that_takes_no_guessing_and_rejected_otherwise():
    assert why({"c2": {"address": "cnc.example.test"}}) == [""]
    assert why({"c2": ["cnc.example.test:23"]}) == [""]
    assert why({"c2": [{"address": "cnc.example.test", "port": "23/tcp"}]}) == ["bad_shape"]
    assert why({"yara_rule": ["rule x { condition: true }"]}) == ["bad_shape"]
    assert why({"attack_methods": ["udp flood"]}) == ["nothing_checked"]


@pytest.mark.parametrize("digits", ["\u00b2", "9" * 5000, "\uff12\uff13"])
def test_port_of_digits_that_are_no_number(digits):
    """isdigit() is true for all three, int() fails on two."""
    assert why({"c2": [{"address": "cnc.example.test", "port": digits}]}) == ["bad_shape"]


@pytest.mark.parametrize(
    "prose", ["the_real_c2_is_evil.example.org_00401276", "0x4_0_1_2_7_6", "\uff10\uff10401276", "FUN_zzzz"]
)
def test_function_field_holds_an_address_and_nothing_else(prose):
    """Prose there would stand beside the check's mark."""
    report = {"c2": ["cnc.example.test"], "attack_methods": [{"name": "x", "function": prose}]}
    assert why(report) == ["bad_shape", ""]


def test_each_check_says_which_item_of_the_report_it_is_about():
    report = {"c2": ["evil.example.net", "cnc.example.test"], "credential_strings": ["root"]}
    placed = verify(report, EVIDENCE, SHA)["checks"]
    assert [(c.get("at"), c["ok"]) for c in placed] == [
        ("c2/0", False),
        ("c2/1", True),
        ("credential_strings/0", True),
    ], placed


JUNK = [
    None,
    0,
    1.5,
    True,
    "x",
    [],
    {},
    [None],
    [1],
    ["x"],
    [[]],
    [{}],
    [{"address": 5}],
    {"address": []},
    [{"address": "a", "port": -1}],
    [{"name": 3}],
    [{"name": "n", "function": 7}],
    [{"id": 1498}],
]
FIELDS = [
    "family",
    "summary",
    "yara_rule",
    "c2",
    "scan_receiver",
    "decoy_addresses",
    "credential_strings",
    "notable_strings",
    "differences_from_stock_mirai",
    "attack_methods",
    "mitre_attack",
]


@pytest.mark.parametrize("key", FIELDS)
def test_no_value_in_a_field_breaks_verification(key):
    for value in JUNK:
        verify({key: value}, EVIDENCE, SHA, call=lambda *a: {})  # must not raise


def test_report_that_is_not_even_an_object_does_not_break_it():
    verify("not even an object", EVIDENCE, SHA)


def test_one_function_written_wrongly_does_not_take_the_others_down_with_it():
    table = {"0x401276": True, "FUN_00401000": False}
    methods = [{"name": "a", "function": "0x401276"}, {"name": "b", "function": "FUN_00401000"}]
    cited = verify(
        {"attack_methods": methods}, EVIDENCE, SHA, call=lambda tool, args: {a: table[a] for a in args["addrs"]}
    )
    assert [c["ok"] for c in cited["checks"]] == [True, False], cited


def test_attack_id_must_be_one_mitre_lists_and_the_name_shown_is_mitres():
    report = {"mitre_attack": [{"id": "t1498.001", "evidence": "flood"}, "T9999", {"id": "T1498.001"}]}
    mapped = verify(report, EVIDENCE, SHA)
    assert [(c["value"], c["why"]) for c in mapped["checks"]] == [("T1498.001", ""), ("T9999", "no_technique")], mapped
    assert mapped["report"]["mitre_attack"][0]["name"] == "Network Denial of Service: Direct Network Flood"

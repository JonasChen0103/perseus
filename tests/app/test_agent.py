"""The limits of one run."""

from perseus import agent


def test_run_may_make_three_times_as_many_tool_calls_as_it_has_turns():
    assert agent.MAX_CALLS == 3 * agent.MAX_STEPS, "the README gives the limit as three times the turns"

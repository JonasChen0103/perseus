"""The run log: one event to a line, in JSON that every parser reads."""

from perseus import events


def test_number_that_json_cannot_hold_is_written_as_null(strict_json):
    """Should such a number reach an event all the same: an endpoint's token counts, for one."""
    log = events.EventLog("nan")
    log.emit({"type": "say", "tok_s": float("nan"), "seen": [float("inf")]})
    assert strict_json(log.path.read_text(encoding="utf-8"))["seen"] == [None]

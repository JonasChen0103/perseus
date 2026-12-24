"""What of a tool's result counts as content of the sample."""

import pytest

from perseus import tools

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

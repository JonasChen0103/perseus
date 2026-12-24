"""The STIX export where it needs no worker: from the command line, and of a log that is no run."""

import os
import subprocess
import sys
from pathlib import Path

import perseus
from perseus import stix


def test_export_from_the_command_line_is_written_like_the_one_the_viewer_gets(runs, odd_log, strict_json):
    cli = subprocess.run(
        [sys.executable, "-m", "perseus.stix", odd_log],
        capture_output=True,
        cwd=Path(perseus.__file__).parents[1],
        env={**os.environ, "PERSEUS_RUNS": str(runs)},
    )
    assert cli.returncode == 0, cli.stderr[-300:]
    assert strict_json(cli.stdout)["type"] == "bundle"


def test_log_without_a_report_gives_no_export():
    assert stix.bundle([{"i": 0}], "old") is None

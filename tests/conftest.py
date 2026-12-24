"""Shared by every test. Which tests run where is said by their markers, see pyproject.toml."""

import shutil

import pytest


@pytest.fixture(scope="session", autouse=True)
def nothing_left_behind(tmp_path_factory):
    """pytest keeps the folder its temporary files were in. In the containers the few places that
    can be written to are not for keeping, so it goes when the tests are over."""
    yield
    shutil.rmtree(tmp_path_factory.getbasetemp(), ignore_errors=True)

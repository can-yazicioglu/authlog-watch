"""Fixtures shared by the tests."""

from __future__ import annotations

import time
from typing import Callable, Iterator

import pytest


@pytest.fixture
def local_zone(monkeypatch: pytest.MonkeyPatch) -> Iterator[Callable[[str], None]]:
    """Set the local time zone for a test, given as a POSIX ``TZ`` value
    such as ``UTC0``, which needs no time zone database.

    The zone the tests run in is restored afterwards. Platforms without
    ``time.tzset`` skip the test.
    """
    if not hasattr(time, "tzset"):
        pytest.skip("the local time zone can only be set where time.tzset exists")

    def set_zone(value: str) -> None:
        monkeypatch.setenv("TZ", value)
        time.tzset()

    yield set_zone
    monkeypatch.undo()
    time.tzset()

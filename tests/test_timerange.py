"""Tests for authlog_watch.timerange."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest

from authlog_watch.models import EventType, LogEvent
from authlog_watch.timerange import events_in_range, parse_time

NOW = datetime(2026, 1, 12, 6, 30, 15)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-01-12", datetime(2026, 1, 12)),
        ("2026-01-12T03:15", datetime(2026, 1, 12, 3, 15)),
        ("2026-01-12 03:15", datetime(2026, 1, 12, 3, 15)),
        ("2026-01-12t03:15", datetime(2026, 1, 12, 3, 15)),
        ("2026-01-12T03:15:20", datetime(2026, 1, 12, 3, 15, 20)),
        ("2026-01-12 03:15:20.5", datetime(2026, 1, 12, 3, 15, 20, 500000)),
        ("2026-01-12T03:15:20.123456", datetime(2026, 1, 12, 3, 15, 20, 123456)),
        ("2024-02-29T23:59:59", datetime(2024, 2, 29, 23, 59, 59)),
        ("  2026-01-12T03:15  ", datetime(2026, 1, 12, 3, 15)),
    ],
)
def test_dates_and_times_are_read_as_local_time(text: str, expected: datetime) -> None:
    """A date means its midnight, and a time can stop at minutes, seconds or a fraction."""
    assert parse_time(text, NOW) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("now", NOW),
        ("today", datetime(2026, 1, 12)),
        ("yesterday", datetime(2026, 1, 11)),
        ("Today", datetime(2026, 1, 12)),
        ("YESTERDAY", datetime(2026, 1, 11)),
    ],
)
def test_keywords_count_from_now(text: str, expected: datetime) -> None:
    """today and yesterday mean their midnight, in any letter case."""
    assert parse_time(text, NOW) == expected


def test_yesterday_crosses_into_the_previous_year() -> None:
    """On New Year's Day, yesterday is the last day of the year before."""
    assert parse_time("yesterday", datetime(2027, 1, 1, 0, 5)) == datetime(2026, 12, 31)


@pytest.mark.parametrize(
    ("text", "seconds"),
    [
        ("90s", 90),
        ("30m", 30 * 60),
        ("2h", 2 * 3600),
        ("7d", 7 * 86400),
        ("2w", 14 * 86400),
        ("1h30m", 90 * 60),
        ("1d12h", 36 * 3600),
        ("0m", 0),
        ("12345678901s", 12345678901),
    ],
)
def test_spans_count_back_from_now(text: str, seconds: int) -> None:
    """A span is a number and a unit, or several, before now."""
    assert parse_time(text, NOW) == NOW - timedelta(seconds=seconds)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "soon",
        "-1h",
        "+1h",
        "1H",
        "1M",
        "1h 30m",
        "1.5h",
        "h",
        "2026-1-12",
        "2026-01-12T3:15",
        "2026-01-12T03",
        "2026-01-12T03:15:2",
        "2026-01-12T03:15:20.1234567",
        "20260112",
        "Jan 12 03:15:00",
        "2026-01-12x",
        "1234567890123s",
    ],
)
def test_other_text_is_refused_with_the_forms_it_can_take(text: str) -> None:
    """Anything else raises ValueError naming the value and the accepted forms."""
    with pytest.raises(ValueError) as error:
        parse_time(text, NOW)
    assert repr(text) in str(error.value)
    assert "30m" in str(error.value)


@pytest.mark.parametrize(
    "text", ["2026-02-30", "2026-13-01", "0000-01-01", "2026-01-12T24:00", "2026-01-12T03:60", "2025-02-29"]
)
def test_impossible_dates_are_refused(text: str) -> None:
    """A date or time that does not exist raises ValueError instead of rolling over."""
    with pytest.raises(ValueError, match="not a real date and time"):
        parse_time(text, NOW)


@pytest.mark.parametrize(
    "text",
    ["2026-01-12T03:15Z", "2026-01-12T03:15:00z", "2026-01-12T03:15:00+03:00", "2026-01-12 03:15-0500"],
)
def test_utc_offsets_are_refused(text: str) -> None:
    """The log's offsets are discarded, so an offset here would be ignored: refuse it."""
    with pytest.raises(ValueError, match="UTC offset"):
        parse_time(text, NOW)


@pytest.mark.parametrize("text", ["999999999999w", "9999999999d", "9999999999h", "999999999999s"])
def test_spans_beyond_the_earliest_date_are_refused(text: str) -> None:
    """A span reaching back before year 1 raises ValueError, not OverflowError."""
    with pytest.raises(ValueError, match="further than a date can go"):
        parse_time(text, NOW)


def test_yesterday_before_the_earliest_date_is_refused() -> None:
    """On the first day a date can hold, there is no yesterday."""
    with pytest.raises(ValueError, match="further than a date can go"):
        parse_time("yesterday", datetime(1, 1, 1, 5, 0))
    assert parse_time("today", datetime(1, 1, 1, 5, 0)) == datetime(1, 1, 1)


def _event(hour: int, minute: int, second: int = 0) -> LogEvent:
    return LogEvent(
        timestamp=datetime(2026, 1, 12, hour, minute, second),
        event_type=EventType.FAILED_PASSWORD,
        username="root",
        source_ip="203.0.113.44",
        port=51234,
        raw_line="<test>",
    )


EVENTS = [_event(3, 0), _event(3, 15), _event(3, 15, 1), _event(3, 30)]


def test_since_keeps_events_at_its_time_and_after() -> None:
    assert events_in_range(EVENTS, datetime(2026, 1, 12, 3, 15), None) == EVENTS[1:]


def test_until_leaves_out_events_at_its_time() -> None:
    assert events_in_range(EVENTS, None, datetime(2026, 1, 12, 3, 15)) == EVENTS[:1]


def test_adjacent_ranges_share_no_event() -> None:
    """Splitting a log at one time puts every event in exactly one part."""
    split = datetime(2026, 1, 12, 3, 15)
    earlier = events_in_range(EVENTS, None, split)
    later = events_in_range(EVENTS, split, None)
    assert earlier + later == EVENTS


def test_both_bounds_and_no_bounds() -> None:
    since, until = datetime(2026, 1, 12, 3, 0), datetime(2026, 1, 12, 3, 30)
    assert events_in_range(EVENTS, since, until) == EVENTS[:3]
    assert events_in_range(EVENTS, None, None) == EVENTS
    assert events_in_range(iter(EVENTS), since, None) == EVENTS

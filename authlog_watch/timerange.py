"""Time ranges that limit a scan, as given to ``--since`` and ``--until``.

A time is read as local wall-clock time, the same way the parser keeps the
timestamps of the log (see :func:`authlog_watch.parser._parse_rfc3339`), so a
range compares directly with the events of a single host's log.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Iterable

from authlog_watch.models import LogEvent

# A date, optionally followed by a time to the minute, the second or a
# fraction of a second, separated by "T", "t" or a space as RFC 3339 allows.
_ABSOLUTE_RE = re.compile(
    r"(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"(?:[Tt ](?P<hour>\d{2}):(?P<minute>\d{2})"
    r"(?::(?P<second>\d{2})(?:\.(?P<fraction>\d{1,6}))?)?)?"
)

# A UTC offset written after a time, which a range does not take, see
# parse_time.
_OFFSET_RE = re.compile(r"[Zz]|[+-]\d{2}:?\d{2}")

# A span of time before now, such as "90s", "30m", "2h", "7d", "2w" or
# "1h30m". Twelve digits hold every span that a date can reach back, even in
# seconds, so a longer number is refused as malformed.
_SPAN_RE = re.compile(r"(?:\d{1,12}[smhdw])+")
_SPAN_PART_RE = re.compile(r"(\d{1,12})([smhdw])")
_SECONDS_PER_UNIT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

_FORMS = (
    "a date and time such as 2026-01-12T03:15, a span before now "
    "such as 30m, 2h or 7d, today, yesterday or now"
)


def parse_time(text: str, now: datetime) -> datetime:
    """Turn a ``--since`` or ``--until`` value into a naive local ``datetime``.

    The value can be a date (``2026-01-12``, meaning its midnight), a date and
    time (``2026-01-12T03:15``, ``2026-01-12 03:15:20`` or with a fraction of
    a second), a span of time before ``now`` (a number and one of ``s``,
    ``m``, ``h``, ``d`` or ``w``, such as ``30m``, ``7d`` or ``1h30m``), or
    one of ``today`` and ``yesterday``, meaning their midnight, and ``now``.

    A UTC offset such as ``Z`` or ``+03:00`` is refused. The parser discards
    the offsets of RFC 3339 log lines and compares wall-clock times, so an
    offset here would look meaningful but be ignored all the same.

    Raises ``ValueError`` with a message naming the value when it has none of
    these forms or does not name a real date and time.
    """
    value = text.strip()
    keyword = value.lower()
    if keyword == "now":
        return now
    if keyword in ("today", "yesterday"):
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return midnight if keyword == "today" else _back(midnight, timedelta(days=1), text)

    if _SPAN_RE.fullmatch(value):
        seconds = sum(
            int(amount) * _SECONDS_PER_UNIT[unit] for amount, unit in _SPAN_PART_RE.findall(value)
        )
        try:
            span = timedelta(seconds=seconds)
        except OverflowError:
            raise ValueError(f"{text!r} reaches back further than a date can go") from None
        return _back(now, span, text)

    match = _ABSOLUTE_RE.match(value)
    if match is None:
        raise ValueError(f"{text!r} is not {_FORMS}")
    rest = value[match.end():]
    if rest and match.group("hour") is not None and _OFFSET_RE.fullmatch(rest):
        raise ValueError(
            f"{text!r} has a UTC offset. Give the local time the log was written "
            "in, without an offset"
        )
    if rest:
        raise ValueError(f"{text!r} is not {_FORMS}")

    fraction = match.group("fraction") or ""
    try:
        return datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour") or 0),
            int(match.group("minute") or 0),
            int(match.group("second") or 0),
            int((fraction + "000000")[:6]),
        )
    except ValueError:
        raise ValueError(f"{text!r} is not a real date and time") from None


def _back(moment: datetime, span: timedelta, text: str) -> datetime:
    """Return ``span`` before ``moment``, or raise ValueError naming ``text``
    when that is before the earliest date.
    """
    try:
        return moment - span
    except OverflowError:
        raise ValueError(f"{text!r} reaches back further than a date can go") from None


def events_in_range(
    events: Iterable[LogEvent],
    since: datetime | None,
    until: datetime | None,
) -> list[LogEvent]:
    """Return the events at or after ``since`` and before ``until``, in order.

    Either bound can be ``None`` to leave that side open. ``until`` itself is
    left out, so consecutive ranges such as ``yesterday`` to ``today`` and
    ``today`` to ``now`` never share an event.
    """
    return [
        event
        for event in events
        if (since is None or event.timestamp >= since)
        and (until is None or event.timestamp < until)
    ]

"""Tests for authlog_watch.parser."""

from __future__ import annotations

import dataclasses
import json
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from authlog_watch.models import EventType, LogEvent
from authlog_watch.parser import parse_line, parse_lines, parse_log

DATA_DIR = Path(__file__).parent / "data"


def _failed_attempts_by_ip(events: list[LogEvent]) -> Counter[str]:
    """Count the failed attempts of each source address that made any."""
    counts: Counter[str] = Counter()
    for event in events:
        counts[event.source_ip] += event.failed_attempts
    return +counts


def test_failed_password_for_invalid_user() -> None:
    """'Failed password for invalid user X' is parsed as FAILED_PASSWORD."""
    line = (
        "Jan 12 03:14:02 host sshd[2211]: Failed password for invalid user "
        "admin from 203.0.113.44 port 51234 ssh2"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.username == "admin"
    assert event.source_ip == "203.0.113.44"
    assert event.port == 51234
    assert event.is_failure is True
    assert event.is_success is False


def test_failed_password_for_known_user() -> None:
    """'Failed password for X' (no 'invalid user') is also FAILED_PASSWORD."""
    line = (
        "Jan 12 03:14:03 host sshd[2211]: Failed password for root "
        "from 203.0.113.44 port 51234 ssh2"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.FAILED_PASSWORD
    assert event.username == "root"


def test_accepted_password() -> None:
    """'Accepted password for X' is parsed as ACCEPTED_PASSWORD."""
    line = (
        "Jan 12 03:14:04 host sshd[2212]: Accepted password for can "
        "from 192.168.1.30 port 44122 ssh2"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.ACCEPTED_PASSWORD
    assert event.username == "can"
    assert event.is_success is True
    assert event.is_failure is False


def test_accepted_publickey() -> None:
    """'Accepted publickey for X ...: RSA ...' is parsed as ACCEPTED_PUBLICKEY."""
    line = (
        "Jan 12 03:14:05 host sshd[2213]: Accepted publickey for can "
        "from 192.168.1.30 port 44130 ssh2: RSA SHA256:abc123"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.ACCEPTED_PUBLICKEY
    assert event.username == "can"
    assert event.port == 44130
    assert event.is_success is True


def test_invalid_user() -> None:
    """'Invalid user X from IP port P' (no 'from' before IP is still present,
    but there is no 'Failed password' and no 'ssh2') is parsed as INVALID_USER.
    """
    line = "Jan 12 03:14:06 host sshd[2214]: Invalid user oracle from 203.0.113.44 port 51260"
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.INVALID_USER
    assert event.username == "oracle"
    assert event.is_failure is True


def test_connection_closed_preauth() -> None:
    """'Connection closed by authenticating user X IP port P [preauth]' has
    no 'from' keyword before the IP, and must still parse correctly.
    """
    line = (
        "Jan 12 03:14:07 host sshd[2215]: Connection closed by authenticating "
        "user root 203.0.113.44 port 51262 [preauth]"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert event.event_type is EventType.CONNECTION_CLOSED_PREAUTH
    assert event.username == "root"
    assert event.source_ip == "203.0.113.44"
    assert event.port == 51262
    assert event.is_failure is True


def test_sudo_line_is_ignored() -> None:
    """Lines from processes other than sshd (e.g. sudo) return None."""
    line = (
        "Jan 12 03:14:08 host sudo: can : TTY=pts/0 ; PWD=/home/can ; "
        "USER=root ; COMMAND=/usr/bin/whoami"
    )
    assert parse_line(line, default_year=2026) is None


def test_garbage_returns_none() -> None:
    """Lines that are not recognisable log lines at all return None."""
    assert parse_line("this is not a log line", default_year=2026) is None
    assert parse_line("", default_year=2026) is None


def test_sshd_line_with_unrecognised_message_returns_none() -> None:
    """An sshd line whose message body doesn't match any known shape is
    ignored rather than raising.
    """
    line = "Jan 12 03:14:09 host sshd[2216]: some brand new message format"
    assert parse_line(line, default_year=2026) is None


def test_truncated_sshd_line_does_not_crash() -> None:
    """A truncated message body must not raise, only return None."""
    line = "Jan 12 03:14:10 host sshd[2217]: Failed password for"
    assert parse_line(line, default_year=2026) is None


def test_rfc3339_timestamp_format() -> None:
    """RFC 3339 timestamps, as written by rsyslog/systemd, are parsed."""
    line = (
        "2026-01-12T03:14:02.123456+00:00 host sshd[2211]: Failed password "
        "for root from 203.0.113.44 port 51234 ssh2"
    )
    event = parse_line(line)
    assert event is not None
    assert event.timestamp == datetime(2026, 1, 12, 3, 14, 2, 123456)


def test_rfc3339_timestamp_with_z_suffix() -> None:
    """RFC 3339 timestamps may use a bare 'Z' instead of '+00:00'."""
    line = (
        "2026-01-12T03:14:02Z host sshd[2211]: Accepted password "
        "for can from 192.168.1.30 port 44122 ssh2"
    )
    event = parse_line(line)
    assert event is not None
    assert event.timestamp == datetime(2026, 1, 12, 3, 14, 2)


def test_syslog_timestamp_uses_default_year() -> None:
    """A traditional syslog timestamp with no year uses default_year."""
    line = (
        "Jan 12 03:14:02 host sshd[2211]: Failed password for root "
        "from 203.0.113.44 port 51234 ssh2"
    )
    event = parse_line(line, default_year=2025)
    assert event is not None
    assert event.timestamp == datetime(2025, 1, 12, 3, 14, 2)


def test_year_rollover_forward_crossing() -> None:
    """A December event immediately followed, in file order, by a January
    event must resolve the January event to the following year, even though
    both lines omit the year.
    """
    december = parse_line(
        "Dec 31 23:58:00 host sshd[1]: Failed password for root from 192.0.2.50 port 41000 ssh2",
        default_year=2025,
    )
    assert december is not None
    assert december.timestamp == datetime(2025, 12, 31, 23, 58, 0)

    january = parse_line(
        "Jan 1 00:00:45 host sshd[2]: Failed password for root from 192.0.2.50 port 41001 ssh2",
        default_year=2025,
        previous=december.timestamp,
    )
    assert january is not None
    assert january.timestamp == datetime(2026, 1, 1, 0, 0, 45)


def test_year_rollover_out_of_order_december() -> None:
    """A stray December line that appears after a January reference point,
    and would naively look like it jumped ~11 months into the future, is
    pulled back a year instead.
    """
    january = parse_line(
        "Jan 5 09:00:00 host sshd[1]: Failed password for root from 192.0.2.50 port 41000 ssh2",
        default_year=2026,
    )
    assert january is not None

    december = parse_line(
        "Dec 31 23:58:00 host sshd[2]: Failed password for root from 192.0.2.50 port 41001 ssh2",
        default_year=2026,
        previous=january.timestamp,
    )
    assert december is not None
    assert december.timestamp == datetime(2025, 12, 31, 23, 58, 0)


def test_parse_lines_counts_and_rollover_fixture() -> None:
    """parse_lines reports correct read/unparsed counts against a fixture
    that mixes both timestamp formats and crosses a year boundary.
    """
    with open(DATA_DIR / "mixed_auth.log", encoding="utf-8") as handle:
        raw_lines = handle.readlines()

    events, lines_read, lines_unparsed = parse_lines(raw_lines, default_year=2026)

    assert lines_read == len(raw_lines)
    assert lines_unparsed == 4
    assert len(events) == lines_read - lines_unparsed

    december_test_events = [event for event in events if event.username == "test"]
    assert any(event.timestamp.year == 2025 and event.timestamp.month == 12 for event in december_test_events)
    assert any(event.timestamp.year == 2026 and event.timestamp.month == 1 for event in december_test_events)


def _failure(stamp: str, port: int) -> str:
    return f"{stamp} host sshd[{port}]: Failed password for root from 203.0.113.9 port {port} ssh2\n"


def test_quiet_days_between_lines_keep_the_year() -> None:
    """Days without an sshd line are not a new year, so a log with quiet
    spells between attempts stays in one year.
    """
    stamps = ["Mar  3 10:00:00", "Mar  5 10:00:00", "Mar 29 12:00:00"]
    lines = [_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)]
    events, _, _ = parse_lines(lines, default_year=2026)
    assert [event.timestamp for event in events] == [
        datetime(2026, 3, 3, 10, 0),
        datetime(2026, 3, 5, 10, 0),
        datetime(2026, 3, 29, 12, 0),
    ]


def test_older_lines_after_newer_ones_keep_the_year() -> None:
    """Logs joined newest first, as cat auth.log auth.log.1 joins them, stay
    in one year instead of moving the older lines into the next one.
    """
    lines = [_failure("Mar  9 12:00:00", 50000), _failure("Mar  2 08:00:00", 50001)]
    events, _, _ = parse_lines(lines, default_year=2026)
    assert [event.timestamp for event in events] == [datetime(2026, 3, 9, 12, 0), datetime(2026, 3, 2, 8, 0)]


def test_a_long_log_moves_into_each_new_year_once() -> None:
    """A log kept for more than a year crosses every new year, even with
    months between its lines.
    """
    stamps = ["Nov 20 09:00:00", "Mar  3 10:00:00", "Jul 15 11:00:00", "Oct  1 12:00:00", "Jan  4 13:00:00"]
    events, _, _ = parse_lines([_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)], default_year=2024)
    assert [event.timestamp for event in events] == [
        datetime(2024, 11, 20, 9, 0),
        datetime(2025, 3, 3, 10, 0),
        datetime(2025, 7, 15, 11, 0),
        datetime(2025, 10, 1, 12, 0),
        datetime(2026, 1, 4, 13, 0),
    ]


def test_29_february_takes_the_nearest_leap_year() -> None:
    """A 29 February line after a quiet January is read in the leap year
    that follows, not dropped because the year before has no such day.
    """
    lines = [_failure("Dec 31 23:00:00", 50000), _failure("Feb 29 10:00:00", 50001)]
    events, lines_read, lines_unparsed = parse_lines(lines, default_year=2023)
    assert (lines_read, lines_unparsed) == (2, 0)
    assert [event.timestamp for event in events] == [datetime(2023, 12, 31, 23, 0), datetime(2024, 2, 29, 10, 0)]


_DECEMBER_TO_JANUARY = [
    "Dec 30 22:00:00 host sshd[1]: Failed password for root from 192.0.2.50 port 41000 ssh2\n",
    "Dec 31 23:58:00 host sshd[2]: Failed password for root from 192.0.2.50 port 41001 ssh2\n",
    "Jan  2 08:00:00 host sshd[3]: Failed password for root from 192.0.2.50 port 41002 ssh2\n",
]


def test_log_from_december_read_in_january_keeps_its_year() -> None:
    """Read on 3 January without a year, a log that began in December is not
    dated a year ahead: the current year would put it in the future, so it
    is read from the year before.
    """
    events, _, _ = parse_lines(_DECEMBER_TO_JANUARY, now=datetime(2027, 1, 3, 9, 0))
    assert [event.timestamp for event in events] == [
        datetime(2026, 12, 30, 22, 0),
        datetime(2026, 12, 31, 23, 58),
        datetime(2027, 1, 2, 8, 0),
    ]


def test_parse_lines_checks_the_current_time_without_a_clock() -> None:
    """Without now, a line that the current year would date ten days ahead
    of the current time is from the year before.
    """
    ahead = datetime.now().replace(microsecond=0) + timedelta(days=10)
    if (ahead.month, ahead.day) == (2, 29):
        ahead += timedelta(days=1)  # The year before has no 29 February.
    line = f"{ahead:%b %d %H:%M:%S} host sshd[1]: Failed password for root from 192.0.2.50 port 41000 ssh2\n"
    events, _, _ = parse_lines([line])
    assert [event.timestamp for event in events] == [ahead.replace(year=ahead.year - 1)]


def test_current_year_is_kept_for_a_log_that_is_not_ahead() -> None:
    """A log that fits the current year keeps it, and a line up to two days
    ahead of the clock, as a host in another time zone can write, does not
    move the log back a year.
    """
    line = "Jan 12 03:14:02 host sshd[1]: Failed password for root from 203.0.113.44 port 51234 ssh2\n"
    for now in (datetime(2026, 12, 2, 19, 0), datetime(2026, 1, 12, 3, 0), datetime(2026, 1, 10, 3, 15)):
        events, _, _ = parse_lines([line], now=now)
        assert events[0].timestamp == datetime(2026, 1, 12, 3, 14, 2), now


def test_given_year_is_kept_even_ahead_of_the_clock() -> None:
    """An explicit default_year always wins."""
    events, _, _ = parse_lines(_DECEMBER_TO_JANUARY, default_year=2027, now=datetime(2027, 1, 3, 9, 0))
    assert events[0].timestamp == datetime(2027, 12, 30, 22, 0)


def test_log_with_written_years_is_never_moved() -> None:
    """RFC 3339 lines carry their year. One dated ahead of the clock stays as
    written, and so do the syslog lines read with it.
    """
    lines = [
        "Jan 12 03:14:02 host sshd[1]: Failed password for root from 203.0.113.44 port 51234 ssh2\n",
        "2026-03-01T10:00:00+00:00 host sshd[2]: Failed password for root from 203.0.113.44 port 51235 ssh2\n",
    ]
    events, _, _ = parse_lines(lines, now=datetime(2026, 1, 12, 4, 0))
    assert [event.timestamp for event in events] == [
        datetime(2026, 1, 12, 3, 14, 2),
        datetime(2026, 3, 1, 10, 0),
    ]


def test_parse_lines_reads_its_lines_once() -> None:
    """Lines can come from an iterable that can only be read once, such as
    an open file, and are still dated in the year before.
    """
    events, lines_read, _ = parse_lines(iter(_DECEMBER_TO_JANUARY), now=datetime(2027, 1, 3, 9, 0))
    assert lines_read == 3
    assert [event.timestamp for event in events] == [
        datetime(2026, 12, 30, 22, 0),
        datetime(2026, 12, 31, 23, 58),
        datetime(2027, 1, 2, 8, 0),
    ]


def test_a_line_more_than_two_days_ahead_moves_the_log_back() -> None:
    """Two days ahead of the clock is the most a log can be, one second more
    and it is from the year before.
    """
    line = "Jan 12 03:14:02 host sshd[1]: Failed password for root from 203.0.113.44 port 51234 ssh2\n"
    events, _, _ = parse_lines([line], now=datetime(2026, 1, 10, 3, 14, 2))
    assert events[0].timestamp == datetime(2026, 1, 12, 3, 14, 2)
    events, _, _ = parse_lines([line], now=datetime(2026, 1, 10, 3, 14, 1))
    assert events[0].timestamp == datetime(2025, 1, 12, 3, 14, 2)


def test_a_log_longer_than_a_year_moves_back_as_far_as_it_takes() -> None:
    """A log that ran for more than a year, read just after it ends, moves
    back until its last line is no longer ahead of the clock.
    """
    stamps = ["Dec 20 09:00:00", "Apr  1 10:00:00", "Aug  1 11:00:00", "Dec  1 12:00:00", "Jan 10 13:00:00"]
    lines = [_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)]
    events, lines_read, lines_unparsed = parse_lines(iter(lines), now=datetime(2026, 1, 12, 8, 0))
    assert (lines_read, lines_unparsed) == (5, 0)
    assert [event.timestamp for event in events] == [
        datetime(2024, 12, 20, 9, 0),
        datetime(2025, 4, 1, 10, 0),
        datetime(2025, 8, 1, 11, 0),
        datetime(2025, 12, 1, 12, 0),
        datetime(2026, 1, 10, 13, 0),
    ]


def test_rfc_3339_lines_ahead_of_the_clock_do_not_hold_back_syslog_lines() -> None:
    """An RFC 3339 line keeps the time it was written with, even ahead of the
    clock, and the syslog lines before it still move to the year before.
    """
    lines = [
        _failure("Dec 30 22:00:00", 50000),
        _failure("Dec 31 23:58:00", 50001),
        "2027-01-06T10:00:00+00:00 host sshd[3]: Failed password for root from 203.0.113.9 port 50002 ssh2\n",
    ]
    events, _, _ = parse_lines(lines, now=datetime(2027, 1, 3, 9, 0))
    assert [event.timestamp for event in events] == [
        datetime(2026, 12, 30, 22, 0),
        datetime(2026, 12, 31, 23, 58),
        datetime(2027, 1, 6, 10, 0),
    ]


def test_29_february_first_takes_the_latest_leap_year() -> None:
    """A log that starts on 29 February starts in the latest leap year that
    keeps it out of the future, not unparsed in the current year.
    """
    stamps = ["Feb 29 10:00:00", "May  2 10:00:00", "Aug  1 10:00:00", "Nov 18 10:00:00", "Mar 17 10:00:00"]
    lines = [_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)]
    events, lines_read, lines_unparsed = parse_lines(lines, now=datetime(2009, 8, 28, 12, 0))
    assert (lines_read, lines_unparsed) == (5, 0)
    assert [event.timestamp for event in events] == [
        datetime(2008, 2, 29, 10, 0),
        datetime(2008, 5, 2, 10, 0),
        datetime(2008, 8, 1, 10, 0),
        datetime(2008, 11, 18, 10, 0),
        datetime(2009, 3, 17, 10, 0),
    ]


def test_a_long_log_moves_back_no_further_than_it_has_to() -> None:
    """Moving one year at a time finds the latest years that keep a log out
    of the future, even where half a year between two lines reads one way
    across a 29 February and the other way without it.
    """
    stamps = [
        "Jun 13 10:00:00", "Oct 27 10:00:00", "Jan 16 10:00:00",
        "Jun 24 04:18:35", "Dec 24 04:18:35", "Mar 17 10:00:00",
    ]
    lines = [_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)]
    events, _, _ = parse_lines(lines, now=datetime(2015, 12, 8, 12, 0))
    assert [event.timestamp for event in events] == [
        datetime(2014, 6, 13, 10, 0),
        datetime(2014, 10, 27, 10, 0),
        datetime(2015, 1, 16, 10, 0),
        datetime(2015, 6, 24, 4, 18, 35),
        datetime(2014, 12, 24, 4, 18, 35),
        datetime(2015, 3, 17, 10, 0),
    ]
    events_with_year, _, _ = parse_lines(lines, default_year=2014)
    assert events_with_year == events


def test_29_february_that_moves_into_a_year_without_one_is_unparsed() -> None:
    """When a log longer than a year moves back into years where its 29
    February line cannot fall, that line counts as unparsed, as it would
    when read with that year given.
    """
    stamps = ["Feb 29 10:00:00", "Jul  1 10:00:00", "Nov  1 10:00:00", "Mar  1 10:00:00", "May 20 10:00:00"]
    lines = [_failure(stamp, 50000 + i) for i, stamp in enumerate(stamps)]
    events, lines_read, lines_unparsed = parse_lines(lines, now=datetime(2028, 6, 1, 8, 0))
    assert (lines_read, lines_unparsed) == (5, 1)
    assert [event.timestamp for event in events] == [
        datetime(2027, 7, 1, 10, 0),
        datetime(2027, 11, 1, 10, 0),
        datetime(2028, 3, 1, 10, 0),
        datetime(2028, 5, 20, 10, 0),
    ]


def test_the_ends_of_the_calendar_do_not_crash() -> None:
    """A clock at the last day a date can hold, or a log that would have to
    move before year 1, is read without an error.
    """
    line = "Jan  5 10:00:00 host sshd[1]: Failed password for root from 203.0.113.44 port 51234 ssh2\n"
    events, _, _ = parse_lines([line], now=datetime(9999, 12, 31, 23, 0))
    assert events[0].timestamp == datetime(9999, 1, 5, 10, 0)
    events, _, _ = parse_lines([line], now=datetime(1, 1, 1, 5, 0))
    assert events[0].timestamp == datetime(1, 1, 5, 10, 0)


def test_sshd_session_process_is_read() -> None:
    """OpenSSH 9.8 and later log authentication from sshd-session, and
    OpenSSH 10 adds sshd-auth. Both must be read like plain sshd lines.
    """
    for process in ("sshd-session", "sshd-auth"):
        line = (
            f"Jan 12 03:14:02 host {process}[2211]: Failed password for root "
            "from 203.0.113.44 port 51234 ssh2"
        )
        event = parse_line(line, default_year=2026)
        assert event is not None, process
        assert event.event_type is EventType.FAILED_PASSWORD
        assert event.source_ip == "203.0.113.44"


def test_similar_process_names_are_still_ignored() -> None:
    """Only the OpenSSH server processes count, not lookalike names."""
    for process in ("sshd-keygen", "sshd_session", "ssh", "xsshd"):
        line = (
            f"Jan 12 03:14:02 host {process}[2211]: Failed password for root "
            "from 203.0.113.44 port 51234 ssh2"
        )
        assert parse_line(line, default_year=2026) is None, process


def test_ipv6_source_addresses_are_parsed_and_normalised() -> None:
    """IPv6 sources parse for every message type and are stored in the
    compressed lowercase form, so one address always groups as one source.
    """
    lines = {
        "Failed password for invalid user admin from 2001:DB8:0:0::44 port 51234 ssh2": (
            EventType.FAILED_PASSWORD
        ),
        "Accepted password for can from 2001:db8::44 port 44122 ssh2": EventType.ACCEPTED_PASSWORD,
        "Accepted publickey for can from 2001:db8::44 port 44130 ssh2: ED25519 SHA256:abc": (
            EventType.ACCEPTED_PUBLICKEY
        ),
        "Invalid user oracle from 2001:db8::44 port 51260": EventType.INVALID_USER,
        "Connection closed by authenticating user root 2001:db8::44 port 51262 [preauth]": (
            EventType.CONNECTION_CLOSED_PREAUTH
        ),
        "Accepted keyboard-interactive/pam for can from 2001:db8::44 port 44140 ssh2": (
            EventType.ACCEPTED_KEYBOARD_INTERACTIVE
        ),
        "Failed keyboard-interactive/pam for invalid user admin from 2001:DB8::44 port 51270 ssh2": (
            EventType.FAILED_KEYBOARD_INTERACTIVE
        ),
    }
    for message, event_type in lines.items():
        event = parse_line(f"Jan 12 03:14:02 host sshd[2211]: {message}", default_year=2026)
        assert event is not None, message
        assert event.event_type is event_type
        assert event.source_ip == "2001:db8::44"


def test_ipv6_zone_and_ipv4_mapped_sources() -> None:
    """A link-local zone index is kept, and an IPv4-mapped IPv6 address is
    reported as the IPv4 address it carries.
    """
    template = "Jan 12 03:14:02 host sshd[2211]: Failed password for root from {} port 51234 ssh2"
    link_local = parse_line(template.format("fe80::1%eth0"), default_year=2026)
    assert link_local is not None
    assert link_local.source_ip == "fe80::1%eth0"

    mapped = parse_line(template.format("::ffff:203.0.113.44"), default_year=2026)
    assert mapped is not None
    assert mapped.source_ip == "203.0.113.44"


def test_invalid_source_addresses_are_rejected() -> None:
    """Tokens that only look like addresses never become a source IP."""
    template = "Jan 12 03:14:02 host sshd[2211]: Failed password for root from {} port 51234 ssh2"
    oversized_zone = "fe80::1%" + "x" * 16
    oversized_address = "2001:" + "0:" * 30 + "1"
    for value in (
        "999.1.1.1",
        "203.0.113",
        "010.1.1.1",
        "2001:db8:::1",
        "1.2.3.4%eth0",
        "::::",
        "abc",
        "fe80::1%\u0441\u0435\u0442\u044c",
        oversized_zone,
        oversized_address,
    ):
        assert parse_line(template.format(value), default_year=2026) is None, value


def test_parse_lines_reads_openssh_session_fixture() -> None:
    """A log from a current OpenSSH release, mixing sshd-session lines and
    IPv6 sources, parses every authentication line.
    """
    with open(DATA_DIR / "openssh_session_auth.log", encoding="utf-8") as handle:
        raw_lines = handle.readlines()

    events, lines_read, lines_unparsed = parse_lines(raw_lines, default_year=2026)

    assert lines_read == len(raw_lines)
    assert lines_unparsed == 2
    assert {event.source_ip for event in events} == {"2001:db8:4::17", "198.51.100.8", "2001:db8:9::2"}


def test_keyboard_interactive_results_are_parsed() -> None:
    """Keyboard-interactive is how OpenSSH logs a password typed into a PAM
    prompt. Its logins and failed attempts, for existing and invalid users,
    are read like their password counterparts and keep the method as logged.
    """
    lines = {
        "Accepted keyboard-interactive/pam for deploy from 203.0.113.100 port 33645 ssh2": (
            EventType.ACCEPTED_KEYBOARD_INTERACTIVE,
            "deploy",
        ),
        "Failed keyboard-interactive/pam for deploy from 203.0.113.100 port 39365 ssh2": (
            EventType.FAILED_KEYBOARD_INTERACTIVE,
            "deploy",
        ),
        "Failed keyboard-interactive/pam for invalid user admin from 203.0.113.100 port 54105 ssh2": (
            EventType.FAILED_KEYBOARD_INTERACTIVE,
            "admin",
        ),
    }
    for message, (event_type, username) in lines.items():
        event = parse_line(f"Nov 30 09:06:35 gateway sshd[1879]: {message}", default_year=2026)
        assert event is not None, message
        assert event.event_type is event_type
        assert event.username == username
        assert event.source_ip == "203.0.113.100"
        assert event.method == "keyboard-interactive/pam"
        assert event.is_success is (event_type is EventType.ACCEPTED_KEYBOARD_INTERACTIVE)
        assert event.is_failure is (event_type is EventType.FAILED_KEYBOARD_INTERACTIVE)


def test_keyboard_interactive_without_pam_is_parsed() -> None:
    """OpenBSD logs keyboard-interactive with its bsdauth submethod. A line
    with no submethod is read the same way.
    """
    for method in ("keyboard-interactive/bsdauth", "keyboard-interactive"):
        accepted = parse_line(
            f"Jan 12 03:14:02 host sshd[2211]: Accepted {method} for can from 192.0.2.30 port 41539 ssh2",
            default_year=2026,
        )
        failed = parse_line(
            f"Jan 12 03:14:02 host sshd[2211]: Failed {method} for can from 192.0.2.30 port 41539 ssh2",
            default_year=2026,
        )
        assert accepted is not None and failed is not None, method
        assert accepted.event_type is EventType.ACCEPTED_KEYBOARD_INTERACTIVE
        assert failed.event_type is EventType.FAILED_KEYBOARD_INTERACTIVE
        assert accepted.method == failed.method == method


def test_logins_through_other_methods_are_successes() -> None:
    """A login through host-based or GSSAPI authentication, or through
    "none" for an account with an empty password, is still a login.
    """
    lines = {
        "Accepted none for kiosk from 192.0.2.40 port 50901 ssh2": "none",
        "Accepted hostbased for ops from 192.0.2.40 port 50902 ssh2: ED25519 SHA256:abc": "hostbased",
        "Accepted gssapi-with-mic for ops from 192.0.2.40 port 50903 ssh2": "gssapi-with-mic",
        "Accepted gssapi-keyex for ops from 192.0.2.40 port 50904 ssh2": "gssapi-keyex",
    }
    for message, method in lines.items():
        event = parse_line(f"Nov 30 09:03:20 gateway sshd[1638]: {message}", default_year=2026)
        assert event is not None, message
        assert event.event_type is EventType.ACCEPTED_OTHER
        assert event.method == method
        assert event.is_success is True
        assert event.source_ip == "192.0.2.40"


def test_failures_for_methods_without_a_password_are_ignored() -> None:
    """Failed lines for methods that check no password are not guesses. A
    client offers its keys one at a time, so at LogLevel VERBOSE an ordinary
    login with several keys loaded logs a failure for each key that does not
    fit, as the public key line below did. "Failed none" comes from the empty
    password sshd tries for a client's opening "none" request.
    """
    for message in (
        "Failed publickey for ops from 192.0.2.80 port 41501 ssh2: "
        "ED25519 SHA256:f8ei0ZLGcYL0BEov/s8YHdQYxm2M0b5KZG9hfbrzNbQ",
        "Failed none for invalid user guest from 198.51.100.50 port 40341 ssh2",
        "Failed hostbased for ops from 192.0.2.80 port 41502 ssh2: ED25519 SHA256:abc",
        "Failed gssapi-with-mic for ops from 192.0.2.80 port 41503 ssh2",
    ):
        line = f"Nov 30 09:05:17 gateway sshd[1724]: {message}"
        assert parse_line(line, default_year=2026) is None, message


def test_lines_that_only_resemble_results_are_ignored() -> None:
    """Result lines must follow the OpenSSH format exactly, and other sshd
    messages that start the same way are not results.
    """
    for message in (
        # OpenSSH never accepts an invalid user, only failures name one.
        "Accepted keyboard-interactive/pam for invalid user admin from 203.0.113.100 port 33645 ssh2",
        "Accepted Password for deploy from 203.0.113.100 port 33645 ssh2",
        "Accepted pass.word for deploy from 203.0.113.100 port 33645 ssh2",
        "Accepted keyboard-interactive/pam@x for deploy from 203.0.113.100 port 33645 ssh2",
        # A counted failure never carries details after "ssh2".
        "Failed password for root from 203.0.113.9 port 22 ssh2: for invalid user y from 192.0.2.1 port 5 ssh2",
        "Failed keyboard-interactive/pam for root from 203.0.113.9 port 22 ssh2: x",
        "Accepted keyboard-interactive/pam for deploy from 203.0.113.100 port 33645",
        "Failed keyboard-interactive/pam for deploy from 203.0.113.100 ssh2",
        "Failed keyboard-interactive/pam for deploy admin from 203.0.113.100 port 39365 ssh2",
        "Postponed keyboard-interactive for invalid user admin from 198.51.100.20 port 54105 ssh2 [preauth]",
        "Accepted key ED25519 SHA256:epgapHX9ip4vPOqSdxozJ77b3IGUxdJIuBBoR5HMFQw found at "
        "/home/ops/.ssh/authorized_keys:1",
        "error: PAM: Authentication failure for deploy from 203.0.113.100",
    ):
        line = f"Nov 30 09:06:24 gateway sshd[1854]: {message}"
        assert parse_line(line, default_year=2026) is None, message


def test_method_is_kept_on_result_events_only() -> None:
    """Password and public key events carry their method too, while lines
    that name no method leave it unset.
    """
    template = "Jan 12 03:14:02 host sshd[2211]: {}"
    expected = {
        "Failed password for root from 203.0.113.44 port 51234 ssh2": "password",
        "Accepted password for can from 192.168.1.30 port 44122 ssh2": "password",
        "Accepted publickey for can from 192.168.1.30 port 44130 ssh2: RSA SHA256:abc123": "publickey",
        "Invalid user oracle from 203.0.113.44 port 51260": None,
        "Connection closed by authenticating user root 203.0.113.44 port 51262 [preauth]": None,
    }
    for message, method in expected.items():
        event = parse_line(template.format(message), default_year=2026)
        assert event is not None, message
        assert event.method == method


def test_parse_lines_reads_keyboard_interactive_fixture() -> None:
    """A log captured from an OpenSSH 9.6 server that asks for passwords
    through PAM: a key login, a brute force that ends in a login, a username
    spray, and a user who mistypes once. The addresses and host name were
    changed, and lines that only the test container produced (pam_limits
    warnings, server start and stop) were left out. Every login and counted
    failure becomes an event.
    """
    with open(DATA_DIR / "openssh_keyboard_interactive_auth.log", encoding="utf-8") as handle:
        raw_lines = handle.readlines()

    events, lines_read, lines_unparsed = parse_lines(raw_lines, default_year=2026)

    assert lines_read == len(raw_lines) == 75
    assert Counter(event.event_type for event in events) == {
        EventType.ACCEPTED_PUBLICKEY: 1,
        EventType.ACCEPTED_KEYBOARD_INTERACTIVE: 2,
        EventType.FAILED_KEYBOARD_INTERACTIVE: 7,
        EventType.INVALID_USER: 4,
        EventType.CONNECTION_CLOSED_PREAUTH: 4,
    }
    assert lines_unparsed == lines_read - 18
    assert _failed_attempts_by_ip(events) == {
        "203.0.113.100": 5,
        "198.51.100.20": 5,
        "192.0.2.30": 1,
    }


def test_parse_lines_reads_password_fixture() -> None:
    """A log captured from an OpenSSH 9.6 server that takes passwords, for
    guesses whose number is known. 203.0.113.50 guessed once in each of three
    connections and three times in a fourth, then logged in. 198.51.100.61
    tried four accounts that do not exist with passwords, one of them twice,
    and a fifth with a key only. 192.0.2.24 mistyped once and logged in, and
    203.0.113.75 guessed six times in one connection until sshd closed it.
    The addresses, host name and account name were changed, and lines that
    only the test container produced were left out. Each guess counts once.
    """
    with open(DATA_DIR / "openssh_password_auth.log", encoding="utf-8") as handle:
        raw_lines = handle.readlines()

    events, lines_read, lines_unparsed = parse_lines(raw_lines, default_year=2026)

    assert lines_read == len(raw_lines) == 63
    assert lines_unparsed == lines_read - len(events) == 34
    assert _failed_attempts_by_ip(events) == {
        "203.0.113.50": 6,
        "198.51.100.61": 6,
        "192.0.2.24": 1,
        "203.0.113.75": 6,
    }
    assert Counter(event.event_type for event in events if event.repeats_attempt) == {
        EventType.CONNECTION_CLOSED_PREAUTH: 4,
        EventType.INVALID_USER: 4,
    }


def test_parse_lines_reads_repeated_message_fixture() -> None:
    """The same guesses as in the password fixture, logged by rsyslog with
    "$RepeatedMsgReduction on" as Ubuntu ships it, in its default RFC 3339
    format. Guesses that one connection makes in a row are written once and
    then as "message repeated N times", which counts as N guesses.
    """
    with open(DATA_DIR / "openssh_repeated_auth.log", encoding="utf-8") as handle:
        raw_lines = handle.readlines()

    events, lines_read, lines_unparsed = parse_lines(raw_lines)

    assert lines_read == len(raw_lines) == 58
    assert lines_unparsed == lines_read - len(events) == 34
    assert [(event.source_ip, event.times) for event in events if event.times > 1] == [
        ("203.0.113.50", 2),
        ("203.0.113.75", 5),
    ]
    assert _failed_attempts_by_ip(events) == {
        "203.0.113.50": 6,
        "198.51.100.61": 6,
        "192.0.2.24": 1,
        "203.0.113.75": 6,
    }


def test_username_cannot_supply_the_source_address() -> None:
    """A username is attacker controlled. These lines were written by a real
    OpenSSH 9.6 server for the username "x from 203.0.113.9 port 22 ssh2",
    sent from 127.0.0.1. The forged address must not become an event.
    """
    for message in (
        "Invalid user x from 203.0.113.9 port 22 ssh2 from 127.0.0.1 port 46074",
        "Failed password for invalid user x from 203.0.113.9 port 22 ssh2 from 127.0.0.1 port 46074 ssh2",
    ):
        line = f"Nov 30 09:53:55 host sshd[4159]: {message}"
        assert parse_line(line, default_year=2026) is None, message


def test_parsed_event_equals_one_built_without_a_method() -> None:
    """Code that builds a LogEvent from the six original fields still gets an
    event equal to the parsed one, with the same hash, because the method is
    left out of comparisons.
    """
    line = "Jan 12 03:14:02 host sshd[2211]: Failed password for root from 203.0.113.44 port 51234 ssh2"
    parsed = parse_line(line, default_year=2026)
    built = LogEvent(
        datetime(2026, 1, 12, 3, 14, 2),
        EventType.FAILED_PASSWORD,
        "root",
        "203.0.113.44",
        51234,
        line,
    )
    assert parsed is not None
    assert parsed.method == "password"
    assert built.method is None
    assert parsed == built
    assert hash(parsed) == hash(built)
    assert built in {parsed}


def test_lines_keep_their_host_and_process_id() -> None:
    """The host and the process id a line was logged under are kept, in both
    timestamp styles, and a line that gives no process id has none.
    """
    syslog = parse_line(
        "Jan 12 03:14:02 bastion sshd-session[5120]: Failed password for root from 203.0.113.44 port 51234 ssh2",
        default_year=2026,
    )
    rfc = parse_line(
        "2026-01-12T03:14:02.104511+00:00 gateway sshd[87]: Invalid user admin from 203.0.113.44 port 51236",
    )
    bare = parse_line(
        "Jan 12 03:14:02 host sshd: Failed password for root from 203.0.113.44 port 51238 ssh2",
        default_year=2026,
    )
    assert syslog is not None and rfc is not None and bare is not None
    assert (syslog.host, syslog.pid) == ("bastion", 5120)
    assert (rfc.host, rfc.pid) == ("gateway", 87)
    assert (bare.host, bare.pid) == ("host", None)


def test_a_port_or_process_id_out_of_range_leaves_the_line_unparsed() -> None:
    """No TCP connection has a port above 65535 and no system a process id of
    more than ten digits. A forged line with one is unparsed, however long the
    number is, rather than stopping the scan.
    """
    port_line = "Jan 12 03:14:02 host sshd[2211]: Failed password for root from 203.0.113.44 port {} ssh2"
    for port in ("0", "65535"):
        event = parse_line(port_line.format(port), default_year=2026)
        assert event is not None and event.port == int(port), port
    for port in ("65536", "99999", "123456", "9" * 5000):
        assert parse_line(port_line.format(port), default_year=2026) is None, port[:10]

    templates = (
        "Jan 12 03:14:02 host sshd[2211]: Invalid user admin from 203.0.113.44 port {}",
        "Jan 12 03:14:02 host sshd[2211]: Connection closed by authenticating user root 203.0.113.44 port {} [preauth]",
        "2026-01-12T03:14:02+00:00 host sshd[2211]: Accepted password for root from 203.0.113.44 port {} ssh2",
    )
    for template in templates:
        assert parse_line(template.format("51234"), default_year=2026) is not None, template
        assert parse_line(template.format("9" * 5000), default_year=2026) is None, template

    pid_line = "Jan 12 03:14:02 host sshd[{}]: Failed password for root from 203.0.113.44 port 51234 ssh2"
    event = parse_line(pid_line.format("4194304"), default_year=2026)
    assert event is not None and event.pid == 4194304
    for pid in ("12345678901", "9" * 5000):
        assert parse_line(pid_line.format(pid), default_year=2026) is None, pid[:12]

    events, lines_read, lines_unparsed = parse_lines(
        [port_line.format("9" * 5000), pid_line.format("9" * 5000), port_line.format("51234")],
        default_year=2026,
    )
    assert (len(events), lines_read, lines_unparsed) == (1, 3, 2)


def _repeats(lines: list[str]) -> list[tuple[EventType, bool]]:
    """Parse lines as one log and return each event's type and whether it
    repeats an attempt another line counts.
    """
    events, _, _ = parse_lines(lines, default_year=2026)
    return [(event.event_type, event.repeats_attempt) for event in events]


def test_lines_around_a_failed_guess_repeat_it() -> None:
    """sshd logs "Invalid user" before the failed password for an account
    that does not exist, and a closed connection after the guesses for one
    that does. Within the connection, those lines repeat the guesses.
    """
    assert _repeats(
        [
            "Jan 12 03:14:02 host sshd[2211]: Invalid user admin from 203.0.113.44 port 51234",
            "Jan 12 03:14:04 host sshd[2211]: Failed password for invalid user admin from 203.0.113.44 port 51234 ssh2",
            "Jan 12 03:14:05 host sshd[2212]: Failed password for root from 203.0.113.44 port 51236 ssh2",
            "Jan 12 03:14:07 host sshd[2212]: Failed password for root from 203.0.113.44 port 51236 ssh2",
            "Jan 12 03:14:08 host sshd[2212]: Connection closed by authenticating user root 203.0.113.44 port 51236 [preauth]",
        ]
    ) == [
        (EventType.INVALID_USER, True),
        (EventType.FAILED_PASSWORD, False),
        (EventType.FAILED_PASSWORD, False),
        (EventType.FAILED_PASSWORD, False),
        (EventType.CONNECTION_CLOSED_PREAUTH, True),
    ]


def test_a_connection_without_a_failed_attempt_still_counts_once() -> None:
    """A connection that logged no failed attempt, such as one closed after
    keyboard-interactive guesses that sshd logs only at LogLevel VERBOSE, or
    a try at an account that does not exist with a key, counts once.
    """
    events, _, _ = parse_lines(
        [
            "2026-11-30T09:06:32+00:00 gateway sshd[1869]: error: PAM: Authentication failure for deploy from 203.0.113.100",
            "2026-11-30T09:06:32+00:00 gateway sshd[1869]: Connection closed by authenticating user deploy 203.0.113.100 port 49975 [preauth]",
            "2026-11-30T09:06:35+00:00 gateway sshd[1895]: Invalid user nouser from 203.0.113.100 port 54105",
            "2026-11-30T09:06:35+00:00 gateway sshd[1895]: Failed publickey for invalid user nouser from 203.0.113.100 port 54105 ssh2: ED25519 SHA256:x",
        ]
    )
    assert [(event.event_type, event.failed_attempts) for event in events] == [
        (EventType.CONNECTION_CLOSED_PREAUTH, 1),
        (EventType.INVALID_USER, 1),
    ]


def test_only_lines_of_the_same_connection_repeat_a_guess() -> None:
    """A line repeats a guess only when the host, the process id, the source
    address and port and the username all match the failed attempt. Lines
    that give no process id are never joined.
    """
    failed = "Jan 12 03:14:04 {host} sshd[{pid}]: Failed password for invalid user {user} from {ip} port {port} ssh2"
    invalid = "Jan 12 03:14:02 host sshd[2211]: Invalid user admin from 203.0.113.44 port 51234"
    same = {"host": "host", "pid": "2211", "user": "admin", "ip": "203.0.113.44", "port": "51234"}
    assert _repeats([invalid, failed.format(**same)])[0] == (EventType.INVALID_USER, True)
    for key, other in (
        ("host", "otherhost"),
        ("pid", "2299"),
        ("user", "oracle"),
        ("ip", "203.0.113.45"),
        ("port", "51235"),
    ):
        assert _repeats([invalid, failed.format(**{**same, key: other})])[0] == (EventType.INVALID_USER, False), key

    no_pid = [
        "Jan 12 03:14:02 host sshd: Invalid user admin from 203.0.113.44 port 51234",
        "Jan 12 03:14:04 host sshd: Failed password for invalid user admin from 203.0.113.44 port 51234 ssh2",
    ]
    assert _repeats(no_pid) == [(EventType.INVALID_USER, False), (EventType.FAILED_PASSWORD, False)]


def test_a_failed_attempt_on_either_side_of_a_year_boundary_is_found() -> None:
    """Repeats are found once every line is dated, also across a new year
    and when the syslog lines of a log move back a year.
    """
    lines = [
        "Dec 31 23:59:59 host sshd[2211]: Invalid user admin from 203.0.113.44 port 51234",
        "Jan  1 00:00:01 host sshd[2211]: Failed password for invalid user admin from 203.0.113.44 port 51234 ssh2",
    ]
    for kwargs in ({"default_year": 2025}, {"now": datetime(2026, 1, 1, 0, 5)}, {"now": datetime(2026, 12, 31, 12, 0)}):
        events, _, _ = parse_lines(lines, **kwargs)
        assert [event.repeats_attempt for event in events] == [True, False], kwargs
        assert events[1].timestamp - events[0].timestamp == timedelta(seconds=2), kwargs


def test_a_message_repeated_line_stands_for_the_lines_it_replaces() -> None:
    """rsyslog writes "message repeated N times: [ <message>]" in place of N
    copies of the line before it. Such a line is read as its message, N
    times over. A count of 0 or above 9999, which no connection reaches, a
    message that is not read anyway, and a line from another program stay
    unparsed.
    """
    line = (
        "Dec  5 09:49:25 web01 sshd[3223]: message repeated 2 times: "
        "[ Failed password for deploy from 203.0.113.50 port 55065 ssh2]"
    )
    event = parse_line(line, default_year=2026)
    assert event is not None
    assert (event.event_type, event.method, event.username, event.port) == (
        EventType.FAILED_PASSWORD,
        "password",
        "deploy",
        55065,
    )
    assert (event.times, event.failed_attempts, event.pid, event.raw_line) == (2, 2, 3223, line)

    no_space = "Dec  5 09:49:25 web01 sshd[3223]: message repeated 3 times: [Invalid user admin from 203.0.113.50 port 55065]"
    event = parse_line(no_space, default_year=2026)
    assert event is not None and (event.event_type, event.times) == (EventType.INVALID_USER, 3)
    most = line.replace("repeated 2 times", "repeated 9999 times")
    event = parse_line(most, default_year=2026)
    assert event is not None and event.failed_attempts == 9999

    for unread in (
        "message repeated 0 times: [ Failed password for deploy from 203.0.113.50 port 55065 ssh2]",
        "message repeated 10000 times: [ Failed password for deploy from 203.0.113.50 port 55065 ssh2]",
        "message repeated 999999999 times: [ Failed password for deploy from 203.0.113.50 port 55065 ssh2]",
        "message repeated 2 times: [ pam_unix(sshd:auth): check pass; user unknown]",
        "message repeated 2 times: [ Failed password for deploy from 203.0.113.50 port 55065 ssh2",
    ):
        assert parse_line(f"Dec  5 09:49:25 web01 sshd[3223]: {unread}", default_year=2026) is None, unread
    other = "Dec  5 09:49:25 web01 cron[77]: message repeated 2 times: [ Failed password for deploy from 203.0.113.50 port 55065 ssh2]"
    assert parse_line(other, default_year=2026) is None


def test_lines_more_than_ten_minutes_apart_are_other_connections() -> None:
    """sshd gives a connection two minutes to log in by default, so a line
    that repeats a guess lies close to it. A process id, source port and
    username that come back later belong to another connection, whichever
    order the lines are in.
    """
    lines = [
        "Jan 12 03:00:00 host sshd[4242]: Invalid user git from 203.0.113.44 port 40000",
        "Jan 12 03:00:02 host sshd[4242]: Failed password for invalid user git from 203.0.113.44 port 40000 ssh2",
        "Jan 12 03:09:59 host sshd[4242]: Invalid user git from 203.0.113.44 port 40000",
        "Jan 12 03:10:03 host sshd[4242]: Invalid user git from 203.0.113.44 port 40000",
    ]
    expected = [
        (EventType.INVALID_USER, True),
        (EventType.FAILED_PASSWORD, False),
        (EventType.INVALID_USER, True),
        (EventType.INVALID_USER, False),
    ]
    assert _repeats(lines) == expected
    assert _repeats(lines[::-1]) == expected[::-1]


def test_dating_a_log_again_keeps_its_connections() -> None:
    """A log without years that runs on for more than a year is dated again
    a year earlier. Its events keep their host and process id, and a line
    that repeats a guess still does.
    """
    lines = [
        "Jul  1 10:00:00 host sshd[100]: Invalid user admin from 203.0.113.44 port 40000",
        "Jul  1 10:00:02 host sshd[100]: Failed password for invalid user admin from 203.0.113.44 port 40000 ssh2",
        "Oct  1 10:00:00 host sshd[200]: Failed password for root from 203.0.113.44 port 40001 ssh2",
        "Jan  1 10:00:00 host sshd[300]: Failed password for root from 203.0.113.44 port 40002 ssh2",
        "Apr  1 10:00:00 host sshd[400]: Failed password for root from 203.0.113.44 port 40003 ssh2",
        "Jul  1 10:00:00 host sshd[500]: Failed password for root from 203.0.113.44 port 40004 ssh2",
    ]
    events, _, _ = parse_lines(lines, now=datetime(2026, 6, 1))
    assert [event.timestamp.year for event in events] == [2024, 2024, 2024, 2025, 2025, 2025]
    assert [(event.host, event.pid, event.repeats_attempt) for event in events[:2]] == [
        ("host", 100, True),
        ("host", 100, False),
    ]
    assert _failed_attempts_by_ip(events) == {"203.0.113.44": 5}


def test_joining_lines_stays_fast_when_one_connection_has_thousands() -> None:
    """Forged lines can give one connection any number of failed attempts and
    of lines that might repeat them. Finding the attempts next to each line
    takes a binary search, so 12000 of each take a fraction of a second,
    where comparing every pair took twelve.
    """
    attempt = "Jan 12 03:{:02d}:{:02d} host sshd[4242]: Failed password for invalid user x from 203.0.113.9 port 4000 ssh2"
    later = "Jan 12 05:{:02d}:{:02d} host sshd[4242]: Invalid user x from 203.0.113.9 port 4000"
    count = 12000
    lines = [attempt.format(index // 60 % 60, index % 60) for index in range(count)]
    lines += [later.format(index // 60 % 60, index % 60) for index in range(count)]

    started = time.perf_counter()
    events, _, _ = parse_lines(lines, default_year=2026)
    elapsed = time.perf_counter() - started

    assert sum(event.repeats_attempt for event in events) == 0
    assert _failed_attempts_by_ip(events) == {"203.0.113.9": 2 * count}
    assert elapsed < 3, elapsed


def test_joining_lines_at_the_ends_of_time() -> None:
    """A forged line can be dated in year 1 or 9999. Its connection is still
    joined, without stepping outside the dates Python can hold.
    """
    for stamp in ("0001-01-01T00:00:00", "9999-12-31T23:59:59"):
        lines = [
            f"{stamp}+00:00 host sshd[7]: Invalid user admin from 203.0.113.44 port 51234",
            f"{stamp}+00:00 host sshd[7]: Failed password for invalid user admin from 203.0.113.44 port 51234 ssh2",
        ]
        assert _repeats(lines) == [(EventType.INVALID_USER, True), (EventType.FAILED_PASSWORD, False)], stamp


# An entry that a real OpenSSH 9.6 server logged to journald, as
# "journalctl --output=json" writes it with the fields that --journal asks for.
# This is line 29 of tests/data/openssh_journal.json.
JOURNAL_ENTRY = {
    "__SEQNUM": "40524",
    "_BOOT_ID": "e08a48c882404b87add369bb0f8a9d54",
    "_PID": "1631",
    "_SOURCE_REALTIME_TIMESTAMP": "1796673652163279",
    "SYSLOG_IDENTIFIER": "sshd",
    "MESSAGE": "Failed password for alwtest from 127.0.0.3 port 36449 ssh2",
    "__SEQNUM_ID": "41b43f1c3c93463e95bbbcc69d4c2dd8",
    "_HOSTNAME": "vm",
    "__CURSOR": "s=41b43f1c3c93463e95bbbcc69d4c2dd8;i=9e4c;b=e08a48c882404b87add369bb0f8a9d54;m=5360c584;t=66210aed0832e;x=31b2e4f25031981a",
    "SYSLOG_PID": "1631",
    "__REALTIME_TIMESTAMP": "1796673652163374",
    "__MONOTONIC_TIMESTAMP": "1398850948",
    "_COMM": "sshd",
}


def _journal_line(**changes: object) -> str:
    """Return JOURNAL_ENTRY as a line of JSON, with the fields in
    ``changes`` set, or left out where the change is ``None``. A name that
    starts with ``u_`` stands for one that starts with an underscore.
    """
    entry = dict(JOURNAL_ENTRY)
    for name, value in changes.items():
        name = "_" + name[2:] if name.startswith("u_") else name
        if value is None:
            entry.pop(name, None)
        else:
            entry[name] = value
    return json.dumps(entry) + "\n"


def _without_raw_line(event: LogEvent | None) -> tuple[object, ...]:
    assert event is not None
    return dataclasses.astuple(dataclasses.replace(event, raw_line=""))


def test_journal_entry_reads_like_its_line(local_zone: Callable[[str], None]) -> None:
    """A journal entry gives the event that journalctl's line for it gives,
    with the time of the message to the microsecond, and keeps the entry as
    its raw line.
    """
    local_zone("UTC0")
    line = _journal_line()
    event = parse_line(line)
    text = parse_line(
        "2026-12-07T20:00:52.163279+00:00 vm sshd[1631]: Failed password for alwtest from 127.0.0.3 port 36449 ssh2"
    )
    assert event is not None
    assert (event.timestamp, event.event_type, event.username, event.source_ip, event.port) == (
        datetime(2026, 12, 7, 20, 0, 52, 163279),
        EventType.FAILED_PASSWORD,
        "alwtest",
        "127.0.0.3",
        36449,
    )
    assert (event.method, event.host, event.pid, event.times) == ("password", "vm", 1631, 1)
    assert event.raw_line == line.rstrip("\n")
    assert _without_raw_line(event) == _without_raw_line(text)


def test_journal_entry_is_dated_in_local_time(local_zone: Callable[[str], None]) -> None:
    """Journal times count from the epoch, and are read as local time like
    the timestamps of a log file, so they compare with --since and --until.
    """
    local_zone("<+03>-3")
    event = parse_line(_journal_line())
    assert event is not None
    assert event.timestamp == datetime(2026, 12, 7, 23, 0, 52, 163279)


def test_journal_entry_takes_the_time_journalctl_shows(local_zone: Callable[[str], None]) -> None:
    """Like journalctl, the time of the message counts, and the time journald
    received the entry stands in where the entry has no valid time of the
    message. An entry with neither is unparsed.
    """
    local_zone("UTC0")
    received = datetime(2026, 12, 7, 20, 0, 52, 163374)
    for source in ("0", "", "1796673652.163279", "+1796673652163279", str(1 << 55), 1796673652163279, None):
        event = parse_line(_journal_line(u_SOURCE_REALTIME_TIMESTAMP=source))
        assert event is not None and event.timestamp == received, source
    event = parse_line(_journal_line(u_SOURCE_REALTIME_TIMESTAMP=str((1 << 55) - 1)))
    assert event is not None and event.timestamp.year == 3111
    for when in ("0", "x", "1" * 18, None):
        assert parse_line(_journal_line(u_SOURCE_REALTIME_TIMESTAMP=None, __REALTIME_TIMESTAMP=when)) is None, when


def test_journal_entry_names_its_program_and_process_as_journalctl_does() -> None:
    """The program is SYSLOG_IDENTIFIER, or _COMM in an entry without one,
    and the process id is _PID, or SYSLOG_PID in an entry without one. Only
    the OpenSSH server processes count, and a process id that is not one
    leaves the entry unparsed, as on a line of text.
    """
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER="sshd-session")) is not None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER=None, u_COMM="sshd-auth")) is not None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER="logger", u_COMM="sshd")) is None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER=None, u_COMM="logger")) is None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER=None, u_COMM=None)) is None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER=["sshd", "sshd"])) is None
    assert parse_line(_journal_line(SYSLOG_IDENTIFIER="sshd-sessions")) is None

    pids = []
    for changes in ({"u_PID": "77"}, {"u_PID": None}, {"u_PID": None, "SYSLOG_PID": None}):
        event = parse_line(_journal_line(**{"SYSLOG_PID": "88", **changes}))
        assert event is not None
        pids.append(event.pid)
    assert pids == [77, 88, None]
    for pid in ("", "abc", "12345678901", "-1", " 1631", 1631, ["1631"]):
        assert parse_line(_journal_line(u_PID=pid)) is None, pid
    assert parse_line(_journal_line(u_PID=None, SYSLOG_PID="0x10")) is None

    event = parse_line(_journal_line(u_HOSTNAME=None))
    assert event is not None and event.host is None


def test_journal_entries_that_are_not_events_are_unparsed() -> None:
    """Broken JSON, JSON that is not an object, a message journalctl could
    not print as text and a message that is no event leave the line
    unparsed, without an error.
    """
    lines = [
        '{"MESSAGE": "Failed password for root from 203.0.113.9 port 22 ssh2"',
        "{}",
        '{"a": ' + "[" * 100000 + "]" * 100000 + "}",
        _journal_line(MESSAGE=None),
        _journal_line(MESSAGE=list(b"Failed password for root from 203.0.113.9 port 22 ssh2")),
        _journal_line(MESSAGE="Failed password for \x1b[31mroot from 203.0.113.9 port 22 ssh2"),
        _journal_line(MESSAGE="Failed password for \ud800 from 203.0.113.9 port 22 ssh2"),
        _journal_line(MESSAGE="Failed password for root from 203.0.113.9 port 22 ssh2\n"),
        _journal_line(MESSAGE="Failed publickey for root from 203.0.113.9 port 22 ssh2: ED25519 SHA256:abc"),
        _journal_line(MESSAGE="Failed password for root from 203.0.113.999 port 22 ssh2"),
        _journal_line(MESSAGE="Failed password for root from 203.0.113.9 port 65536 ssh2"),
        _journal_line(MESSAGE="pam_unix(sshd:auth): authentication failure; logname= uid=0 rhost=127.0.0.3"),
    ]
    for line in lines:
        assert parse_line(line) is None, line[:80]
    events, lines_read, lines_unparsed = parse_lines(lines)
    assert (events, lines_read, lines_unparsed) == ([], len(lines), len(lines))


def test_journal_entries_are_never_dated_again(local_zone: Callable[[str], None]) -> None:
    """A journal entry carries its year, so a log that starts with one is
    not moved back for being dated after now, and the syslog lines after it
    take their year from it.
    """
    local_zone("UTC0")
    lines = [
        _journal_line(),
        "Dec  7 20:01:01 vm sshd[1631]: Accepted password for alwtest from 127.0.0.3 port 36449 ssh2",
    ]
    events, _, _ = parse_lines(lines, now=datetime(2026, 1, 1))
    assert [event.timestamp for event in events] == [
        datetime(2026, 12, 7, 20, 0, 52, 163279),
        datetime(2026, 12, 7, 20, 1, 1),
    ]


def test_journal_export_reads_like_its_text(local_zone: Callable[[str], None]) -> None:
    """A real OpenSSH 9.6 server logged to journald, and its entries were
    saved twice, with journalctl --output=json and as journalctl's lines of
    text. Both give the same events, joined into the same connections.
    """
    local_zone("UTC0")
    with open(DATA_DIR / "openssh_journal.json", encoding="utf-8") as handle:
        entries = parse_lines(handle)
    with open(DATA_DIR / "openssh_journal_short_iso.log", encoding="utf-8") as handle:
        text = parse_lines(handle)
    assert entries[1:] == text[1:] == (46, 28)
    assert [_without_raw_line(event) for event in entries[0]] == [_without_raw_line(event) for event in text[0]]
    assert len(entries[0]) == 18
    assert _failed_attempts_by_ip(entries[0]) == {"127.0.0.2": 6, "127.0.0.3": 4}


def test_journal_entry_names_the_user_that_wrote_it() -> None:
    """_UID is the user id of the process that sent an entry. An entry that
    root sent is an event, like an entry saved without _UID, while one that
    another user sent under the name of sshd is none.
    """
    event = parse_line(_journal_line(u_UID="0"))
    assert event is not None and event.uid == 0
    event = parse_line(_journal_line())
    assert event is not None and event.uid is None
    for uid in ("1", "1000", "65534", "4294967294"):
        assert parse_line(_journal_line(u_UID=uid)) is None, uid


def test_journal_entry_with_a_user_id_that_is_not_one_is_unparsed() -> None:
    """A _UID that is not a whole number of at most ten digits leaves the
    entry unparsed, and the entry is not one that another user wrote.
    """
    lines = [
        _journal_line(u_UID=uid)
        for uid in ("", "root", "-1", " 0", "0 ", "+0", "0x0", "12345678901", 0, ["0"], ["0", "0"], {})
    ]
    lines.append(json.dumps({**JOURNAL_ENTRY, "_UID": None}) + "\n")
    for line in lines:
        assert parse_line(line) is None, line[-60:]
    log = parse_log(lines)
    assert (log.events, log.lines_read, log.lines_unparsed, log.untrusted) == ([], len(lines), len(lines), [])


def test_entries_other_users_wrote_are_left_out() -> None:
    """parse_log leaves out the entries that read as events but that a user
    other than root wrote, counts them as unparsed, and keeps their events
    with that user's id. A line of another user that is no event, such as
    the disconnect that a logged in session writes as its user, is only
    unparsed. parse_lines returns what parse_log does, without those events.
    """
    lines = [
        _journal_line(u_UID="0"),
        _journal_line(u_UID="1000", MESSAGE="Accepted password for alwtest from 127.0.0.3 port 36450 ssh2"),
        _journal_line(u_UID="1000", MESSAGE="Disconnected from user alwtest 127.0.0.3 port 36450"),
        _journal_line(u_UID="33", u_PID="4242"),
        "Dec  7 20:01:01 vm sshd[1631]: Failed password for alwtest from 127.0.0.3 port 36449 ssh2",
    ]
    now = datetime(2026, 12, 9)
    log = parse_log(lines, now=now)
    assert (log.lines_read, log.lines_unparsed) == (5, 3)
    assert [(event.uid, event.raw_line) for event in log.events] == [
        (0, lines[0].rstrip("\n")),
        (None, lines[4]),
    ]
    assert [(event.uid, event.event_type, event.pid) for event in log.untrusted] == [
        (1000, EventType.ACCEPTED_PASSWORD, 1631),
        (33, EventType.FAILED_PASSWORD, 4242),
    ]
    assert parse_lines(lines, now=now) == (log.events, 5, 3)


def test_entries_other_users_wrote_are_left_out_in_a_given_year() -> None:
    """With the year of the syslog lines given, as --year does, the entries
    of other users are left out and counted the same way.
    """
    lines = [
        "Dec  7 20:00:52 vm sshd[1631]: Failed password for alwtest from 127.0.0.3 port 36449 ssh2",
        _journal_line(u_UID="1000", MESSAGE="Accepted password for alwtest from 127.0.0.3 port 36449 ssh2"),
        _journal_line(u_UID="0"),
    ]
    log = parse_log(lines, default_year=2025)
    assert (log.lines_read, log.lines_unparsed) == (3, 1)
    assert [(event.uid, event.timestamp.year) for event in log.events] == [(None, 2025), (0, 2026)]
    assert [(event.uid, event.event_type) for event in log.untrusted] == [(1000, EventType.ACCEPTED_PASSWORD)]
    assert parse_lines(lines, default_year=2025) == (log.events, 3, 1)


def test_an_entry_another_user_wrote_does_not_join_a_connection() -> None:
    """A forged failed attempt cannot stand for the guess of a real
    Invalid user line, so that line still counts as the attempt of its
    connection.
    """
    lines = [
        _journal_line(MESSAGE="Invalid user admin from 127.0.0.3 port 36449"),
        _journal_line(u_UID="1000", MESSAGE="Failed password for invalid user admin from 127.0.0.3 port 36449 ssh2"),
    ]
    log = parse_log(lines)
    assert [(event.event_type, event.failed_attempts) for event in log.events] == [(EventType.INVALID_USER, 1)]
    assert len(log.untrusted) == 1


def test_an_entry_another_user_wrote_does_not_date_the_lines_after_it(local_zone: Callable[[str], None]) -> None:
    """The syslog lines after a forged entry take their year from the lines
    before it, as if it were not there, however far off its date.
    """
    local_zone("UTC0")
    lines = [
        "Dec  7 20:00:52 vm sshd[1631]: Failed password for alwtest from 127.0.0.3 port 36449 ssh2",
        _journal_line(u_UID="1000", u_SOURCE_REALTIME_TIMESTAMP=str(32503680000 * 1_000_000)),
        "Dec  7 20:01:01 vm sshd[1631]: Accepted password for alwtest from 127.0.0.3 port 36449 ssh2",
    ]
    log = parse_log(lines, now=datetime(2026, 12, 9))
    assert [event.timestamp for event in log.events] == [datetime(2026, 12, 7, 20, 0, 52), datetime(2026, 12, 7, 20, 1, 1)]
    assert [event.timestamp.year for event in log.untrusted] == [3000]


def test_journal_export_with_entries_other_users_wrote(local_zone: Callable[[str], None]) -> None:
    """A real OpenSSH 9.6 server logged to journald while other users wrote
    entries under its name with logger, systemd-cat and journald's own
    protocol. Only the server's entries are events, all written by root.
    The session of a logged in user wrote its disconnect lines as that
    user, and they are no events, so of the five entries of uid 30036 only
    the one that systemd-cat wrote is left out.
    """
    local_zone("UTC0")
    with open(DATA_DIR / "openssh_journal_forged.json", encoding="utf-8") as handle:
        raw = [json.loads(line) for line in handle]
    with open(DATA_DIR / "openssh_journal_forged.json", encoding="utf-8") as handle:
        log = parse_log(handle)
    assert (log.lines_read, len(log.events), log.lines_unparsed) == (64, 19, 45)
    assert Counter(entry["_UID"] for entry in raw) == {"0": 45, "30036": 5, "65534": 14}
    assert {event.uid for event in log.events} == {0}
    assert Counter(event.uid for event in log.untrusted) == {65534: 14, 30036: 1}
    assert Counter(event.source_ip for event in log.untrusted) == {
        "203.0.113.99": 12,
        "127.0.0.5": 1,
        "198.51.100.50": 1,
        "192.0.2.66": 1,
    }
    assert _failed_attempts_by_ip(log.events) == {"127.0.0.2": 6, "127.0.0.5": 4}

"""Tests for authlog_watch.parser."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from pathlib import Path

from authlog_watch.models import EventType, LogEvent
from authlog_watch.parser import parse_line, parse_lines

DATA_DIR = Path(__file__).parent / "data"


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

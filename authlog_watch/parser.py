"""Parser turning raw auth.log lines into :class:`~authlog_watch.models.LogEvent`.

Only lines produced by the OpenSSH server are recognised: ``sshd`` itself,
and the ``sshd-session`` and ``sshd-auth`` processes that newer OpenSSH
releases split it into. Everything else, including
lines from ``sudo``, ``cron`` or ``systemd-logind``, and any line whose shape
does not match a known OpenSSH message, is ignored. So is a failed attempt
through a method that does not check a password, see ``_FAILED_TYPES``. A
line is never fatal: callers get ``None`` back instead of an exception.
"""

from __future__ import annotations

import calendar
import functools
import ipaddress
import re
from datetime import datetime, timedelta
from typing import Iterable

from authlog_watch.models import EventType, LogEvent

_MONTH_NUMBERS: dict[str, int] = {
    abbr: index for index, abbr in enumerate(calendar.month_abbr) if abbr
}

# A traditional syslog line: "Jan 12 03:14:02 host sshd[2211]: <message>"
_SYSLOG_LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

# An RFC 3339 line as written by modern rsyslog/systemd:
# "2026-01-12T03:14:02.123456+00:00 host sshd[2211]: <message>"
_RFC3339_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_RFC3339_TS_RE = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})T"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:\d{2})$"
)

# OpenSSH 9.8 split per-connection work into sshd-session, which writes the
# authentication messages on current releases, and OpenSSH 10.0 split the
# authentication phase further into sshd-auth.
_SSHD_PROCESSES = frozenset({"sshd", "sshd-session", "sshd-auth"})

# A candidate IPv4 or IPv6 address, with an optional zone index such as
# "%eth0" for link-local IPv6. Candidates are validated by _normalise_ip.
# The bounds fit the longest textual IPv6 address (45 characters) and a Linux
# interface name (15), so a forged line cannot inject an oversized source.
_IP_PATTERN = r"[0-9A-Fa-f:.]{2,45}(?:%[A-Za-z0-9_.-]{1,15})?"

# A dotted quad that ipaddress would accept unchanged: four octets of 0-255
# with no leading zeros. Matching it first keeps IPv4 parsing fast.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_CANONICAL_IPV4_RE = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")

# OpenSSH logs authentication results in one format (auth_log in auth.c):
# "<outcome> <method>[/<submethod>] for [invalid user ]<user> from <address>
# port <port> ssh2[: <details>]". Only the Accepted and Failed outcomes are
# read. Partial marks one step of several required methods, and Postponed an
# exchange that is still going on. The method is password, publickey,
# keyboard-interactive, hostbased, gssapi-with-mic or none, and some builds
# add gssapi-keyex. Keyboard-interactive carries a submethod such as "pam"
# when PAM asks for the password. Details, such as a key fingerprint, follow
# key based methods. Only a failure can be for an invalid user.
_RESULT_RE = re.compile(
    r"^(?P<outcome>Accepted|Failed) "
    r"(?P<method>(?P<base_method>[a-z][a-z0-9-]*)(?:/[a-z0-9_-]+)?) "
    r"for (?P<invalid>invalid user )?(?P<user>\S+) "
    rf"from (?P<ip>{_IP_PATTERN}) port (?P<port>\d+) ssh2(?P<details>:.*)?$"
)
_INVALID_USER_RE = re.compile(
    rf"^Invalid user (?P<user>\S+) from (?P<ip>{_IP_PATTERN}) port (?P<port>\d+)$"
)
_CONNECTION_CLOSED_RE = re.compile(
    r"^Connection closed by authenticating user (?P<user>\S+) "
    rf"(?P<ip>{_IP_PATTERN}) port (?P<port>\d+) \[preauth\]$"
)

# The event an "Accepted" line becomes, by its method without the submethod.
# A login through any other method is a success all the same.
_ACCEPTED_TYPES: dict[str, EventType] = {
    "password": EventType.ACCEPTED_PASSWORD,
    "publickey": EventType.ACCEPTED_PUBLICKEY,
    "keyboard-interactive": EventType.ACCEPTED_KEYBOARD_INTERACTIVE,
}

# Failed attempts count only for the methods that check a password, which are
# the ones an attacker can guess. A "Failed" line for any other method is not
# an event. A client offers its public keys one at a time, so at LogLevel
# VERBOSE an ordinary login with several keys loaded logs a failure for each
# key that does not fit. "Failed none" comes from the empty password sshd
# tries for the "none" request a client sends before any other method, when
# PermitEmptyPasswords and PasswordAuthentication are both on.
_FAILED_TYPES: dict[str, EventType] = {
    "password": EventType.FAILED_PASSWORD,
    "keyboard-interactive": EventType.FAILED_KEYBOARD_INTERACTIVE,
}

_FIXED_PATTERNS: list[tuple[re.Pattern[str], EventType]] = [
    (_INVALID_USER_RE, EventType.INVALID_USER),
    (_CONNECTION_CLOSED_RE, EventType.CONNECTION_CLOSED_PREAUTH),
]

# The same date and time in two different years lie at least 365 days
# apart. So a reading of a year-less timestamp at most this far from the
# line before is closer to it than any reading in another year.
_CLOSEST_REACH = timedelta(days=182)


@functools.lru_cache(maxsize=4096)
def _normalise_ip(value: str) -> str | None:
    """Validate a source address and return its canonical text form.

    IPv6 addresses are compressed and lowercased, so different spellings of
    the same address group as one source. An IPv4-mapped IPv6 address is
    reported as the IPv4 address it carries. Returns ``None`` for anything
    that is not a valid address. Results are cached because attack traffic
    repeats the same few addresses many times.
    """
    if _CANONICAL_IPV4_RE.fullmatch(value):
        return value
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    return str(address)


def _parse_rfc3339(value: str) -> datetime | None:
    """Parse an RFC 3339 timestamp string into a naive ``datetime``.

    The UTC offset is validated for well-formedness but then discarded: all
    timestamps in this tool, whether parsed from RFC 3339 or from year-less
    syslog lines, are kept as naive wall-clock values so the two formats can
    be compared and sorted directly. Detectors only need the relative order
    and spacing of events within a single log, not an absolute UTC instant.
    Returns ``None`` instead of raising if the string is malformed, so a
    corrupt timestamp degrades to an unparsed line rather than a crash.
    """
    match = _RFC3339_TS_RE.match(value)
    if match is None:
        return None
    frac = match.group("frac") or ""
    microsecond = int((frac + "000000")[:6]) if frac else 0
    try:
        return datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            microsecond,
        )
    except ValueError:
        return None


def _resolve_syslog_timestamp(
    month_abbr: str,
    day: str,
    time_str: str,
    default_year: int,
    previous: datetime | None,
) -> datetime | None:
    """Resolve a year-less syslog timestamp to a full ``datetime``.

    The first event seen takes ``default_year``. Every later one takes the
    year of ``previous``, the year before or the year after, whichever puts
    it closest to ``previous``. So a December line followed, in file order,
    by a January one moves into the next year, and an older, out-of-order
    December line after a January one moves back into the year before,
    while a quiet spell of days or weeks between two lines leaves the year
    as it is. Only a jump of more than half a year reads as a year boundary.
    """
    month = _MONTH_NUMBERS.get(month_abbr)
    if month is None:
        return None
    try:
        hour, minute, second = map(int, time_str.split(":"))
    except ValueError:
        return None
    return _date_in_closest_year(month, int(day), hour, minute, second, default_year, previous)


def _date_in_closest_year(
    month: int,
    day: int,
    hour: int,
    minute: int,
    second: int,
    default_year: int,
    previous: datetime | None,
) -> datetime | None:
    """Date a syslog timestamp, see :func:`_resolve_syslog_timestamp`.

    Returns ``None`` when the day does not exist in any year tried, such as
    29 February after an event in a year that is two years from a leap year.
    """
    if previous is None:
        years: tuple[int, ...] = (default_year,)
    else:
        # The year of the previous event comes first, so it wins a tie.
        years = (previous.year, previous.year - 1, previous.year + 1)
    closest = None
    for year in years:
        try:
            candidate = datetime(year, month, day, hour, minute, second)
        except ValueError:
            continue  # Not a real date in that year, such as 29 February.
        if previous is None or abs(candidate - previous) <= _CLOSEST_REACH:
            return candidate
        if closest is None or abs(candidate - previous) < abs(closest - previous):
            closest = candidate
    return closest


def _match_message(message: str) -> tuple[EventType, re.Match[str], str | None] | None:
    """Match an sshd message body against the recognised OpenSSH messages.

    Returns the event type, the match and the authentication method the
    line names, if any. Returns ``None`` when the message is none of them,
    or is a failed attempt through a method that does not count.
    """
    result = _RESULT_RE.match(message)
    if result is not None:
        outcome, method, base_method, invalid, details = result.group(
            "outcome", "method", "base_method", "invalid", "details"
        )
        if outcome == "Failed":
            # OpenSSH logs password and keyboard-interactive failures without
            # details, so text after "ssh2" cannot pass as part of the line.
            event_type = _FAILED_TYPES.get(base_method) if details is None else None
        elif invalid is None:
            event_type = _ACCEPTED_TYPES.get(base_method, EventType.ACCEPTED_OTHER)
        else:
            event_type = None
        return None if event_type is None else (event_type, result, method)
    for pattern, event_type in _FIXED_PATTERNS:
        result = pattern.match(message)
        if result is not None:
            return event_type, result, None
    return None


def parse_line(
    line: str,
    default_year: int | None = None,
    previous: datetime | None = None,
) -> LogEvent | None:
    """Parse one raw auth.log line into a :class:`LogEvent`.

    Only lines emitted by the OpenSSH server processes (``sshd``,
    ``sshd-session`` or ``sshd-auth``) that match a recognised OpenSSH
    message and carry a valid source address are turned into events. A
    login through any authentication method is recognised, a failed attempt
    only for password and keyboard-interactive authentication.
    Anything else, including malformed or truncated lines, yields ``None``.
    ``default_year`` supplies the year for syslog
    timestamps (which omit one) when there is no ``previous`` event to infer
    it from; it defaults to the current calendar year. ``previous`` is the
    timestamp of the last successfully parsed event and is used to resolve
    year rollover, see :func:`_resolve_syslog_timestamp`.
    """
    text = line.rstrip("\n")
    if not text.strip():
        return None

    year = default_year if default_year is not None else datetime.now().year

    rfc_match = _RFC3339_LINE_RE.match(text)
    syslog_match = None if rfc_match is not None else _SYSLOG_LINE_RE.match(text)
    match = rfc_match or syslog_match
    if match is None:
        return None

    if match.group("proc") not in _SSHD_PROCESSES:
        return None

    matched = _match_message(match.group("message"))
    if matched is None:
        return None
    event_type, event_match, method = matched

    source_ip = _normalise_ip(event_match.group("ip"))
    if source_ip is None:
        return None

    if rfc_match is not None:
        timestamp = _parse_rfc3339(rfc_match.group("ts"))
    else:
        assert syslog_match is not None
        timestamp = _resolve_syslog_timestamp(
            syslog_match.group("month"),
            syslog_match.group("day"),
            syslog_match.group("time"),
            year,
            previous,
        )
    if timestamp is None:
        return None

    return LogEvent(
        timestamp=timestamp,
        event_type=event_type,
        username=event_match.group("user"),
        source_ip=source_ip,
        port=int(event_match.group("port")),
        raw_line=text,
        method=method,
    )


def parse_lines(
    lines: Iterable[str],
    default_year: int | None = None,
) -> tuple[list[LogEvent], int, int]:
    """Parse many lines, returning ``(events, lines_read, lines_unparsed)``.

    The previous event's timestamp is threaded through each call to
    :func:`parse_line` so that syslog-format year rollover can be detected
    across the whole stream.
    """
    year = default_year if default_year is not None else datetime.now().year
    events: list[LogEvent] = []
    lines_read = 0
    lines_unparsed = 0
    previous: datetime | None = None

    for line in lines:
        lines_read += 1
        event = parse_line(line, default_year=year, previous=previous)
        if event is None:
            lines_unparsed += 1
            continue
        events.append(event)
        previous = event.timestamp

    return events, lines_read, lines_unparsed

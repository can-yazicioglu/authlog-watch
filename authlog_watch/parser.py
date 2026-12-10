"""Parser turning raw auth.log lines into :class:`~authlog_watch.models.LogEvent`.

Only lines produced by the OpenSSH server are recognised: ``sshd`` itself,
and the ``sshd-session`` and ``sshd-auth`` processes that newer OpenSSH
releases split it into. Everything else, including
lines from ``sudo``, ``cron`` or ``systemd-logind``, and any line whose shape
does not match a known OpenSSH message, is ignored. So is a failed attempt
through a method that does not check a password, see ``_FAILED_TYPES``. A
line can also hold a systemd journal entry as ``journalctl --output=json``
writes it, see :func:`_parse_journal_entry`. A line is never fatal: callers
get ``None`` back instead of an exception.
"""

from __future__ import annotations

import bisect
import calendar
import dataclasses
import functools
import ipaddress
import json
import operator
import re
from datetime import datetime, timedelta
from typing import Iterable

from authlog_watch.models import EventType, LogEvent, ParsedLog

_MONTH_NUMBERS: dict[str, int] = {
    abbr: index for index, abbr in enumerate(calendar.month_abbr) if abbr
}

# A traditional syslog line: "Jan 12 03:14:02 host sshd[2211]: <message>".
# Process ids have at most seven digits on Linux and five on the BSDs, so
# ten digits always fit one and a longer number is not a process id.
_SYSLOG_LINE_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d{1,10})\])?:\s*(?P<message>.*)$"
)

# An RFC 3339 line as written by modern rsyslog/systemd:
# "2026-01-12T03:14:02.123456+00:00 host sshd[2211]: <message>"
_RFC3339_LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d{1,10})\])?:\s*(?P<message>.*)$"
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

# A TCP port number has five digits at most, and parse_line checks that it
# is no more than _MAX_PORT.
_PORT_PATTERN = r"\d{1,5}"
_MAX_PORT = 65535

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
    rf"from (?P<ip>{_IP_PATTERN}) port (?P<port>{_PORT_PATTERN}) ssh2(?P<details>:.*)?$"
)
_INVALID_USER_RE = re.compile(
    rf"^Invalid user (?P<user>\S+) from (?P<ip>{_IP_PATTERN}) port (?P<port>{_PORT_PATTERN})$"
)
_CONNECTION_CLOSED_RE = re.compile(
    r"^Connection closed by authenticating user (?P<user>\S+) "
    rf"(?P<ip>{_IP_PATTERN}) port (?P<port>{_PORT_PATTERN}) \[preauth\]$"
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

# sshd can log one failed guess on more than one line. For an account that
# does not exist, "Invalid user" comes before the failed attempt, and for one
# that does, a client that disconnects while authenticating adds a closed
# connection line after its attempts. Those lines stand for an attempt of
# their own only in a connection that logged no failed attempt, such as one
# closed after keyboard-interactive guesses that sshd logs only at LogLevel
# VERBOSE.
_ATTEMPT_TYPES = frozenset({EventType.FAILED_PASSWORD, EventType.FAILED_KEYBOARD_INTERACTIVE})
_REPEAT_TYPES = frozenset({EventType.INVALID_USER, EventType.CONNECTION_CLOSED_PREAUTH})

# What the lines of one connection have in common, see parse_lines.
_connection = operator.attrgetter("host", "pid", "source_ip", "port", "username")

# sshd ends a connection that has not logged in after LoginGraceTime, two
# minutes by default, so the lines of one connection lie close together. A
# process id and source port that come back much later belong to another
# connection.
_CONNECTION_REACH = timedelta(minutes=10)

# With "$RepeatedMsgReduction on", as Ubuntu ships rsyslog, a message that
# the same process logs again word for word, with no other line between, is
# written once and then as "message repeated N times: [ <message>]" for the
# N copies held back. Several guesses in one connection often look like that
# there. A connection makes at most MaxAuthTries attempts, six by default, so
# a count above 9999 is not from a real server and leaves the line unparsed,
# rather than letting one forged line count for millions of attempts.
_REPEATED_PREFIX = "message repeated "
_REPEATED_RE = re.compile(r"^message repeated (?P<times>[1-9][0-9]{0,3}) times: \[ ?(?P<message>.*)\]$")

# "journalctl --output=json" writes each journal entry as a JSON object on a
# line of its own, see systemd.journal-fields(7). A field holds a string,
# unless its value is too large or not printable text, or the entry has the
# field more than once. journald keeps what sshd passes to syslog(3) in
# SYSLOG_IDENTIFIER, SYSLOG_PID and MESSAGE, and adds the trusted fields
# _COMM, _PID, _UID and _HOSTNAME from what it knows of the sending process.
# Entries are dated in microseconds since the epoch, and journald takes such
# a time as valid when it is above 0 and below 2**55, in September 3111.
_JOURNAL_ENTRY_START = "{"
_JOURNAL_USEC_RE = re.compile(r"[0-9]{1,17}")
_JOURNAL_USEC_LIMIT = 1 << 55
_JOURNAL_PID_RE = re.compile(r"[0-9]{1,10}")

# Any local user can log under the name of sshd, with "logger -t sshd" for
# example, but not as another user. journald takes _UID, the user id of the
# process that sent an entry, from the credentials the kernel gives it for
# the sender, or for output that journald reads from a stream, as for
# systemd-cat, for the process that opened the stream. It drops any field
# whose name starts with an underscore that a program sends itself. The
# OpenSSH server logs as root: the listener, and the privileged monitor of
# each connection, which also logs what the unprivileged child of the
# connection sends it before the login, such as the lines that end in
# "[preauth]". Only the process of a session that has logged in logs as the
# user of the session, and what it logs, such as "Disconnected from user",
# is no event. So an entry that reads as an event but was sent by a user
# other than root did not come from the server. Root itself can still write
# any entry, and so can root in a container that shares the user ids and
# the journal of the host. A user id fits 32 bits, which take at most ten
# digits.
_JOURNAL_UID_RE = re.compile(r"[0-9]{1,10}")
_ROOT_UID = 0

# The same date and time in two different years lie at least 365 days
# apart. So a reading of a year-less timestamp at most this far from the
# line before is closer to it than any reading in another year.
_CLOSEST_REACH = timedelta(days=182)

# A log cannot reach into the future. When the current year would date an
# event of a log further ahead of the clock than this, more than any
# difference between time zones explains, the log is from the year before,
# as a December log read in January is.
_FUTURE_TOLERANCE = timedelta(days=2)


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


@functools.lru_cache(maxsize=64)
def _shared_host(host: str) -> str:
    """Return the first string seen with the text of ``host``.

    A log names one host or a few on every line, so the events of a large
    log share one string per host instead of holding a copy each.
    """
    return host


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


def _read_message(message: str) -> tuple[EventType, str, str | None, str, int, int] | None:
    """Read the message of an sshd line as an event.

    Returns the event type, the username, the method, the source address in
    canonical form, the port, and how many times the line says sshd logged
    the message, which is N for a ``message repeated N times`` line. Returns
    ``None`` when the message is no event or its address or port is not
    valid.
    """
    times = 1
    repeated = _REPEATED_RE.match(message) if message.startswith(_REPEATED_PREFIX) else None
    if repeated is not None:
        times = int(repeated.group("times"))
        message = repeated.group("message")
    matched = _match_message(message)
    if matched is None:
        return None
    event_type, event_match, method = matched

    source_ip = _normalise_ip(event_match.group("ip"))
    if source_ip is None:
        return None
    port = int(event_match.group("port"))
    if port > _MAX_PORT:
        return None
    return event_type, event_match.group("user"), method, source_ip, port, times


def _journal_time(value: object) -> datetime | None:
    """Return the local time of a journal timestamp field, or ``None`` when
    the field holds no time that journald takes as valid.
    """
    if not isinstance(value, str) or _JOURNAL_USEC_RE.fullmatch(value) is None:
        return None
    usec = int(value)
    if not 0 < usec < _JOURNAL_USEC_LIMIT:
        return None
    seconds, microsecond = divmod(usec, 1_000_000)
    try:
        return datetime.fromtimestamp(seconds).replace(microsecond=microsecond)
    except (OverflowError, OSError, ValueError):
        return None


def _parse_journal_entry(text: str) -> LogEvent | None:
    """Parse one journal entry, as ``journalctl --output=json`` writes it.

    The entry is read the way ``journalctl`` shows it as a line of text. The
    program is ``SYSLOG_IDENTIFIER``, or ``_COMM`` when the entry has no
    identifier. The process id is ``_PID``, or ``SYSLOG_PID`` when the entry
    has no ``_PID``, and an entry with neither has none. The time is
    ``_SOURCE_REALTIME_TIMESTAMP``, the earliest time known for the message,
    or ``__REALTIME_TIMESTAMP``, when journald received it, if that field is
    missing or not valid. It is turned into local time, as journalctl shows
    it. The host is ``_HOSTNAME``, and the ``uid`` of the event is
    ``_UID``, the user id of the process that sent the entry. An entry is an
    event when the program is one of the OpenSSH server processes and
    ``MESSAGE`` reads as an event, as on a line of text. Anything else
    yields ``None``, including a process id or a user id that is not one, a
    message that is not printable text, and JSON that is not an object.
    """
    try:
        entry = json.loads(text)
    except (ValueError, RecursionError):
        return None
    if not isinstance(entry, dict):
        return None

    program = entry["SYSLOG_IDENTIFIER"] if "SYSLOG_IDENTIFIER" in entry else entry.get("_COMM")
    if not isinstance(program, str) or program not in _SSHD_PROCESSES:
        return None
    message = entry.get("MESSAGE")
    # sshd escapes everything but printable ASCII in what it logs, so other
    # characters, which JSON can spell out, mean the entry is not from sshd.
    if not isinstance(message, str) or not message.isprintable():
        return None
    read = _read_message(message)
    if read is None:
        return None
    event_type, username, method, source_ip, port, times = read

    timestamp = _journal_time(entry.get("_SOURCE_REALTIME_TIMESTAMP"))
    if timestamp is None:
        timestamp = _journal_time(entry.get("__REALTIME_TIMESTAMP"))
        if timestamp is None:
            return None
    pid = None
    for field in ("_PID", "SYSLOG_PID"):
        if field in entry:
            value = entry[field]
            if not isinstance(value, str) or _JOURNAL_PID_RE.fullmatch(value) is None:
                return None
            pid = int(value)
            break
    host = entry.get("_HOSTNAME")
    uid = None
    if "_UID" in entry:
        value = entry["_UID"]
        if not isinstance(value, str) or _JOURNAL_UID_RE.fullmatch(value) is None:
            return None
        uid = int(value)

    return LogEvent(
        timestamp=timestamp,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        port=port,
        raw_line=text,
        method=method,
        host=_shared_host(host) if isinstance(host, str) else None,
        pid=pid,
        times=times,
        uid=uid,
    )


def _untrusted(event: LogEvent) -> bool:
    """Return True for the event of a journal entry that a user other than
    root sent, which did not come from the OpenSSH server, see ``_ROOT_UID``.
    """
    return event.uid is not None and event.uid != _ROOT_UID


def parse_line(
    line: str,
    default_year: int | None = None,
    previous: datetime | None = None,
) -> LogEvent | None:
    """Parse one raw auth.log line into a :class:`LogEvent`.

    Only lines emitted by the OpenSSH server processes (``sshd``,
    ``sshd-session`` or ``sshd-auth``) that match a recognised OpenSSH
    message and carry a valid source address and port are turned into
    events. A login through any authentication method is recognised, and a
    failed attempt only for password and keyboard-interactive authentication.
    A ``message repeated N times`` line that rsyslog wrote in place of N
    copies of such a line is read as that line, with ``times`` set to N.
    A line that starts with ``{`` holds a journal entry as
    ``journalctl --output=json`` writes it, see
    :func:`_parse_journal_entry`. An entry that a user other than root
    wrote, as journald records in ``_UID``, did not come from the OpenSSH
    server and yields ``None`` too.
    Anything else, including malformed or truncated lines, yields ``None``.
    ``default_year`` supplies the year for syslog
    timestamps (which omit one) when there is no ``previous`` event to infer
    it from; it defaults to the current calendar year. ``previous`` is the
    timestamp of the last successfully parsed event and is used to resolve
    year rollover, see :func:`_resolve_syslog_timestamp`.
    """
    event = _parse_line(line, default_year, previous)
    return None if event is None or _untrusted(event) else event


def _parse_line(
    line: str,
    default_year: int | None,
    previous: datetime | None,
) -> LogEvent | None:
    """Parse one line as :func:`parse_line` does, but keep the event of a
    journal entry that a user other than root wrote.
    """
    text = line.rstrip("\n")
    if not text.strip():
        return None
    if text.startswith(_JOURNAL_ENTRY_START):
        return _parse_journal_entry(text)

    year = default_year if default_year is not None else datetime.now().year

    rfc_match = _RFC3339_LINE_RE.match(text)
    syslog_match = None if rfc_match is not None else _SYSLOG_LINE_RE.match(text)
    match = rfc_match or syslog_match
    if match is None:
        return None

    if match.group("proc") not in _SSHD_PROCESSES:
        return None

    read = _read_message(match.group("message"))
    if read is None:
        return None
    event_type, username, method, source_ip, port, times = read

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

    pid = match.group("pid")
    return LogEvent(
        timestamp=timestamp,
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        port=port,
        raw_line=text,
        method=method,
        host=_shared_host(match.group("host")),
        pid=None if pid is None else int(pid),
        times=times,
    )


def parse_lines(
    lines: Iterable[str],
    default_year: int | None = None,
    now: datetime | None = None,
) -> tuple[list[LogEvent], int, int]:
    """Parse many lines, returning ``(events, lines_read, lines_unparsed)``.

    :func:`parse_log` reads them the same way, and also returns the journal
    entries it left out because a user other than root wrote them.

    The previous event's timestamp is threaded through each call to
    :func:`parse_line` so that syslog-format year rollover can be detected
    across the whole stream.

    Without ``default_year``, the syslog lines before the first RFC 3339
    line or journal entry take the latest years that date none of them more
    than two days after ``now`` (default: the current time), so a December
    log read in January stays in the December before. The lines after an
    RFC 3339 line or a journal entry take their year from it. The lines are
    read once, so they can come from an iterator such as a pipe.

    Each failed attempt counts once, however many lines sshd logs for it.
    An ``Invalid user`` line or a closed connection line gets
    ``repeats_attempt`` when its connection also logged a failed password
    or keyboard-interactive attempt, which then stands for the guess. The
    lines of one connection share the host, the process id, the source
    address and port, and the username, which OpenSSH does not let a client
    change within a connection, and lie at most ten minutes apart. A line
    without a process id is never taken to repeat another, so it counts on
    its own. Lines are joined wherever they are in the log, so a log in any
    order is read the same.
    """
    log = parse_log(lines, default_year=default_year, now=now)
    return log.events, log.lines_read, log.lines_unparsed


def parse_log(
    lines: Iterable[str],
    default_year: int | None = None,
    now: datetime | None = None,
) -> ParsedLog:
    """Parse many lines as :func:`parse_lines` does, and return what it
    returns as a :class:`~authlog_watch.models.ParsedLog`.

    A journal entry that reads as an event but was written by a user other
    than root, as journald records in ``_UID``, did not come from the
    OpenSSH server. Such an entry is left out of the events and counts as
    unparsed, so that a forged entry cannot add a failure or a login. Its
    event, with that user id as its ``uid``, goes to ``untrusted`` instead.
    """
    if default_year is not None:
        events, lines_read, lines_unparsed, _, untrusted = _parse_from_year(lines, default_year)
    else:
        clock = now if now is not None else datetime.now()
        try:
            limit = clock + _FUTURE_TOLERANCE
        except OverflowError:
            limit = datetime.max
        events, lines_read, lines_unparsed, leading, untrusted = _parse_from_year(lines, clock.year, limit)
        # The first event already starts in a year that keeps it out of the
        # future, so this only moves a log that runs on for more than a year.
        year = events[0].timestamp.year if leading else 1
        while year > 1 and max((events[index].timestamp for index in range(leading)), default=limit) > limit:
            year -= 1
            removed = _date_again(events, leading, year)
            leading -= removed
            lines_unparsed += removed
    _mark_repeated_attempts(events)
    return ParsedLog(events, lines_read, lines_unparsed, untrusted)


def _mark_repeated_attempts(events: list[LogEvent]) -> None:
    """Set ``repeats_attempt`` on the ``Invalid user`` and closed connection
    lines of connections that logged a failed attempt.

    The events are new and nothing else holds them yet, so the flag is set
    in place. :func:`dataclasses.replace` would build a second event for
    each such line, which costs a large log noticeable time. The times of
    each connection's attempts are sorted, so that finding the ones next to
    a line takes a binary search even when forged lines give one connection
    thousands of them.
    """
    attempted: dict[tuple[object, ...], list[datetime]] = {}
    candidates: list[LogEvent] = []
    for event in events:
        if event.pid is None:
            continue
        if event.event_type in _ATTEMPT_TYPES:
            attempted.setdefault(_connection(event), []).append(event.timestamp)
        elif event.event_type in _REPEAT_TYPES:
            candidates.append(event)
    for stamps in attempted.values():
        stamps.sort()
    for event in candidates:
        stamps = attempted.get(_connection(event))
        if stamps is None:
            continue
        # The attempts closest in time lie on either side of the insertion
        # point. Comparing differences keeps clear of the ends of datetime.
        index = bisect.bisect_left(stamps, event.timestamp)
        if (index < len(stamps) and stamps[index] - event.timestamp <= _CONNECTION_REACH) or (
            index > 0 and event.timestamp - stamps[index - 1] <= _CONNECTION_REACH
        ):
            object.__setattr__(event, "repeats_attempt", True)


def _parse_from_year(
    lines: Iterable[str],
    year: int,
    limit: datetime | None = None,
) -> tuple[list[LogEvent], int, int, int, list[LogEvent]]:
    """Parse lines with syslog timestamps starting in ``year``.

    With a ``limit``, the first event instead starts in the latest year, up
    to ``year``, that has its date and does not put it after ``limit``.
    Returns the events, the number of lines read and of lines not parsed,
    how many of the events come before the first RFC 3339 event or journal
    entry, and the events of the journal entries left out because a user
    other than root wrote them. The leading events are the ones whose year
    follows from the first one.
    """
    events: list[LogEvent] = []
    untrusted: list[LogEvent] = []
    lines_read = 0
    lines_unparsed = 0
    leading = 0
    anchored = False
    previous: datetime | None = None
    first_year = year

    for line in lines:
        lines_read += 1
        if previous is None and limit is not None:
            year = _first_year(line, first_year, limit)
        event = _parse_line(line, default_year=year, previous=previous)
        if event is None:
            lines_unparsed += 1
            continue
        if _untrusted(event):
            lines_unparsed += 1
            untrusted.append(event)
            continue
        events.append(event)
        previous = event.timestamp
        if not anchored:
            # An RFC 3339 line starts with its year and a journal entry with
            # a brace. Both carry their year, a syslog line starts with a month.
            if event.raw_line[:1].isdigit() or event.raw_line.startswith(_JOURNAL_ENTRY_START):
                anchored = True
            else:
                leading += 1

    return events, lines_read, lines_unparsed, leading, untrusted


def _first_year(line: str, year: int, limit: datetime) -> int:
    """Return the latest year, from ``year`` back, that has the date of the
    syslog line ``line`` and does not put it after ``limit``.

    Eight years back always reach a 29 February. Any other line, or a date
    that no year tried can hold, keeps ``year``.
    """
    match = _SYSLOG_LINE_RE.match(line)
    month = None if match is None else _MONTH_NUMBERS.get(match.group("month"))
    if match is None or month is None:
        return year
    try:
        hour, minute, second = map(int, match.group("time").split(":"))
        day = int(match.group("day"))
    except ValueError:
        return year
    for candidate in range(year, max(year - 8, 0), -1):
        try:
            stamp = datetime(candidate, month, day, hour, minute, second)
        except ValueError:
            continue  # Not a real date in that year, such as 29 February.
        if stamp <= limit:
            return candidate
    return year


def _date_again(events: list[LogEvent], leading: int, year: int) -> int:
    """Date the first ``leading`` events again as if their syslog timestamps
    started in ``year``, in place.

    An event whose day does not exist where it lands, such as 29 February in
    a year without one, is removed, as reading its line in that year would
    leave it unparsed. A line the first reading left unparsed for that
    reason stays unparsed. Returns how many events were removed.
    """
    kept = 0
    previous: datetime | None = None
    for index in range(leading):
        event = events[index]
        stamp = event.timestamp
        timestamp = _date_in_closest_year(
            stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second, year, previous
        )
        if timestamp is None:
            continue
        events[kept] = dataclasses.replace(event, timestamp=timestamp)
        kept += 1
        previous = timestamp
    del events[kept:leading]
    return leading - kept

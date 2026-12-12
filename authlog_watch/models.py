"""Data model for authlog-watch: parsed events, findings, and scan results."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class Severity(enum.IntEnum):
    """Ordered severity levels for findings, from least to most urgent."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        """Return the severity name in title case, e.g. 'Critical'."""
        return self.name.title()


class EventType(enum.Enum):
    """Kinds of sshd authentication events this tool recognises.

    ``FAILED_KEYBOARD_INTERACTIVE`` and ``ACCEPTED_KEYBOARD_INTERACTIVE`` cover
    keyboard-interactive authentication, which is how OpenSSH logs a password
    typed into a PAM prompt. ``ACCEPTED_OTHER`` is a login through any other
    method, such as host-based, GSSAPI, or ``none`` for an account with an
    empty password. :attr:`LogEvent.method` names the method in each case.
    """

    FAILED_PASSWORD = "failed_password"
    ACCEPTED_PASSWORD = "accepted_password"
    ACCEPTED_PUBLICKEY = "accepted_publickey"
    INVALID_USER = "invalid_user"
    CONNECTION_CLOSED_PREAUTH = "connection_closed_preauth"
    FAILED_KEYBOARD_INTERACTIVE = "failed_keyboard_interactive"
    ACCEPTED_KEYBOARD_INTERACTIVE = "accepted_keyboard_interactive"
    ACCEPTED_OTHER = "accepted_other"


_FAILURE_TYPES = frozenset(
    {
        EventType.FAILED_PASSWORD,
        EventType.FAILED_KEYBOARD_INTERACTIVE,
        EventType.INVALID_USER,
        EventType.CONNECTION_CLOSED_PREAUTH,
    }
)

_SUCCESS_TYPES = frozenset(
    {
        EventType.ACCEPTED_PASSWORD,
        EventType.ACCEPTED_PUBLICKEY,
        EventType.ACCEPTED_KEYBOARD_INTERACTIVE,
        EventType.ACCEPTED_OTHER,
    }
)


@dataclass(frozen=True)
class LogEvent:
    """A single parsed sshd authentication event from an auth log line.

    ``method`` is the authentication method as OpenSSH logged it, for example
    ``password`` or ``keyboard-interactive/pam``. It is ``None`` for events
    whose line names no method, such as ``Invalid user`` lines. ``host`` and
    ``pid`` are the host name and the process id the line was logged under,
    ``pid`` being ``None`` for a line that gives none. ``times`` is how many
    times the line says sshd logged its message: 1, or N for a line that
    rsyslog wrote as ``message repeated N times: [ <message>]`` in place of N
    copies of the line before it.

    ``repeats_attempt`` is True for a line that only repeats a failed attempt
    another line of the same connection already counts, such as the
    ``Invalid user`` line logged before a failed password for that user. See
    :func:`authlog_watch.parser.parse_lines`, which sets it.

    ``uid`` is the user id of the process that wrote a journal entry, as
    journald records it in ``_UID``. It is ``None`` for a line of text and
    for an entry saved without that field. The parser leaves out the entries
    that a user other than root wrote, see
    :func:`authlog_watch.parser.parse_log`.

    These six fields are left out of equality and hashing, since
    ``raw_line`` already holds all of them but ``repeats_attempt``, which
    describes the lines around this one, so an event built from the other
    fields still compares equal to the parsed one.
    """

    timestamp: datetime
    event_type: EventType
    username: str
    source_ip: str
    port: int | None
    raw_line: str
    method: str | None = field(default=None, compare=False)
    host: str | None = field(default=None, compare=False)
    pid: int | None = field(default=None, compare=False)
    times: int = field(default=1, compare=False)
    repeats_attempt: bool = field(default=False, compare=False)
    uid: int | None = field(default=None, compare=False)

    @property
    def is_failure(self) -> bool:
        """Return True if this event represents a failed authentication attempt."""
        return self.event_type in _FAILURE_TYPES

    @property
    def failed_attempts(self) -> int:
        """Return how many failed attempts this event counts: ``times`` for a
        failed attempt, and 0 for a success or for a line that repeats an
        attempt another line counts.
        """
        if self.repeats_attempt or self.event_type not in _FAILURE_TYPES:
            return 0
        return self.times

    @property
    def is_success(self) -> bool:
        """Return True if this event represents a successful authentication."""
        return self.event_type in _SUCCESS_TYPES


@dataclass(frozen=True)
class Finding:
    """A single detection result produced by one of the brute force rules."""

    rule: str
    severity: Severity
    source_ip: str
    summary: str
    evidence: dict[str, Any]
    first_seen: datetime
    last_seen: datetime

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dict representation of this finding."""
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "source_ip": self.source_ip,
            "summary": self.summary,
            "evidence": self.evidence,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
        }


@dataclass
class ParsedLog:
    """The lines of a log as :func:`authlog_watch.parser.parse_log` read them.

    ``events``, ``lines_read`` and ``lines_unparsed`` are what
    :func:`authlog_watch.parser.parse_lines` returns. ``untrusted`` holds
    the events of the journal entries that were left out because a user
    other than root wrote them, each with that user's id as its ``uid``.
    Those entries count among the unparsed lines.
    """

    events: list[LogEvent] = field(default_factory=list)
    lines_read: int = 0
    lines_unparsed: int = 0
    untrusted: list[LogEvent] = field(default_factory=list)


@dataclass
class ScanResult:
    """The outcome of scanning an auth log: findings plus parse statistics.

    ``since`` and ``until`` are the time range the findings were judged on,
    when the scan was limited to one, and ``events_in_range`` is how many of
    the parsed events fell inside it. All three stay ``None`` for a scan of
    the whole log.

    ``untrusted`` counts the journal entries left out because a user other
    than root wrote them, by that user's id. In a scan limited to a time
    range it counts only the entries inside the range.

    ``before_range_unread`` is True when the failures before a ``--since``
    time could not be read, as when journalctl failed to read the journal
    before the range, so that they did not count towards the logins inside
    it.
    """

    findings: list[Finding] = field(default_factory=list)
    events_parsed: int = 0
    lines_read: int = 0
    lines_unparsed: int = 0
    since: datetime | None = None
    until: datetime | None = None
    events_in_range: int | None = None
    untrusted: dict[int, int] = field(default_factory=dict)
    before_range_unread: bool = False

    @property
    def has_range(self) -> bool:
        """Return True if the scan was limited to a time range."""
        return self.since is not None or self.until is not None

    @property
    def max_severity(self) -> Severity:
        """Return the highest severity among findings, or INFO if there are none."""
        if not self.findings:
            return Severity.INFO
        return max(finding.severity for finding in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe dict representation of this scan result.

        The range keys are added only for a scan limited to a time range, the
        keys of the entries left out only when some were, and
        ``failures_before_range_unread`` only when the failures before the
        range could not be read, so the output of any other scan keeps
        exactly its earlier keys.
        """
        result: dict[str, Any] = {
            "findings": [finding.to_dict() for finding in self.findings],
            "events_parsed": self.events_parsed,
            "lines_read": self.lines_read,
            "lines_unparsed": self.lines_unparsed,
            "max_severity": self.max_severity.label,
        }
        if self.has_range:
            result["since"] = self.since.isoformat() if self.since is not None else None
            result["until"] = self.until.isoformat() if self.until is not None else None
            result["events_in_range"] = self.events_in_range
        if self.untrusted:
            result["entries_untrusted"] = sum(self.untrusted.values())
            result["untrusted_writers"] = [
                {"uid": uid, "entries": count} for uid, count in sorted(self.untrusted.items())
            ]
        if self.before_range_unread:
            result["failures_before_range_unread"] = True
        return result

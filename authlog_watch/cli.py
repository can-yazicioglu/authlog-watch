"""Command line entry point for authlog-watch."""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import errno
import io
import operator
import os
import sys
import traceback
from collections import Counter
from datetime import MAXYEAR, MINYEAR, datetime, timedelta
from typing import Callable, TextIO

from authlog_watch import __version__
from authlog_watch.detectors import DetectorConfig, run_detectors
from authlog_watch.journal import LOOKBACK, MARGIN, JournalError, JournalReader
from authlog_watch.models import LogEvent, ScanResult, Severity
from authlog_watch.parser import _mark_repeated_attempts, parse_line, parse_log
from authlog_watch.report import render_json, render_text
from authlog_watch.timerange import events_in_range, parse_time

_DEFAULTS = DetectorConfig()
_SEVERITY_CHOICES = ["info", "low", "medium", "high", "critical"]
_DEFAULT_PATH = "/var/log/auth.log"

# The clock that spans such as "2h" count back from, and that the year of
# syslog timestamps is checked against. Tests replace it.
_now = datetime.now

# The second read of the journal, for the failures before a --since time,
# takes a day of entries, and an address that logs in inside the range can
# have failed all day. Its events are counted a block at a time as they are
# read, rather than all kept, see _RunsBefore, in blocks of at least this
# many events. Tests make it smaller.
_BLOCK_EVENTS = 10_000

_timestamp = operator.attrgetter("timestamp")

# The longest burst window, in seconds, that a timedelta can hold, a little
# under a thousand million days.
_LONGEST_WINDOW = timedelta.max // timedelta(seconds=1)


def _whole_number(lowest: int, highest: int | None = None) -> Callable[[str], int]:
    """Return an ``argparse`` type that reads a whole number from ``lowest``
    to ``highest``, or of at least ``lowest`` when ``highest`` is ``None``.

    Out of range, a window broke the scan, at the first burst for no
    seconds, at the first failure for fewer, and at once for one longer
    than a timedelta holds, and a year that no date has read no syslog line
    and reported nothing found, so such a value is a usage error. So is a
    number of addresses below 1 for ``--distributed-threshold``, which would
    flag every password login. The older thresholds take any number, as
    they always have.
    """

    def read(text: str) -> int:
        try:
            value = int(text)
        except ValueError:
            # What argparse says for type=int.
            raise argparse.ArgumentTypeError(f"invalid int value: {text!r}") from None
        if highest is None and value < lowest:
            raise argparse.ArgumentTypeError(f"must be at least {lowest}, not {text}")
        if highest is not None and not lowest <= value <= highest:
            raise argparse.ArgumentTypeError(f"must be from {lowest} to {highest}, not {text}")
        return value

    return read


def build_parser() -> argparse.ArgumentParser:
    """Build the ``argparse`` parser for the authlog-watch command line."""
    parser = argparse.ArgumentParser(
        prog="authlog-watch",
        description=(
            "Scan a Linux SSH auth log for brute force activity and report "
            "the source IPs involved, classified by severity."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help=(
            'Path to the log file, or "-" to read stdin. It can also hold '
            f"journal entries from journalctl --output=json. Default: {_DEFAULT_PATH}"
        ),
    )
    parser.add_argument(
        "--journal",
        action="store_true",
        help=(
            "Read the sshd entries of the systemd journal through journalctl, "
            "instead of a log file. Needs systemd 236 or later"
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit JSON instead of the text report",
    )
    parser.add_argument(
        "--min-severity",
        choices=_SEVERITY_CHOICES,
        default="low",
        help=(
            "Findings below this level are dropped from output and ignored "
            "when computing the exit code. Default: low"
        ),
    )
    parser.add_argument(
        "--volume-threshold",
        type=int,
        default=_DEFAULTS.volume_threshold,
        help=f"Total failures from one IP to flag as high volume. Default: {_DEFAULTS.volume_threshold}",
    )
    parser.add_argument(
        "--window-seconds",
        type=_whole_number(1, _LONGEST_WINDOW),
        default=_DEFAULTS.window_seconds,
        help=f"Length of the burst detection window, in seconds. Default: {_DEFAULTS.window_seconds}",
    )
    parser.add_argument(
        "--window-threshold",
        type=int,
        default=_DEFAULTS.window_threshold,
        help=f"Failures inside the window to flag a burst. Default: {_DEFAULTS.window_threshold}",
    )
    parser.add_argument(
        "--spray-threshold",
        type=int,
        default=_DEFAULTS.spray_threshold,
        help=f"Distinct usernames from one IP to flag username spray. Default: {_DEFAULTS.spray_threshold}",
    )
    parser.add_argument(
        "--success-after-failures",
        type=int,
        default=_DEFAULTS.success_after_failures,
        help=(
            "Failures preceding a success, from the same IP, to flag it as "
            f"critical. Default: {_DEFAULTS.success_after_failures}"
        ),
    )
    # A name that starts with --su would make abbreviations such as --succ,
    # which argparse reads as --success-after-failures, ambiguous.
    parser.add_argument(
        "--distributed-threshold",
        type=_whole_number(1),
        default=_DEFAULTS.distributed_threshold,
        help=(
            "Distinct IPs with failures on one account since its last password "
            "login, to flag a password login to it as critical. At least 1. "
            f"Default: {_DEFAULTS.distributed_threshold}"
        ),
    )
    parser.add_argument(
        "--year",
        type=_whole_number(MINYEAR, MAXYEAR),
        default=None,
        help=(
            f"Year to assume for syslog timestamps that omit it, from {MINYEAR} to "
            f"{MAXYEAR}. Default: the current year, moved back for a log it would "
            "date more than two days into the future"
        ),
    )
    parser.add_argument(
        "--since",
        metavar="TIME",
        default=None,
        help=(
            "Judge only events at or after TIME, though the failures before it "
            "count towards a login after it. TIME is a local date and time such "
            "as 2026-01-12T03:15, a span before now such as 30m, 2h or 7d, "
            "today, yesterday or now. Default: the start of the log"
        ),
    )
    parser.add_argument(
        "--until",
        metavar="TIME",
        default=None,
        help="Judge only events before TIME, given as for --since. Default: the end of the log",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"authlog-watch {__version__}",
    )
    return parser


class _RunsBefore:
    """The failed attempts of each address since its last login before a
    time, counted from events that come in about the order of their times,
    as journalctl writes them.

    An event waits until the events read reach twenty minutes past it. By
    then the lines of its connection, which lie at most ten minutes apart,
    see ``MARGIN``, have come and been joined to it, even those that came
    up to ten minutes out of time order. Then it is counted in the order of
    the times, as
    :func:`~authlog_watch.detectors.detect_success_after_failures` counts
    events. journalctl writes entries in the order they came, so an event
    comes further out of the order of the local times only where the clock
    was set back, or in the hour that repeats when the clocks go back. Such
    an event counts after the events counted before it came, rather than
    at its time.
    """

    def __init__(self, before: datetime) -> None:
        self._before = before
        self._newest: datetime | None = None
        # The events not counted yet, in the order they came, and how many
        # of them came since the waiting events were last counted.
        self._waiting: list[LogEvent] = []
        self._fresh = 0
        # Each address with its failed attempts since its last login, and
        # the first event that counts towards them.
        self._runs: dict[str, tuple[int, LogEvent]] = {}

    def add(self, event: LogEvent) -> None:
        """Take the next event."""
        self._waiting.append(event)
        if self._newest is None or event.timestamp > self._newest:
            self._newest = event.timestamp
        self._fresh += 1
        # At least as many events come between two counts as wait after the
        # first, so that joining the lines takes linear time.
        if self._fresh >= max(_BLOCK_EVENTS, len(self._waiting) - self._fresh):
            self._count(min(self._newest - 2 * MARGIN, self._before))

    def _count(self, end: datetime) -> None:
        """Count the waiting events before ``end``."""
        self._fresh = 0
        # This marks in place the lines that repeat a guess of their
        # connection, which stay marked as they wait.
        _mark_repeated_attempts(self._waiting)
        ready = sorted((event for event in self._waiting if event.timestamp < end), key=_timestamp)
        self._waiting = [event for event in self._waiting if event.timestamp >= end]
        for event in ready:
            if not event.is_failure:
                self._runs.pop(event.source_ip, None)
            elif event.failed_attempts:
                attempts, first = self._runs.get(event.source_ip, (0, event))
                self._runs[event.source_ip] = (attempts + event.failed_attempts, first)

    def events(self) -> list[LogEvent]:
        """Count the events before the time, and return for each address
        with failed attempts since its last login one event that counts
        them all, dated at the first of them.
        """
        self._count(self._before)
        return [dataclasses.replace(first, times=attempts) for attempts, first in self._runs.values()]


def _journal_before(since: datetime, addresses: set[str], shown: str) -> list[LogEvent]:
    """Read the journal again from a day before ``since``, see ``LOOKBACK``,
    and return for each of ``addresses`` with failed attempts since its last
    login before ``since`` one event that counts them all, see
    ``_RunsBefore``.

    Only the entries from those addresses are kept, and only until they are
    counted, so a day of entries costs the time to read it but little
    memory. The read goes on to ten minutes after ``since``, so that the
    lines of a connection across ``since`` are joined as in the first read.
    Warnings that journalctl writes are passed on, apart from those in
    ``shown``, which the first read passed on already.
    """
    reader = JournalReader(since, since, lookback=LOOKBACK)
    runs = _RunsBefore(since)
    for line in reader:
        event = parse_line(line)
        if event is not None and event.source_ip in addresses:
            runs.add(event)
    passed_on = set(shown.splitlines())
    for warning in reader.warnings.splitlines():
        if warning not in passed_on:
            print(f"journalctl: {warning}", file=sys.stderr)
    return runs.events()


def _read_log(path: str) -> list[str]:
    """Return the lines of the log file at ``path``, or of standard input
    for ``"-"``.

    Both are read alike, as UTF-8 with any byte that does not fit replaced,
    and with ``\\r\\n`` and ``\\r`` ending a line as ``\\n`` does. Python
    reads standard input in the encoding of the locale instead, and in a
    locale such as en_US.UTF-8 fails at the first byte that does not fit,
    and on POSIX it ends lines only at ``\\n``, so that no line of a log
    with Windows line endings would match.
    """
    if path != "-":
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.readlines()
    stdin = sys.stdin
    # Python has no standard input when it starts with that closed, and a
    # program that calls main can close it.
    if stdin is None or stdin.closed:
        raise OSError(errno.EBADF, "it is closed")
    if isinstance(stdin, io.TextIOWrapper):
        # Once a caller has read part of it, it can only be read as it is.
        with contextlib.suppress(io.UnsupportedOperation):
            stdin.reconfigure(encoding="utf-8", errors="replace", newline=None)
    return stdin.readlines()


def _discard(stream: TextIO) -> None:
    """Send the rest of what is written to ``stream`` nowhere, once a
    write to it has failed.

    Python writes out what it still holds of standard output and standard
    error as it exits, and would fail again, on a closed pipe or a full
    disk, and then exit 120, so the stream is moved to the null device, as
    the note on SIGPIPE in the documentation of the signal module shows. A
    stream that has no file descriptor, as a program that calls main can
    set, is left as it is.
    """
    try:
        descriptor = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return
    null = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(null, descriptor)
    finally:
        os.close(null)


def main(argv: list[str] | None = None) -> int:
    """Run the authlog-watch CLI and return a process exit code.

    Exit codes: 0 when no findings meet ``--min-severity``, 1 when at least
    one does, 2 for usage errors, a log that cannot be read, or a journal
    that journalctl cannot read. A ``--since`` or ``--until`` value that
    cannot be read, or a ``--since`` later than ``--until``, is a usage
    error, and so are a path given with ``--journal``, a
    ``--window-seconds`` or ``--year`` out of range and a
    ``--distributed-threshold`` below 1. With ``--journal``, a
    login inside the range has journalctl read the day before the range
    too, for the failures before the login. When that read fails, the
    report warns that those failures do not count, and a scan with no
    findings exits 2.

    When the reader of the report goes away before the end, as ``head``
    does, the rest of the report is dropped, and the exit code still tells
    what the scan found. When the report cannot be written for another
    reason, such as a full disk, the error says so, and a scan with no
    findings exits 2 as well. Any other error that stops the scan is a
    bug. Python would exit 1, the code for findings, so its traceback is
    written and the code is 2 instead.
    """
    try:
        return _scan(argv)
    except Exception as error:
        # Standard error can be closed, or on a full disk as well.
        if sys.stderr is not None:
            try:
                traceback.print_exc()
                print(
                    f"authlog-watch: error: unexpected {type(error).__name__}, the scan did not finish",
                    file=sys.stderr,
                )
            except OSError:
                _discard(sys.stderr)
        return 2


def _scan(argv: list[str] | None) -> int:
    """Run the CLI as :func:`main` does, which turns an error this does not
    expect into exit code 2.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.journal and args.path is not None:
        parser.error("argument --journal: not allowed with argument path")

    # Both bounds count back from the same moment, so "--since 2h --until 1h"
    # is exactly one hour long.
    now = _now().replace(microsecond=0)
    bounds: dict[str, datetime | None] = {}
    for flag, value in (("--since", args.since), ("--until", args.until)):
        try:
            bounds[flag] = None if value is None else parse_time(value, now)
        except ValueError as error:
            parser.error(f"argument {flag}: {error}")
    since, until = bounds["--since"], bounds["--until"]
    # Equal bounds are an empty range rather than an error. A job that runs
    # every hour gets them in the hour that repeats when the clocks go back.
    if since is not None and until is not None and since > until:
        parser.error(f"--since {since.isoformat()} is later than --until {until.isoformat()}")

    if args.journal:
        journal = JournalReader(since, until)
        try:
            log = parse_log(journal, default_year=args.year, now=now)
        except JournalError as error:
            print(f"authlog-watch: error: {error}", file=sys.stderr)
            return 2
        for warning in journal.warnings.splitlines():
            print(f"journalctl: {warning}", file=sys.stderr)
    else:
        path = _DEFAULT_PATH if args.path is None else args.path
        try:
            lines = _read_log(path)
        except FileNotFoundError:
            # Many systems keep their logs only in the journal now, and
            # write no auth.log at all.
            hint = ""
            if args.path is None:
                hint = " (where logs are kept only in the systemd journal, use --journal)"
            print(f"authlog-watch: error: log file not found: {path}{hint}", file=sys.stderr)
            return 2
        except PermissionError:
            print(
                f"authlog-watch: error: permission denied reading {path} "
                "(try running with sudo)",
                file=sys.stderr,
            )
            return 2
        except IsADirectoryError:
            print(f"authlog-watch: error: {path} is a directory, not a log file", file=sys.stderr)
            return 2
        except OSError as error:
            # Such as a closed standard input, a loop of symbolic links, or
            # a disk that fails during the read.
            name = "standard input" if path == "-" else path
            print(f"authlog-watch: error: cannot read {name}: {error.strerror or error}", file=sys.stderr)
            return 2
        log = parse_log(lines, default_year=args.year, now=now)

    # Every line read is parsed, even outside the range, so that syslog
    # timestamps keep their year across a new year and the lines of one
    # connection are joined across the ends of the range.
    has_range = since is not None or until is not None
    judged = events_in_range(log.events, since, until) if has_range else log.events
    # A login inside the range is judged with the failures from its address
    # before the range as well, so a brute force that began before the range
    # is reported in full when its login falls inside it.
    earlier: list[LogEvent] = []
    incomplete = False
    if since is not None and not args.journal:
        earlier = events_in_range(log.events, None, since)
    elif since is not None:
        # The journal was read from only ten minutes before the range. Only
        # the addresses that log in inside the range need more of it.
        addresses = {event.source_ip for event in judged if event.is_success}
        if addresses:
            try:
                earlier = _journal_before(since, addresses, shown=journal.warnings)
            except JournalError as error:
                # Failures before the range only add to the runs that end in
                # the logins inside it, so what is found without them is
                # found with them too, and is reported with a warning.
                print(
                    f"authlog-watch: error: cannot read the failures before --since: {error}",
                    file=sys.stderr,
                )
                incomplete = True
    # Journal entries that other users wrote under the name of sshd are
    # reported for the range they fall in, like the findings, so that runs
    # judging one hour each report every such entry once.
    untrusted = events_in_range(log.untrusted, since, until) if has_range else log.untrusted

    config = DetectorConfig(
        volume_threshold=args.volume_threshold,
        window_seconds=args.window_seconds,
        window_threshold=args.window_threshold,
        spray_threshold=args.spray_threshold,
        success_after_failures=args.success_after_failures,
        distributed_threshold=args.distributed_threshold,
    )
    findings = run_detectors(judged, config, earlier)

    min_severity = Severity[args.min_severity.upper()]
    findings = [finding for finding in findings if finding.severity >= min_severity]

    result = ScanResult(
        findings=findings,
        events_parsed=len(log.events),
        lines_read=log.lines_read,
        lines_unparsed=log.lines_unparsed,
        since=since,
        until=until,
        events_in_range=len(judged) if has_range else None,
        untrusted=dict(Counter(event.uid for event in untrusted if event.uid is not None)),
        before_range_unread=incomplete,
    )

    # Python has no standard output when it starts with that closed, and
    # then prints nothing, but the exit code still counts.
    use_color = (
        not args.no_color
        and sys.stdout is not None
        and sys.stdout.isatty()
        and not os.environ.get("NO_COLOR")
    )
    report = render_json(result) if args.json else render_text(result, use_color=use_color)
    written = True
    try:
        if isinstance(sys.stdout, io.TextIOWrapper):
            # A username can hold a character that the encoding of the
            # locale has no byte for, such as the one that stands in for a
            # byte that is not UTF-8. It is written as an escape, as on
            # standard error. This writes out what a caller left first.
            sys.stdout.reconfigure(errors="backslashreplace")
        print(report)
        # Write it all now, so that an error is noticed here rather than
        # as Python exits.
        if sys.stdout is not None:
            sys.stdout.flush()
    except BrokenPipeError:
        # The reader went away, as head does once it has the lines it
        # wants, which is no error.
        _discard(sys.stdout)
    except OSError as error:
        _discard(sys.stdout)
        written = False
        try:
            print(f"authlog-watch: error: cannot write the report: {error.strerror or error}", file=sys.stderr)
        except OSError:
            # Standard error can be on the same full disk.
            _discard(sys.stderr)

    if findings:
        return 1
    # A scan that found nothing without the failures before the range
    # cannot tell that nothing is there, and one that could not write its
    # report did not say so.
    return 2 if incomplete or not written else 0

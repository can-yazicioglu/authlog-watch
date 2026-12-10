"""Command line entry point for authlog-watch."""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from datetime import datetime

from authlog_watch import __version__
from authlog_watch.detectors import DetectorConfig, run_detectors
from authlog_watch.journal import JournalError, JournalReader
from authlog_watch.models import ScanResult, Severity
from authlog_watch.parser import parse_log
from authlog_watch.report import render_json, render_text
from authlog_watch.timerange import events_in_range, parse_time

_DEFAULTS = DetectorConfig()
_SEVERITY_CHOICES = ["info", "low", "medium", "high", "critical"]
_DEFAULT_PATH = "/var/log/auth.log"

# The clock that spans such as "2h" count back from, and that the year of
# syslog timestamps is checked against. Tests replace it.
_now = datetime.now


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
        type=int,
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
    parser.add_argument(
        "--year",
        type=int,
        default=None,
        help=(
            "Year to assume for syslog timestamps that omit it. Default: the "
            "current year, moved back for a log it would date more than two days "
            "into the future"
        ),
    )
    parser.add_argument(
        "--since",
        metavar="TIME",
        default=None,
        help=(
            "Judge only events at or after TIME: a local date and time such as "
            "2026-01-12T03:15, a span before now such as 30m, 2h or 7d, today, "
            "yesterday or now. Default: the start of the log"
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


def main(argv: list[str] | None = None) -> int:
    """Run the authlog-watch CLI and return a process exit code.

    Exit codes: 0 when no findings meet ``--min-severity``, 1 when at least
    one does, 2 for usage errors, a missing file, a permission error, or a
    journal that journalctl cannot read. A ``--since`` or ``--until`` value
    that cannot be read, or a ``--since`` later than ``--until``, is a usage
    error, and so is a path given with ``--journal``.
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
            if path == "-":
                lines = sys.stdin.readlines()
            else:
                with open(path, "r", encoding="utf-8", errors="replace") as handle:
                    lines = handle.readlines()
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
        log = parse_log(lines, default_year=args.year, now=now)

    # Every line read is parsed, even outside the range, so that syslog
    # timestamps keep their year across a new year and the lines of one
    # connection are joined across the ends of the range.
    has_range = since is not None or until is not None
    judged = events_in_range(log.events, since, until) if has_range else log.events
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
    )
    findings = run_detectors(judged, config)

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
    )

    use_color = (
        not args.no_color
        and sys.stdout.isatty()
        and not os.environ.get("NO_COLOR")
    )

    if args.json:
        print(render_json(result))
    else:
        print(render_text(result, use_color=use_color))

    return 1 if findings else 0

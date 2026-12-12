"""Tests for authlog_watch.journal and the --journal option."""

from __future__ import annotations

import calendar
import json
import os
import random
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

import pytest

from authlog_watch import cli
from authlog_watch.cli import main
from authlog_watch.detectors import DetectorConfig, detect_success_after_failures
from authlog_watch.journal import IDENTIFIERS, LOOKBACK, MARGIN, PROBE_COMMAND, journalctl_command
from authlog_watch.models import EventType, LogEvent
from authlog_watch.parser import _CONNECTION_REACH, _SSHD_PROCESSES, parse_line, parse_log
from authlog_watch.timerange import events_in_range

DATA_DIR = Path(__file__).parent / "data"

# Entries that a real OpenSSH 9.6 server logged to journald, saved with the
# command that --journal ran before it asked for _UID, and the same entries
# as journalctl's lines.
JOURNAL_EXPORT = DATA_DIR / "openssh_journal.json"
JOURNAL_TEXT = DATA_DIR / "openssh_journal_short_iso.log"

# Entries that a real OpenSSH 9.6 server logged to journald, among entries
# that other users wrote under its name, saved with the command that
# --journal runs. While 127.0.0.2 tried six accounts, 127.0.0.5 guessed two
# passwords, user nobody logged a login from 127.0.0.5 with logger, and
# 127.0.0.5 guessed two more passwords before it logged in. Then 127.0.0.4
# logged in and ran a command, and its session wrote its disconnect lines as
# alwtest (uid 30036). Last, nobody (uid 65534) logged twelve failed
# passwords from 203.0.113.99 with logger and a login from 192.0.2.66
# through journald's own protocol, with a _UID of 0 of its own, and alwtest
# logged an invalid user from 198.51.100.50 with systemd-cat.
JOURNAL_FORGED = DATA_DIR / "openssh_journal_forged.json"

COMMAND = [
    "journalctl",
    "--system",
    "--output=json",
    "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID,SYSLOG_PID,_UID,_HOSTNAME,_SOURCE_REALTIME_TIMESTAMP",
    "--no-pager",
    "--identifier=sshd",
    "--identifier=sshd-session",
    "--identifier=sshd-auth",
]

# A stand-in journalctl. Asked for the last entry of the journal, it writes
# $ALW_JOURNAL_LAST. Otherwise it writes its arguments to $ALW_JOURNAL_ARGS,
# one per line, adds them as one line to $ALW_JOURNAL_ARGS.calls, and writes
# SYSTEMD_COLORS to $ALW_JOURNAL_ARGS.colors, then the file $ALW_JOURNAL_OUT
# to its standard output and $ALW_JOURNAL_ERR to its standard error, and
# exits with $ALW_JOURNAL_STATUS, or is stopped by the signal
# $ALW_JOURNAL_SIGNAL. With $ALW_JOURNAL_WINDOW set, it writes only the
# entries whose _SOURCE_REALTIME_TIMESTAMP lies between its --since=@ and
# --until=@ times, as journalctl would. With $ALW_JOURNAL_FROM_CALL set to
# N, the runs before its Nth run, counted in $ALW_JOURNAL_ARGS.calls, write
# no error and succeed.
FAKE_JOURNALCTL = r"""#!/bin/sh
case " $* " in
*" --lines=1 "*)
    printf '%s\n' "$@" > "$ALW_JOURNAL_ARGS.last"
    if [ -n "$ALW_JOURNAL_LAST" ]; then printf '%s\n' "$ALW_JOURNAL_LAST"; fi
    exit 0;;
esac
printf '%s\n' "$@" > "$ALW_JOURNAL_ARGS"
printf '%s\n' "$*" >> "$ALW_JOURNAL_ARGS.calls"
printf '%s\n' "$SYSTEMD_COLORS" > "$ALW_JOURNAL_ARGS.colors"
if [ -n "$ALW_JOURNAL_OUT" ] && [ -n "$ALW_JOURNAL_WINDOW" ]; then
    since=
    until=
    for argument in "$@"; do
        case $argument in
        --since=@*) since=${argument#--since=@};;
        --until=@*) until=${argument#--until=@};;
        esac
    done
    awk -v since="$since" -v until="$until" '
        match($0, /"_SOURCE_REALTIME_TIMESTAMP": *"[0-9]+"/) {
            stamp = substr($0, RSTART, RLENGTH)
            gsub(/[^0-9]/, "", stamp)
            if ((since != "" && stamp / 1000000 < since + 0) || (until != "" && stamp / 1000000 > until + 0)) next
        }
        { print }' "$ALW_JOURNAL_OUT"
elif [ -n "$ALW_JOURNAL_OUT" ]; then cat "$ALW_JOURNAL_OUT"; fi
if [ "$(($(wc -l < "$ALW_JOURNAL_ARGS.calls")))" -lt "${ALW_JOURNAL_FROM_CALL:-1}" ]; then exit 0; fi
if [ -n "$ALW_JOURNAL_ERR" ]; then printf '%s\n' "$ALW_JOURNAL_ERR" >&2; fi
if [ -n "$ALW_JOURNAL_SIGNAL" ]; then kill -s "$ALW_JOURNAL_SIGNAL" $$; fi
exit "${ALW_JOURNAL_STATUS:-0}"
"""

posix_only = pytest.mark.skipif(os.name != "posix", reason="the stand-in journalctl is a shell script")


def _epoch(year: int, month: int, day: int, hour: int, minute: int, second: int = 0) -> int:
    """Return the POSIX time of a UTC date and time."""
    return calendar.timegm((year, month, day, hour, minute, second))


@pytest.fixture
def journalctl(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Callable[[], list[str]]:
    """Put the stand-in journalctl first on PATH, writing the journal export,
    and return a function that gives the command line it was run with.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    script = bin_dir / "journalctl"
    script.write_text(FAKE_JOURNALCTL, encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
    arguments = tmp_path / "arguments"
    monkeypatch.setenv("ALW_JOURNAL_ARGS", str(arguments))
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(JOURNAL_EXPORT))
    monkeypatch.setenv("ALW_JOURNAL_LAST", '{"MESSAGE": "Journal started"}')
    for name in (
        "ALW_JOURNAL_ERR",
        "ALW_JOURNAL_STATUS",
        "ALW_JOURNAL_SIGNAL",
        "ALW_JOURNAL_WINDOW",
        "ALW_JOURNAL_FROM_CALL",
    ):
        monkeypatch.delenv(name, raising=False)
    return lambda: ["journalctl", *arguments.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def journal_calls(journalctl: Callable[[], list[str]], tmp_path: Path) -> Callable[[], list[list[str]]]:
    """Return a function that gives the command line of each run of the
    stand-in journalctl so far, apart from the runs that ask for the last
    entry of the journal.
    """
    calls = tmp_path / "arguments.calls"

    def read() -> list[list[str]]:
        if not calls.exists():
            return []
        return [["journalctl", *line.split()] for line in calls.read_text(encoding="utf-8").splitlines()]

    return read


def _scan(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    exit_code = main(list(args))
    captured = capsys.readouterr()
    return exit_code, captured.out, captured.err


def test_command_reads_the_sshd_entries_of_the_system_journal() -> None:
    """Without a range the whole system journal is read, for the three
    OpenSSH server processes, as JSON with only the fields the parser reads.
    """
    assert journalctl_command() == COMMAND
    assert set(IDENTIFIERS) == _SSHD_PROCESSES
    assert MARGIN == _CONNECTION_REACH
    assert LOOKBACK == timedelta(days=1) > MARGIN


def test_command_reads_ten_minutes_around_a_range(local_zone: Callable[[str], None]) -> None:
    """A range is read from ten minutes before it to ten minutes after it,
    in whole seconds, so the lines of a connection across its ends are read.
    Asked to look back further, it is read from that much before it.
    """
    local_zone("UTC0")
    command = journalctl_command(datetime(2026, 12, 7, 20, 0, 0, 500000), datetime(2026, 12, 7, 21, 0, 0, 500000))
    assert command == [
        *COMMAND,
        f"--since=@{_epoch(2026, 12, 7, 19, 50)}",
        f"--until=@{_epoch(2026, 12, 7, 21, 10) + 1}",
    ]
    assert journalctl_command(until=datetime(2026, 12, 7, 21, 0)) == [
        *COMMAND,
        f"--until=@{_epoch(2026, 12, 7, 21, 10)}",
    ]
    since = datetime(2026, 12, 7, 20, 0)
    assert journalctl_command(since, since, lookback=LOOKBACK) == [
        *COMMAND,
        f"--since=@{_epoch(2026, 12, 6, 20, 0)}",
        f"--until=@{_epoch(2026, 12, 7, 20, 10)}",
    ]


def test_command_widens_a_range_across_a_clock_change(local_zone: Callable[[str], None]) -> None:
    """In the hour that repeats when the clocks go back, a time is read from
    its first occurrence to its second. In the hour that is skipped when
    they go forward, it is read from the hour before to the hour after. A
    day before a time is the same time on the day before.
    """
    local_zone("GMT0BST,M3.5.0/1,M10.5.0")
    for day in (datetime(2026, 10, 25), datetime(2026, 3, 29)):
        command = journalctl_command(day.replace(hour=1, minute=40), day.replace(hour=1, minute=20))
        assert command[-2:] == [
            f"--since=@{_epoch(day.year, day.month, day.day, 0, 30)}",
            f"--until=@{_epoch(day.year, day.month, day.day, 1, 30)}",
        ], day
        command = journalctl_command(day.replace(hour=1, minute=40) + LOOKBACK, lookback=LOOKBACK)
        assert command[-1] == f"--since=@{_epoch(day.year, day.month, day.day, 0, 40)}", day
    command = journalctl_command(datetime(2026, 7, 1, 12, 0), datetime(2026, 7, 1, 13, 0))
    assert command[-2:] == [f"--since=@{_epoch(2026, 7, 1, 10, 50)}", f"--until=@{_epoch(2026, 7, 1, 12, 10)}"]
    command = journalctl_command(datetime(2026, 7, 1, 12, 0), lookback=LOOKBACK)
    assert command[-1] == f"--since=@{_epoch(2026, 6, 30, 11, 0)}"


def test_command_reads_to_the_end_where_a_time_has_no_epoch(local_zone: Callable[[str], None]) -> None:
    """An end before 1970, or past the dates Python can hold, reads the
    journal to that end, which holds every entry it can have.
    """
    local_zone("UTC0")
    assert journalctl_command(datetime(1970, 1, 1, 0, 5), datetime.max) == COMMAND
    assert journalctl_command(datetime.min, datetime(1969, 7, 1)) == [*COMMAND, "--until=@0"]


@posix_only
def test_journal_scan_reads_what_journalctl_writes(
    journalctl: Callable[[], list[str]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--journal runs journalctl and judges the entries it writes. On a real
    server, an address guessed four passwords before logging in, and another
    tried six accounts, while a login with the right password is not reported.
    """
    local_zone("UTC0")
    exit_code, out, err = _scan(capsys, "--journal", "--json")
    assert (exit_code, err) == (1, "")
    assert journalctl() == COMMAND

    payload = json.loads(out)
    assert (payload["events_parsed"], payload["lines_read"], payload["lines_unparsed"]) == (18, 46, 28)
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "127.0.0.3"),
        ("username_spray", "127.0.0.2"),
        ("burst", "127.0.0.2"),
    ]
    assert payload["findings"][0]["evidence"] == {
        "account": "alwtest",
        "prior_failures": 4,
        "succeeded_at": "2026-12-07T20:01:01.255379",
        "method": "password",
    }
    assert payload["findings"][2]["evidence"]["peak_count"] == 6


@posix_only
def test_journal_scan_matches_scans_of_its_exports(
    journalctl: Callable[[], list[str]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The journal, its JSON export, and its lines of text, as a file or on
    stdin, give the same report.
    """
    local_zone("UTC0")
    _, journal, _ = _scan(capsys, "--journal", "--no-color")
    _, export, _ = _scan(capsys, str(JOURNAL_EXPORT), "--no-color")
    _, text, _ = _scan(capsys, str(JOURNAL_TEXT), "--no-color")
    assert journal == export == text
    assert journal.startswith("authlog-watch  scanned 46 lines, parsed 18 events\n")


@posix_only
def test_journal_scan_leaves_out_entries_other_users_wrote(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Only the entries that root wrote count. The forged login no longer
    ends the run of failures from 127.0.0.5, so its real login after four
    failed passwords is critical, and the forged failures no longer report
    203.0.113.99. The report says how many entries were left out, and which
    users wrote them, and a scan of the export reads the same.
    """
    local_zone("UTC0")
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(JOURNAL_FORGED))
    exit_code, out, err = _scan(capsys, "--journal", "--no-color")
    assert (exit_code, err) == (1, "")
    assert out == (
        "authlog-watch  scanned 64 lines, parsed 19 events\n"
        "warning: left out 15 sshd journal entries that uids 30036 (1) and 65534 (14) wrote instead"
        " of root, possibly forged\n"
        "\n"
        "  CRITICAL  127.0.0.5       successful login as alwtest after 4 failed attempts\n"
        "            method=password  succeeded=2026-12-10T08:59:50.333162  prior_failures=4\n"
        "\n"
        "  HIGH      127.0.0.2       tried 6 distinct usernames\n"
        "            tried=admin, guest, oracle, postgres, test, ubuntu\n"
        "\n"
        "  MEDIUM    127.0.0.2       6 failed attempts within a 60s window\n"
        "            peak=6 attempts in 60s (6.0/min)\n"
        "\n"
        "3 findings  (1 critical, 1 high, 1 medium)\n"
    )
    assert _scan(capsys, str(JOURNAL_FORGED), "--no-color") == (exit_code, out, err)

    exit_code, out, _ = _scan(capsys, "--journal", "--json")
    payload = json.loads(out)
    assert exit_code == 1
    assert (payload["events_parsed"], payload["lines_read"], payload["lines_unparsed"]) == (19, 64, 45)
    assert payload["entries_untrusted"] == 15
    assert payload["untrusted_writers"] == [{"uid": 30036, "entries": 1}, {"uid": 65534, "entries": 14}]
    assert list(payload)[-2:] == ["entries_untrusted", "untrusted_writers"]


@posix_only
def test_entries_other_users_wrote_count_in_their_range(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With --since or --until, only the entries left out inside the range
    count, so runs that each judge their own stretch of time report each of
    them once. A range without any keeps the keys of a range.
    """
    local_zone("UTC0")
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(JOURNAL_FORGED))
    cases = [
        (["--until", "2026-12-10T08:59:50"], 1, {65534: 1}),
        (["--since", "2026-12-10T08:59:50"], 14, {30036: 1, 65534: 13}),
        (["--since", "2026-12-10T08:59:44", "--until", "2026-12-10T08:59:55.75"], 9, {65534: 9}),
    ]
    for arguments, total, writers in cases:
        _, out, _ = _scan(capsys, "--journal", "--json", *arguments)
        payload = json.loads(out)
        assert payload["entries_untrusted"] == total, arguments
        assert payload["untrusted_writers"] == [
            {"uid": uid, "entries": entries} for uid, entries in writers.items()
        ], arguments
        assert list(payload)[-5:] == [
            "since",
            "until",
            "events_in_range",
            "entries_untrusted",
            "untrusted_writers",
        ]

    exit_code, out, _ = _scan(capsys, "--journal", "--no-color", "--until", "2026-12-10T08:59:50")
    assert exit_code == 1
    assert out.splitlines()[:2] == [
        "authlog-watch  scanned 64 lines, parsed 19 events, 17 before 2026-12-10T08:59:50",
        "warning: left out 1 sshd journal entry that uid 65534 wrote instead of root, possibly forged",
    ]
    _, out, _ = _scan(capsys, "--journal", "--json", "--since", "2026-12-10T09:00")
    assert list(json.loads(out))[-3:] == ["since", "until", "events_in_range"]


def test_a_warning_without_findings_does_not_say_nothing_was_found(
    tmp_path: Path,
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A scan that left out entries of other users but found nothing still
    warns of them, and exits 0 as before, also when --min-severity hides
    the findings it made.
    """
    local_zone("UTC0")
    real = {
        "MESSAGE": "Failed password for alwtest from 127.0.0.3 port 36449 ssh2",
        "SYSLOG_IDENTIFIER": "sshd",
        "_COMM": "sshd",
        "_PID": "1631",
        "SYSLOG_PID": "1631",
        "_UID": "0",
        "_HOSTNAME": "vm",
        "_SOURCE_REALTIME_TIMESTAMP": "1796673652163279",
    }
    forged = {
        **real,
        "MESSAGE": "Failed password for root from 203.0.113.99 port 4022 ssh2",
        "_COMM": "logger",
        "_PID": "2001",
        "_UID": "65534",
    }
    export = tmp_path / "sshd.json"
    export.write_text(f"{json.dumps(real)}\n{json.dumps(forged)}\n", encoding="utf-8")
    warning = "warning: left out 1 sshd journal entry that uid 65534 wrote instead of root, possibly forged\n"
    assert _scan(capsys, str(export), "--no-color") == (
        0,
        f"authlog-watch  scanned 2 lines, parsed 1 event, no findings\n{warning}",
        "",
    )
    arguments = ["--no-color", "--min-severity", "critical", "--until", "2026-12-10T08:59:50"]
    assert _scan(capsys, str(JOURNAL_FORGED), *arguments) == (
        0,
        f"authlog-watch  scanned 64 lines, parsed 19 events, 17 before 2026-12-10T08:59:50, no findings\n{warning}",
        "",
    )


@posix_only
def test_journal_scan_with_a_range(
    journal_calls: Callable[[], list[list[str]]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With --since, journalctl reads from ten minutes before it, and only
    the events in the range are judged, as for a log file. 127.0.0.3 logs
    in inside the range, so the journal is read again from a day before the
    range, and its two failed passwords before the range count towards the
    login, as the two inside it alone would not.
    """
    local_zone("UTC0")
    exit_code, out, _ = _scan(capsys, "--journal", "--json", "--since", "2026-12-07T20:00:56")
    assert exit_code == 1
    assert journal_calls() == [
        [*COMMAND, f"--since=@{_epoch(2026, 12, 7, 19, 50, 56)}"],
        [*COMMAND, f"--since=@{_epoch(2026, 12, 6, 20, 0, 56)}", f"--until=@{_epoch(2026, 12, 7, 20, 10, 56)}"],
    ]
    payload = json.loads(out)
    assert (payload["since"], payload["events_in_range"]) == ("2026-12-07T20:00:56", 4)
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "127.0.0.3"),
    ]
    assert payload["findings"][0]["evidence"] == {
        "account": "alwtest",
        "prior_failures": 4,
        "succeeded_at": "2026-12-07T20:01:01.255379",
        "method": "password",
        "failures_before_range": 2,
    }
    assert payload["findings"][0]["first_seen"] == "2026-12-07T20:00:52.163279"


def _sshd_entry(moment: datetime, pid: int, message: str) -> str:
    """Return an entry of sshd logged at a UTC time, as journalctl -o json
    writes it, on a line of its own.
    """
    stamp = calendar.timegm(moment.timetuple()) * 1_000_000
    fields = {"MESSAGE": message, "SYSLOG_IDENTIFIER": "sshd", "_PID": str(pid), "_UID": "0", "_HOSTNAME": "vm"}
    return json.dumps({**fields, "_SOURCE_REALTIME_TIMESTAMP": str(stamp)}) + "\n"


@posix_only
@pytest.mark.parametrize("block", [1, 10_000])
def test_journal_is_read_again_for_the_failures_before_a_login(
    journal_calls: Callable[[], list[list[str]]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    block: int,
) -> None:
    """Two guesses half an hour before the range lie outside the ten minutes
    that the first read takes before it. The login inside the range has the
    journal read again from a day before the range, which brings them in,
    and only the entries of the address that logged in are kept from it,
    however large the blocks they are counted in. The counts in the report
    are those of the first read. Without a login inside the range, the
    journal is read once.
    """
    local_zone("UTC0")
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", block)
    start = datetime(2026, 12, 7, 20, 0)
    entries = [
        _sshd_entry(start - timedelta(minutes=31), 4001, "Failed password for alwtest from 192.0.2.7 port 40001 ssh2"),
        _sshd_entry(start - timedelta(minutes=30), 4002, "Failed password for alwtest from 192.0.2.7 port 40002 ssh2"),
        _sshd_entry(start - timedelta(minutes=29), 4003, "Failed password for root from 203.0.113.9 port 40003 ssh2"),
        _sshd_entry(start + timedelta(minutes=5), 4004, "Failed password for alwtest from 192.0.2.7 port 40004 ssh2"),
        _sshd_entry(start + timedelta(minutes=6), 4005, "Accepted password for alwtest from 192.0.2.7 port 40005 ssh2"),
    ]
    export = tmp_path / "export.json"
    export.write_text("".join(entries), encoding="utf-8")
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(export))
    monkeypatch.setenv("ALW_JOURNAL_WINDOW", "1")
    kept: list[str] = []
    real_add = cli._RunsBefore.add

    def add(runs: cli._RunsBefore, event: LogEvent) -> None:
        kept.append(event.raw_line + "\n")
        real_add(runs, event)

    monkeypatch.setattr(cli._RunsBefore, "add", add)
    arguments = ["--journal", "--json", "--since", "2026-12-07T20:00", "--until", "2026-12-07T21:00"]
    exit_code, out, _ = _scan(capsys, *arguments)
    assert exit_code == 1
    assert journal_calls() == [
        [*COMMAND, f"--since=@{_epoch(2026, 12, 7, 19, 50)}", f"--until=@{_epoch(2026, 12, 7, 21, 10)}"],
        [*COMMAND, f"--since=@{_epoch(2026, 12, 6, 20, 0)}", f"--until=@{_epoch(2026, 12, 7, 20, 10)}"],
    ]
    # The second read goes on to ten minutes into the range, for the lines
    # of a connection across its start, and leaves out 203.0.113.9.
    assert kept == [*entries[:2], *entries[3:]]
    payload = json.loads(out)
    assert (payload["lines_read"], payload["events_parsed"], payload["events_in_range"]) == (2, 2, 2)
    [finding] = payload["findings"]
    assert (finding["evidence"]["prior_failures"], finding["evidence"]["failures_before_range"]) == (3, 2)
    assert finding["first_seen"] == "2026-12-07T19:29:00"

    export.write_text("".join(entries[:4]), encoding="utf-8")
    (tmp_path / "arguments.calls").unlink()
    assert _scan(capsys, *arguments)[0] == 0
    assert len(journal_calls()) == 1


@posix_only
@pytest.mark.parametrize("block", [1, 10_000])
def test_journal_read_again_matches_a_scan_of_its_export(
    journal_calls: Callable[[], list[list[str]]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    block: int,
) -> None:
    """The second read keeps the entries of an address that logged in
    however they spell it, and joins the lines of a connection across the
    start of the range, as a scan of the export does. The guess at ghost
    is logged on an Invalid user line before the range and a failed
    password inside it, and counts once, inside the range.
    """
    local_zone("UTC0")
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", block)
    start = datetime(2026, 12, 7, 20, 0)
    entries = [
        _sshd_entry(start - timedelta(hours=5), 4001, "Failed password for root from ::ffff:192.0.2.7 port 40001 ssh2"),
        _sshd_entry(start - timedelta(hours=4), 4002, "Failed password for root from ::FFFF:c000:207 port 40002 ssh2"),
        _sshd_entry(
            start - timedelta(hours=3), 4003, "Failed password for root from 2001:DB8:0:0:0:0:0:7 port 40003 ssh2"
        ),
        _sshd_entry(start - timedelta(hours=2), 4004, "Failed password for root from 2001:db8:0::7 port 40004 ssh2"),
        _sshd_entry(start - timedelta(minutes=1), 4005, "Invalid user ghost from 192.0.2.7 port 40005"),
        _sshd_entry(start + timedelta(seconds=30), 4006, "Failed password for root from 192.0.2.7 port 40006 ssh2"),
        _sshd_entry(
            start + timedelta(minutes=1), 4005, "Failed password for invalid user ghost from 192.0.2.7 port 40005 ssh2"
        ),
        _sshd_entry(start + timedelta(minutes=2), 4007, "Accepted password for root from 192.0.2.7 port 40007 ssh2"),
        _sshd_entry(start + timedelta(minutes=3), 4008, "Accepted publickey for root from 2001:db8::7 port 40008 ssh2"),
    ]
    export = tmp_path / "export.json"
    export.write_text("".join(entries), encoding="utf-8")
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(export))
    monkeypatch.setenv("ALW_JOURNAL_WINDOW", "1")
    arguments = ["--json", "--since", "2026-12-07T20:00", "--success-after-failures", "2"]
    exit_code, out, _ = _scan(capsys, "--journal", *arguments)
    assert (exit_code, len(journal_calls())) == (1, 2)
    findings = json.loads(out)["findings"]
    assert [
        (finding["source_ip"], finding["evidence"]["prior_failures"], finding["evidence"]["failures_before_range"])
        for finding in findings
    ] == [("192.0.2.7", 4, 2), ("2001:db8::7", 2, 2)]
    assert findings[0]["first_seen"] == "2026-12-07T15:00:00"
    _, file_out, _ = _scan(capsys, str(export), *arguments)
    assert json.loads(file_out)["findings"] == findings


@posix_only
def test_entries_other_users_wrote_do_not_end_a_run_before_the_range(
    journal_calls: Callable[[], list[list[str]]],
    monkeypatch: pytest.MonkeyPatch,
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The second read leaves out the entries that other users wrote, as the
    first does. The login that nobody forged between the guesses of
    127.0.0.5 lies before the range, and still does not end their run.
    """
    local_zone("UTC0")
    monkeypatch.setenv("ALW_JOURNAL_OUT", str(JOURNAL_FORGED))
    monkeypatch.setenv("ALW_JOURNAL_WINDOW", "1")
    arguments = ["--journal", "--json", "--since", "2026-12-10T08:59:50", "--min-severity", "critical"]
    exit_code, out, _ = _scan(capsys, *arguments)
    assert (exit_code, len(journal_calls())) == (1, 2)
    [finding] = json.loads(out)["findings"]
    assert (finding["source_ip"], finding["evidence"]["prior_failures"]) == ("127.0.0.5", 4)
    assert finding["evidence"]["failures_before_range"] == 4


@posix_only
def test_a_failed_second_read_still_reports_the_findings_of_the_range(
    journal_calls: Callable[[], list[list[str]]],
    local_zone: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """When journalctl fails to read the day before the range, the events
    inside the range are still judged, and the report warns that the
    failures before it do not count, with journalctl's message. Those
    failures could only add to a run, so a login with enough failures
    inside the range is reported. A scan with no findings at the severity
    asked for exits 2, as it cannot tell that nothing is there.
    """
    local_zone("UTC0")
    monkeypatch.setenv("ALW_JOURNAL_FROM_CALL", "2")
    monkeypatch.setenv("ALW_JOURNAL_ERR", "Failed to iterate through journal: Bad message")
    monkeypatch.setenv("ALW_JOURNAL_STATUS", "1")
    message = (
        "authlog-watch: error: cannot read the failures before --since: "
        "journalctl failed with exit status 1: Failed to iterate through journal: Bad message\n"
    )
    header = "authlog-watch  scanned 46 lines, parsed 18 events, 4 since 2026-12-07T20:00:56"
    warning = "warning: could not read the journal before the range, so failures before it do not count"
    arguments = ["--journal", "--since", "2026-12-07T20:00:56", "--no-color"]
    exit_code, out, err = _scan(capsys, *arguments, "--json", "--success-after-failures", "2")
    assert (exit_code, err, len(journal_calls())) == (1, message, 2)
    payload = json.loads(out)
    [finding] = payload["findings"]
    assert finding["evidence"] == {
        "account": "alwtest",
        "prior_failures": 2,
        "succeeded_at": "2026-12-07T20:01:01.255379",
        "method": "password",
    }
    assert list(payload.items())[-1] == ("failures_before_range_unread", True)
    (tmp_path / "arguments.calls").unlink()
    exit_code, out, err = _scan(capsys, *arguments, "--success-after-failures", "2")
    assert (exit_code, err) == (1, message)
    assert out.splitlines()[:4] == [
        header,
        warning,
        "",
        "  CRITICAL  127.0.0.3       successful login as alwtest after 2 failed attempts",
    ]
    # A burst inside the range is only medium, below the severity asked for.
    for extra in ([], ["--window-threshold", "2", "--min-severity", "critical"]):
        (tmp_path / "arguments.calls").unlink()
        assert _scan(capsys, *arguments, *extra) == (2, f"{header}, no findings\n{warning}\n", message)
        assert len(journal_calls()) == 2


def _random_journal(rng: random.Random, since: datetime, addresses: list[str]) -> list[str]:
    """Return the entries of made-up connections from ``addresses``, from
    three hours before ``since`` to ten minutes after it, as journalctl
    writes them, in the order of their times but up to ten minutes out of
    it. Few process ids and ports are used, so that many lines are joined,
    and the times often fall on a coarse grid, so that many are equal.
    """
    grid = rng.choice([1, 30, 60, 300])
    timed: list[tuple[float, str]] = []
    for _ in range(rng.randint(1, 40)):
        address = rng.choice(addresses)
        moment = since - timedelta(seconds=grid * rng.randint(-600 // grid, 3 * 3600 // grid))
        pid, port, user = rng.randint(1000, 1009), rng.randint(40000, 40002), rng.choice(["alwtest", "ghost"])
        shape = rng.random()
        if shape < 0.25:
            messages = [f"Failed password for {user} from {address} port {port} ssh2"] * rng.randint(1, 2)
            if rng.random() < 0.6:
                messages.append(f"Connection closed by authenticating user {user} {address} port {port} [preauth]")
        elif shape < 0.45:
            messages = [f"Invalid user {user} from {address} port {port}"]
            if rng.random() < 0.7:
                messages.append(f"Failed password for invalid user {user} from {address} port {port} ssh2")
        elif shape < 0.55:
            repeated = f"Failed password for {user} from {address} port {port} ssh2"
            messages = [f"message repeated {rng.randint(1, 4)} times: [ {repeated}]"]
        elif shape < 0.7:
            messages = [f"Connection closed by authenticating user {user} {address} port {port} [preauth]"]
        else:
            messages = [f"Accepted password for {user} from {address} port {port} ssh2"]
        for message in messages:
            if moment < since + MARGIN:
                arrival = (moment - since).total_seconds() + rng.uniform(0, MARGIN.total_seconds())
                timed.append((arrival, _sshd_entry(moment, pid, message)))
            moment += timedelta(seconds=grid * rng.randint(0, 900 // grid))
    timed.sort(key=lambda item: item[0])
    return [line for _, line in timed]


@pytest.mark.parametrize("block", [1, 2, 3, 5, 8, 10_000])
def test_counting_in_blocks_matches_counting_every_event(
    local_zone: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
    block: int,
) -> None:
    """However large the blocks that the second read counts its events in,
    a login after them is judged as when it is given all of them, for
    events up to ten minutes out of time order.
    """
    local_zone("UTC0")
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", block)
    since = datetime(2026, 12, 7, 20, 0)
    addresses = ["192.0.2.7", "198.51.100.9", "2001:db8::7"]
    logins = [
        LogEvent(since + timedelta(minutes=1), EventType.ACCEPTED_PASSWORD, "alwtest", address, 22, "")
        for address in addresses
    ]
    config = DetectorConfig(success_after_failures=0)
    rng = random.Random(1212)
    for _ in range(300):
        lines = _random_journal(rng, since, addresses)
        runs = cli._RunsBefore(since)
        for line in lines:
            event = parse_line(line)
            assert event is not None
            runs.add(event)
        every_event = events_in_range(parse_log(lines).events, None, since)
        expected = detect_success_after_failures(logins, config, every_event)
        assert detect_success_after_failures(logins, config, runs.events()) == expected, lines


@pytest.mark.parametrize("block", [1, 10_000])
def test_events_at_the_same_time_count_in_the_order_they_came(
    monkeypatch: pytest.MonkeyPatch,
    block: int,
) -> None:
    """Events at the same time count in the order they came, as when the
    login rule is given all of them. A guess that came before a login at the
    same time is ended by it, and one that came after it is not.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", block)
    since = datetime(2026, 12, 7, 20, 0)
    moment = since - timedelta(hours=1)
    guess = LogEvent(moment, EventType.FAILED_PASSWORD, "root", "192.0.2.7", 40000, "", pid=100)
    login = LogEvent(moment, EventType.ACCEPTED_PASSWORD, "root", "192.0.2.7", 40001, "", pid=101)
    for events, attempts in [([guess, login], []), ([login, guess], [1])]:
        runs = cli._RunsBefore(since)
        for event in events:
            runs.add(event)
        assert [summary.failed_attempts for summary in runs.events()] == attempts


def test_counting_in_blocks_never_counts_events_at_or_after_the_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """Events at or after the time only wait, to join lines, and never count,
    even once an event dated well past the time came, as an entry dated by
    a clock that was off could be.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 1)
    since = datetime(2026, 12, 7, 20, 0)
    runs = cli._RunsBefore(since)
    for minutes in (-1, 1, 60, 61):
        moment = since + timedelta(minutes=minutes)
        runs.add(LogEvent(moment, EventType.FAILED_PASSWORD, "root", "192.0.2.7", 40000, "", pid=1000 + minutes))
    [summary] = runs.events()
    assert (summary.failed_attempts, summary.timestamp) == (1, since - timedelta(minutes=1))


def test_counting_in_blocks_takes_linear_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """The waiting events are joined again at each count, so a count comes
    only once at least as many events came since the last one as still
    wait. Thousands of events within twenty minutes, which all wait, are
    then joined a few times each, rather than once for every block.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 10)
    joined: list[int] = []
    real_mark = cli._mark_repeated_attempts

    def mark(events: list[LogEvent]) -> None:
        joined.append(len(events))
        real_mark(events)

    monkeypatch.setattr(cli, "_mark_repeated_attempts", mark)
    since = datetime(2026, 12, 7, 20, 0)
    start = since - timedelta(hours=1)
    runs = cli._RunsBefore(since)
    for index in range(4000):
        moment = start + timedelta(milliseconds=index)
        runs.add(LogEvent(moment, EventType.FAILED_PASSWORD, "root", "192.0.2.7", 40000, "", pid=index))
    [summary] = runs.events()
    assert summary.failed_attempts == 4000
    assert sum(joined) < 3 * 4000


def test_counting_in_blocks_joins_lines_across_blocks(monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed password is counted in one block, and the closed connection
    line that follows it nine and a half minutes later in a block after the
    next. The closed line came before the failed password was counted, and
    was joined to it then, so it does not count again.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 1)
    since = datetime(2026, 12, 7, 20, 0)
    start = since - timedelta(hours=2)
    runs = cli._RunsBefore(since)
    runs.add(LogEvent(start, EventType.FAILED_PASSWORD, "root", "192.0.2.7", 40000, "", pid=100))
    moment = start + timedelta(minutes=9, seconds=30)
    runs.add(LogEvent(moment, EventType.CONNECTION_CLOSED_PREAUTH, "root", "192.0.2.7", 40000, "", pid=100))
    # Guesses from another address move the events read on, so that the
    # failed password is counted once they reach 21 minutes past it, and a
    # block that counts nothing follows once they reach 26 minutes past it.
    for seconds in [21 * 60, 21 * 60 + 1, 26 * 60, 26 * 60 + 1, 26 * 60 + 2, 26 * 60 + 3]:
        moment = start + timedelta(seconds=seconds)
        runs.add(LogEvent(moment, EventType.FAILED_PASSWORD, "root", "198.51.100.9", 40001, "", pid=seconds))
    assert {summary.source_ip: summary.failed_attempts for summary in runs.events()} == {
        "192.0.2.7": 1,
        "198.51.100.9": 6,
    }


def test_counting_in_blocks_holds_few_events_at_a_time(monkeypatch: pytest.MonkeyPatch) -> None:
    """Events wait only until the events read reach twenty minutes past
    them, so a day of guesses from one address, one a minute, holds a few
    dozen of them at a time.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 10)
    since = datetime(2026, 12, 7, 20, 0)
    runs = cli._RunsBefore(since)
    held = []
    for minutes in range(24 * 60, 0, -1):
        moment = since - timedelta(minutes=minutes)
        runs.add(LogEvent(moment, EventType.FAILED_PASSWORD, "root", "192.0.2.7", 40000, "", pid=minutes))
        held.append(len(runs._waiting))
    [summary] = runs.events()
    assert (summary.failed_attempts, summary.timestamp) == (24 * 60, since - timedelta(days=1))
    assert max(held) < 100


def test_an_event_far_out_of_time_order_counts_where_it_comes(monkeypatch: pytest.MonkeyPatch) -> None:
    """journalctl writes entries more than ten minutes out of time order
    only where the clock was set back. Such an event counts after the
    events counted before it came, here a guess after a login that it is
    dated before.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 1)
    since = datetime(2026, 12, 7, 20, 0)
    start = since - timedelta(hours=2)
    runs = cli._RunsBefore(since)
    for minutes, event_type in [
        (0.0, EventType.FAILED_PASSWORD),
        (1.0, EventType.ACCEPTED_PASSWORD),
        (40.0, EventType.FAILED_PASSWORD),
        (41.0, EventType.FAILED_PASSWORD),
        (0.5, EventType.FAILED_PASSWORD),
    ]:
        moment = start + timedelta(minutes=minutes)
        runs.add(LogEvent(moment, event_type, "root", "192.0.2.7", 40000, "", pid=int(minutes * 60)))
    [summary] = runs.events()
    assert (summary.failed_attempts, summary.timestamp) == (3, start + timedelta(seconds=30))


def test_a_counted_line_that_a_late_line_repeats_still_counts(monkeypatch: pytest.MonkeyPatch) -> None:
    """An Invalid user line counted before the failed password of its
    connection came, more than ten minutes out of time order, still counts
    towards its run, which it starts, rather than taking the run with it.
    """
    monkeypatch.setattr(cli, "_BLOCK_EVENTS", 1)
    since = datetime(2026, 12, 7, 20, 0)
    start = since - timedelta(hours=2)
    runs = cli._RunsBefore(since)
    for seconds, event_type, pid in [
        (0, EventType.INVALID_USER, 100),
        (20 * 60 + 1, EventType.FAILED_PASSWORD, 200),
        (5 * 60, EventType.FAILED_PASSWORD, 100),
    ]:
        moment = start + timedelta(seconds=seconds)
        runs.add(LogEvent(moment, event_type, "ghost", "192.0.2.7", 40000, "", pid=pid))
    [summary] = runs.events()
    assert (summary.failed_attempts, summary.timestamp) == (3, start)


@posix_only
@pytest.mark.parametrize("output", [None, str(JOURNAL_EXPORT)])
def test_journalctl_failure_exits_two(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    output: str | None,
) -> None:
    """When journalctl fails, the scan reports nothing and exits 2 with what
    journalctl said, even after it wrote entries, rather than calling a
    journal that could not be read clean.
    """
    monkeypatch.setenv("ALW_JOURNAL_OUT", output or "")
    monkeypatch.setenv("ALW_JOURNAL_ERR", "No journal files were opened due to insufficient permissions.")
    monkeypatch.setenv("ALW_JOURNAL_STATUS", "1")
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out) == (2, "")
    assert err == (
        "authlog-watch: error: journalctl failed with exit status 1: "
        "No journal files were opened due to insufficient permissions.\n"
    )


@posix_only
def test_journalctl_stopped_by_a_signal_exits_two(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A journalctl that was stopped did not read the whole journal."""
    monkeypatch.setenv("ALW_JOURNAL_SIGNAL", "TERM")
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out, err) == (2, "", "authlog-watch: error: journalctl failed with signal 15\n")


@posix_only
def test_journalctl_warnings_are_passed_on(
    journal_calls: Callable[[], list[list[str]]],
    local_zone: Callable[[str], None],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """What journalctl writes to its standard error when it succeeds, such as
    a journal file it had to skip, is shown along with the report. When a
    login inside a range has the journal read twice, it is shown once,
    whether both runs write it or only the second.
    """
    monkeypatch.setenv("ALW_JOURNAL_ERR", "Journal file /var/log/journal/x/system@y.journal~ is truncated, ignoring file.")
    exit_code, out, err = _scan(capsys, "--journal", "--min-severity", "critical")
    assert exit_code == 1
    assert "CRITICAL" in out
    assert err == "journalctl: Journal file /var/log/journal/x/system@y.journal~ is truncated, ignoring file.\n"
    local_zone("UTC0")
    exit_code, out, err = _scan(capsys, "--journal", "--since", "2026-12-07T20:00:56", "--min-severity", "critical")
    assert (exit_code, len(journal_calls())) == (1, 3)
    assert err == "journalctl: Journal file /var/log/journal/x/system@y.journal~ is truncated, ignoring file.\n"
    monkeypatch.setenv("ALW_JOURNAL_FROM_CALL", "4")
    exit_code, out, err = _scan(capsys, "--journal", "--since", "2026-12-07T20:00:56", "--min-severity", "critical")
    assert (exit_code, len(journal_calls())) == (1, 5)
    assert err == "journalctl: Journal file /var/log/journal/x/system@y.journal~ is truncated, ignoring file.\n"


def test_missing_journalctl_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A system without journalctl gets a clear error, not an empty report."""
    monkeypatch.setenv("PATH", str(tmp_path))
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out) == (2, "")
    assert err == "authlog-watch: error: journalctl not found, --journal needs systemd's journalctl\n"


@posix_only
def test_journalctl_that_cannot_run_exits_two(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A journalctl that is not executable is named in the error."""
    (tmp_path / "journalctl").write_text(FAKE_JOURNALCTL, encoding="utf-8")
    monkeypatch.setenv("PATH", str(tmp_path))
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out) == (2, "")
    assert err == "authlog-watch: error: cannot run journalctl: Permission denied\n"


@pytest.mark.parametrize("path", ["/var/log/auth.log", "-"])
def test_journal_with_a_path_is_a_usage_error(capsys: pytest.CaptureFixture[str], path: str) -> None:
    """--journal reads the journal, so a log file or stdin cannot come too."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--journal", path])
    assert exc_info.value.code == 2
    assert "argument --journal: not allowed with argument path" in capsys.readouterr().err


def test_missing_default_log_suggests_the_journal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Where no auth.log is written, the error for the default path points to
    --journal, while a path that was given is only reported missing.
    """
    missing = str(tmp_path / "auth.log")
    monkeypatch.setattr("authlog_watch.cli._DEFAULT_PATH", missing)
    exit_code, _, err = _scan(capsys)
    assert exit_code == 2
    assert err == (
        f"authlog-watch: error: log file not found: {missing} "
        "(where logs are kept only in the systemd journal, use --journal)\n"
    )
    exit_code, _, err = _scan(capsys, missing)
    assert (exit_code, err) == (2, f"authlog-watch: error: log file not found: {missing}\n")


@posix_only
def test_journalctl_is_asked_for_plain_json(
    journalctl: Callable[[], list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """journalctl colours even its JSON when SYSTEMD_COLORS asks for it, so
    the scan turns that off for it.
    """
    monkeypatch.setenv("SYSTEMD_COLORS", "1")
    exit_code, _, _ = _scan(capsys, "--journal")
    assert exit_code == 1
    assert (tmp_path / "arguments.colors").read_text(encoding="utf-8") == "0\n"


@posix_only
def test_no_journal_at_all_exits_two(
    journalctl: Callable[[], list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Where journald keeps no journal, journalctl finds no files and writes
    nothing, with no message and a clean exit. The scan asks it for the last
    entry of any program, and finding none either, exits 2.
    """
    monkeypatch.setenv("ALW_JOURNAL_OUT", "")
    monkeypatch.setenv("ALW_JOURNAL_LAST", "")
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out) == (2, "")
    assert err == (
        "authlog-watch: error: journalctl found no entries in the system journal at all, "
        "check that systemd-journald is running and keeps a journal\n"
    )
    assert (tmp_path / "arguments.last").read_text(encoding="utf-8").splitlines() == PROBE_COMMAND[1:]


@posix_only
def test_journal_without_sshd_entries_is_clean(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A journal that holds entries, but none of sshd in the range, is a
    clean scan.
    """
    monkeypatch.setenv("ALW_JOURNAL_OUT", "")
    exit_code, out, err = _scan(capsys, "--journal", "--no-color")
    assert (exit_code, err) == (0, "")
    assert out == "authlog-watch  scanned 0 lines, parsed 0 events, nothing suspicious found\n"


@posix_only
def test_no_room_for_journalctl_messages_exits_two(
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """journalctl's messages go to a temporary file. When none can be made,
    the scan exits 2 with the reason instead of a traceback, whose exit
    status 1 would read as a finding.
    """

    def no_room(*args: object, **kwargs: object) -> object:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(tempfile, "TemporaryFile", no_room)
    exit_code, out, err = _scan(capsys, "--journal")
    assert (exit_code, out) == (2, "")
    assert err == (
        "authlog-watch: error: cannot create a temporary file for journalctl's messages: "
        "No space left on device\n"
    )

"""Tests for authlog_watch.journal and the --journal option."""

from __future__ import annotations

import calendar
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Callable

import pytest

from authlog_watch.cli import main
from authlog_watch.journal import IDENTIFIERS, MARGIN, PROBE_COMMAND, journalctl_command
from authlog_watch.parser import _CONNECTION_REACH, _SSHD_PROCESSES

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
# one per line, and SYSTEMD_COLORS to $ALW_JOURNAL_ARGS.colors, then the
# file $ALW_JOURNAL_OUT to its standard output and $ALW_JOURNAL_ERR to its
# standard error, and exits with $ALW_JOURNAL_STATUS, or is stopped by the
# signal $ALW_JOURNAL_SIGNAL.
FAKE_JOURNALCTL = r"""#!/bin/sh
case " $* " in
*" --lines=1 "*)
    printf '%s\n' "$@" > "$ALW_JOURNAL_ARGS.last"
    if [ -n "$ALW_JOURNAL_LAST" ]; then printf '%s\n' "$ALW_JOURNAL_LAST"; fi
    exit 0;;
esac
printf '%s\n' "$@" > "$ALW_JOURNAL_ARGS"
printf '%s\n' "$SYSTEMD_COLORS" > "$ALW_JOURNAL_ARGS.colors"
if [ -n "$ALW_JOURNAL_OUT" ]; then cat "$ALW_JOURNAL_OUT"; fi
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
    for name in ("ALW_JOURNAL_ERR", "ALW_JOURNAL_STATUS", "ALW_JOURNAL_SIGNAL"):
        monkeypatch.delenv(name, raising=False)
    return lambda: ["journalctl", *arguments.read_text(encoding="utf-8").splitlines()]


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


def test_command_reads_ten_minutes_around_a_range(local_zone: Callable[[str], None]) -> None:
    """A range is read from ten minutes before it to ten minutes after it,
    in whole seconds, so the lines of a connection across its ends are read.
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


def test_command_widens_a_range_across_a_clock_change(local_zone: Callable[[str], None]) -> None:
    """In the hour that repeats when the clocks go back, a time is read from
    its first occurrence to its second. In the hour that is skipped when
    they go forward, it is read from the hour before to the hour after.
    """
    local_zone("GMT0BST,M3.5.0/1,M10.5.0")
    for day in (datetime(2026, 10, 25), datetime(2026, 3, 29)):
        command = journalctl_command(day.replace(hour=1, minute=40), day.replace(hour=1, minute=20))
        assert command[-2:] == [
            f"--since=@{_epoch(day.year, day.month, day.day, 0, 30)}",
            f"--until=@{_epoch(day.year, day.month, day.day, 1, 30)}",
        ], day
    command = journalctl_command(datetime(2026, 7, 1, 12, 0), datetime(2026, 7, 1, 13, 0))
    assert command[-2:] == [f"--since=@{_epoch(2026, 7, 1, 10, 50)}", f"--until=@{_epoch(2026, 7, 1, 12, 10)}"]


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
    journalctl: Callable[[], list[str]],
    local_zone: Callable[[str], None],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With --since, journalctl reads from ten minutes before it, and only the
    events in the range are judged, as for a log file.
    """
    local_zone("UTC0")
    exit_code, out, _ = _scan(capsys, "--journal", "--json", "--since", "2026-12-07T20:00:46")
    assert exit_code == 1
    assert journalctl() == [*COMMAND, f"--since=@{_epoch(2026, 12, 7, 19, 50, 46)}"]
    payload = json.loads(out)
    assert (payload["since"], payload["events_in_range"]) == ("2026-12-07T20:00:46", 6)
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "127.0.0.3"),
    ]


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
    journalctl: Callable[[], list[str]],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """What journalctl writes to its standard error when it succeeds, such as
    a journal file it had to skip, is shown along with the report.
    """
    monkeypatch.setenv("ALW_JOURNAL_ERR", "Journal file /var/log/journal/x/system@y.journal~ is truncated, ignoring file.")
    exit_code, out, err = _scan(capsys, "--journal", "--min-severity", "critical")
    assert exit_code == 1
    assert "CRITICAL" in out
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

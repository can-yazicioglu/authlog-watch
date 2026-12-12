"""Read the OpenSSH server's entries from the systemd journal.

``--journal`` runs ``journalctl``, which writes each entry as JSON on a line
of its own, and :func:`authlog_watch.parser.parse_line` reads those lines
like any other. With JSON output journalctl prints none of its notices,
such as ``-- No entries --``, so its standard output holds entries only.
"""

from __future__ import annotations

import math
import os
import subprocess
import tempfile
from datetime import datetime, timedelta
from typing import Generator, Iterator

from authlog_watch.parser import _CONNECTION_REACH

# The programs whose entries are read: the OpenSSH server processes that
# the parser recognises.
IDENTIFIERS = ("sshd", "sshd-session", "sshd-auth")

# The fields the parser reads. journalctl adds a few of its own, among them
# __REALTIME_TIMESTAMP, the time journald received the entry, and leaves
# the others out, which cuts its output to a fraction. journalctl takes
# --output-fields since systemd 236. _UID tells the entries that the OpenSSH
# server wrote from those that another user wrote under its name.
FIELDS = (
    "MESSAGE",
    "SYSLOG_IDENTIFIER",
    "_COMM",
    "_PID",
    "SYSLOG_PID",
    "_UID",
    "_HOSTNAME",
    "_SOURCE_REALTIME_TIMESTAMP",
)

# The lines of one connection lie at most ten minutes apart, so the parser
# joins lines that far apart. Reading that much more of the journal on
# either side of a --since and --until range lets it join a line inside the
# range to the lines of its connection outside it.
MARGIN = _CONNECTION_REACH

# Failures before a --since time count towards a login inside the range, see
# authlog_watch.detectors.detect_success_after_failures. When the range holds
# a login, the journal is read a second time from this long before --since,
# for the failures from the addresses that logged in.
LOOKBACK = timedelta(days=1)

# Asks for the last entry of the system journal, whatever its program. With
# JSON output journalctl writes nothing and no message when it finds no
# journal files, as on a system where journald keeps none. A journal that
# is kept holds the entries of every program on the system, so when the
# entries of sshd come back empty, this tells the two apart.
PROBE_COMMAND = ["journalctl", "--system", "--output=json", "--lines=1", "--no-pager"]


class JournalError(Exception):
    """journalctl could not be run, failed, or found no journal."""


def journalctl_command(
    since: datetime | None = None,
    until: datetime | None = None,
    *,
    lookback: timedelta = MARGIN,
) -> list[str]:
    """Return the journalctl command that writes the OpenSSH server's
    entries in the system journal as JSON, one entry per line.

    ``since`` and ``until`` are local times, as given to ``--since`` and
    ``--until``. The command reads from ``lookback`` before ``since``, ten
    minutes unless given, to ten minutes after ``until``, see ``MARGIN``,
    and an end left open, or one that lies outside the dates journalctl
    takes, reads to that end of the journal. ``lookback`` is counted on the
    local clock, so a day before a time is the same time on the day before.
    """
    command = [
        "journalctl",
        "--system",
        "--output=json",
        "--output-fields=" + ",".join(FIELDS),
        "--no-pager",
    ]
    command += [f"--identifier={name}" for name in IDENTIFIERS]
    if since is not None:
        start = _instant(since, -lookback, earliest=True)
        if start is not None and start > 0:
            command.append(f"--since=@{math.floor(start)}")
    if until is not None:
        end = _instant(until, MARGIN, earliest=False)
        if end is not None:
            command.append(f"--until=@{max(math.ceil(end), 0)}")
    return command


def _instant(moment: datetime, shift: timedelta, earliest: bool) -> float | None:
    """Return the earliest or the latest POSIX time at which the local clock
    reads ``moment`` moved by ``shift``, or ``None`` past the dates Python
    can hold.

    In the hour that repeats when the clocks go back, a local time comes
    twice, and in the hour skipped when they go forward, not at all, so
    both readings of it are taken and the wider one kept.
    """
    try:
        local = moment + shift
        readings = (local.replace(fold=0).timestamp(), local.replace(fold=1).timestamp())
    except (OverflowError, OSError, ValueError):
        return None
    return min(readings) if earliest else max(readings)


class JournalReader:
    """The lines that :func:`journalctl_command` writes, read once.

    Iterating runs journalctl and yields its lines as they come, so the
    journal is never held in memory. When journalctl cannot be run, exits
    with a failure, or finds no journal at all, the iteration raises
    :class:`JournalError` with what journalctl wrote to its standard
    error. What it writes there when it succeeds, such as a warning about a
    corrupted journal file it skipped, is kept in ``warnings``.
    """

    def __init__(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
        *,
        lookback: timedelta = MARGIN,
    ) -> None:
        self.command = journalctl_command(since, until, lookback=lookback)
        self.warnings = ""

    def __iter__(self) -> Iterator[str]:
        count, self.warnings = yield from _run(self.command)
        if count == 0:
            probe = _run(PROBE_COMMAND)
            try:
                if next(probe, None) is None:
                    raise JournalError(
                        "journalctl found no entries in the system journal at all, "
                        "check that systemd-journald is running and keeps a journal"
                    )
            finally:
                probe.close()


def _run(command: list[str]) -> Generator[str, None, tuple[int, str]]:
    """Run journalctl with ``command`` and yield the lines it writes.

    Returns how many lines it wrote and what it wrote to its standard error,
    or raises :class:`JournalError` when it cannot be run or fails.
    """
    # journalctl colours even JSON when SYSTEMD_COLORS asks for it, which
    # would hide every field name from the parser.
    environment = {**os.environ, "SYSTEMD_COLORS": "0"}
    try:
        # Its standard error goes to a file, since a pipe that nobody reads
        # until the end could fill up and stop it.
        errors = tempfile.TemporaryFile()
    except OSError as error:
        raise JournalError(
            f"cannot create a temporary file for journalctl's messages: {error.strerror or error}"
        ) from None
    count = 0
    with errors:
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=errors,
                env=environment,
                encoding="utf-8",
                errors="replace",
            )
        except FileNotFoundError:
            raise JournalError(
                "journalctl not found, --journal needs systemd's journalctl"
            ) from None
        except OSError as error:
            raise JournalError(f"cannot run journalctl: {error.strerror or error}") from None
        with process:
            assert process.stdout is not None
            for line in process.stdout:
                count += 1
                yield line
        errors.seek(0)
        message = errors.read().decode("utf-8", errors="replace").strip()
    if process.returncode != 0:
        if process.returncode > 0:
            failure = f"journalctl failed with exit status {process.returncode}"
        else:
            failure = f"journalctl failed with signal {-process.returncode}"
        raise JournalError(f"{failure}: {message}" if message else failure)
    return count, message

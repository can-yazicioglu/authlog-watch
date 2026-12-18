# authlog-watch

![CI](https://github.com/can-yazicioglu/authlog-watch/actions/workflows/ci.yml/badge.svg)

A command line tool that reads a Linux SSH auth log, or the systemd journal, and reports which source IPs are showing brute force behaviour.

[Quick start](#quick-start) · [Detection rules](#detection-rules) · [Time ranges](#time-ranges) · [Exit codes](#exit-codes) · [systemd journal](#reading-the-systemd-journal) · [Limitations](#limitations)

## Why

Repeated SSH login failures need context. This tool combines failure volume,
short bursts, username spread and successful logins after failures into a small,
inspectable report. Username spraying receives higher severity than ordinary
failure volume; a success after repeated failures is flagged for urgent review.

These are investigation signals, not proof of compromise. Shared source IPs,
automation and legitimate retries can also trigger rules. Review the original
log and account context before deciding what happened.

## Quick start

Requires **Python 3.10+**, with no runtime dependencies.

```bash
git clone https://github.com/can-yazicioglu/authlog-watch.git
cd authlog-watch
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
authlog-watch samples/auth.log
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`.
The bundled sample intentionally produces findings, so an exit code of **1** is
expected. Use `--json` for structured output; the tool never blocks an address.

## Usage

```bash
# Scan the bundled sample log
authlog-watch samples/auth.log

# Read from stdin instead of a file
cat /var/log/auth.log | authlog-watch -

# Read the systemd journal, where the system writes no auth.log
authlog-watch --journal
authlog-watch --journal --since 1h

# Emit JSON for feeding into another tool
authlog-watch samples/auth.log --json

# Judge only the last hour, or a fixed stretch of local time
authlog-watch /var/log/auth.log --since 1h
authlog-watch samples/auth.log --year 2026 --since 2026-01-12T03:00 --until 2026-01-12T04:00

# Typical cron job, run at the start of every hour: judge the hour that just
# ended, and only mail when something critical shows up in it
authlog-watch --since "$(date -d '1 hour ago' +%Y-%m-%dT%H:00)" --until "$(date +%Y-%m-%dT%H:00)" \
    --min-severity critical --no-color > /tmp/authlog-watch.out
if [ $? -eq 1 ]; then
    mail -s "authlog-watch: critical finding on $(hostname)" security@example.com < /tmp/authlog-watch.out
fi
```

Real output from running against the bundled sample log:

```
authlog-watch  scanned 66 lines, parsed 47 events

  CRITICAL  198.51.100.23   successful login as deploy after 6 failed attempts
            method=password  succeeded=2026-01-12T03:22:30  prior_failures=6

  HIGH      203.0.113.44    tried 14 distinct usernames
            tried=admin, administrator, ftpuser, git, guest, jenkins, mysql, oracle, postgres, root, support, test, ubuntu, webmaster

  MEDIUM    192.0.2.77      11 failed attempts as root
            span=02:00:00

  MEDIUM    203.0.113.44    25 failed attempts across 14 usernames
            span=00:03:36

  MEDIUM    203.0.113.44    7 failed attempts within a 60s window
            peak=7 attempts in 60s (7.0/min)

5 findings  (1 critical, 1 high, 3 medium)
```

## Detection rules

| Rule | Fires when | Severity |
| --- | --- | --- |
| `high_volume` | An IP has at least `--volume-threshold` total failures | Medium, or High above 3x the threshold |
| `burst` | An IP has at least `--window-threshold` failures inside any `--window-seconds` window | Medium |
| `username_spray` | An IP has tried at least `--spray-threshold` distinct usernames | High |
| `success_after_failures` | A success follows at least `--success-after-failures` failures from the same IP | Critical |
| `success_after_distributed_failures` | A password login to an account follows failures on that account from at least `--distributed-threshold` distinct IPs since its last password login | Critical |

### Logins after failures from many addresses

A botnet can spread its guesses over many addresses and keep each of them below the thresholds of the rules that judge every address on its own. `success_after_distributed_failures` counts the failed attempts on each account instead, from every address. It flags a login by password or keyboard-interactive, the methods that a guessed password gets through, when failures on its account came from at least `--distributed-threshold` addresses, 10 by default, since the account last logged in by one of those methods. Such a login ends the run of failures on its account, whether it is flagged or not. A login with a key, or by any other method, does not end it, since it tells nothing about the password being guessed. An account is told apart by its host as well as its name, so in a log from several servers, failures on one server do not count towards a login to another. The finding is reported for the address that logged in, which counts among the sources when it failed on the account too, and is first seen at the first failure of the run.

In this log from a real OpenSSH server, twelve addresses guess two passwords each for `alwtest`, too few for any rule that judges one address. An address that never failed then logs in:

```bash
authlog-watch tests/data/openssh_distributed_auth.log --year 2026
```

```
authlog-watch  scanned 89 lines, parsed 47 events

  CRITICAL  203.0.113.40    successful login as alwtest after 24 failed attempts from 12 addresses
            method=keyboard-interactive/pam  succeeded=2026-12-18T17:50:11  failed_from=192.0.2.13, 192.0.2.160, 192.0.2.200, 198.51.100.12, 198.51.100.19, 198.51.100.150, 198.51.100.220, 203.0.113.9, 203.0.113.11, 203.0.113.140 (+2 more)

1 finding  (1 critical)
```

The report names up to ten of the addresses, IPv4 before IPv6 and each in numeric order, and counts the rest. The key login to `alwtest` among the guesses did not end their run, and the password login after three more addresses guessed is not reported, since the first login ended the run. In JSON output, the evidence has the keys of a `success_after_failures` finding, `account`, `prior_failures`, `succeeded_at` and `method`, and adds `distinct_sources` and `sources_sample`, a list of up to ten of the addresses. A login after guesses from its own address and from others can be reported by both login rules.

The address in such a finding logged in, but need not have failed itself, so the finding alone is no reason to block it. On a server that bots try all day, an account whose owner logs in by password can reach the threshold between two of the owner's logins. The finding then names the owner's own address, and a higher `--distributed-threshold` raises the bar.

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `path` | `/var/log/auth.log` | Log file to scan, or `-` for stdin. It can hold syslog lines and `journalctl -o json` entries |
| `--journal` | off | Read the sshd entries of the systemd journal instead of a log file, see [Reading the systemd journal](#reading-the-systemd-journal) |
| `--json` | off | Emit JSON instead of the text report |
| `--min-severity` | `low` | Drop findings below this level from output and from the exit code |
| `--volume-threshold` | `10` | Total failures from one IP to count as high volume |
| `--window-seconds` | `60` | Length of the burst detection window |
| `--window-threshold` | `5` | Failures inside the window to count as a burst |
| `--spray-threshold` | `5` | Distinct usernames from one IP to count as spraying |
| `--success-after-failures` | `3` | Failures before a success to flag it as critical |
| `--distributed-threshold` | `10` | Distinct IPs with failures on one account since its last password login, to flag a password login to it as critical |
| `--since` | start of the log | Judge only events at or after this time, though the failures before it count towards a login after it, see [Time ranges](#time-ranges) |
| `--until` | end of the log | Judge only events before this time |
| `--year` | current year or earlier | Year to assume for syslog timestamps that omit one, see [Log formats supported](#log-formats-supported) |
| `--no-color` | off | Disable ANSI colour, also respects the `NO_COLOR` environment variable |
| `--version` | | Print the version and exit |

`--window-seconds` takes a whole number from 1 to 86399999999999, the longest window Python can hold, `--year` one from 1 to 9999, and `--distributed-threshold` one of at least 1. Any other number is a usage error, which exits 2 before the log is read.

## Time ranges

`--since` and `--until` limit the events the rules judge to a stretch of time. `--since` keeps the events at or after its time and `--until` the events before its time, so ranges that meet, such as `--since yesterday --until today` and `--since today`, never share an event. Leave one out and the range runs to that end of the log. Both take one of these forms:

| Form | Examples | Meaning |
| --- | --- | --- |
| Date | `2026-01-12` | Midnight at the start of that day |
| Date and time | `2026-01-12T03:15`, `2026-01-12 03:15:20`, `2026-01-12T03:15:20.5` | That moment, to the minute, the second or a fraction of a second |
| Span | `90s`, `30m`, `2h`, `7d`, `2w`, `1h30m` | That long before now, in seconds, minutes, hours, days or weeks |
| Keyword | `today`, `yesterday`, `now` | Midnight today, midnight yesterday, or now |

Times are local wall-clock times, compared with the timestamps of the log as written, the same way the rules compare them. A UTC offset such as `Z` or `+01:00` is refused rather than ignored, since the offsets in the log are discarded too. Spans and keywords count from the clock of the machine running the scan, so for a log copied from a host in another time zone, give the date and time in the log's own time instead. A value that cannot be read, or a `--since` later than `--until`, is a usage error with exit code 2. Equal times make an empty range.

The report header says how many events fell inside the range:

```
authlog-watch  scanned 66 lines, parsed 47 events, 20 since 2026-01-12T03:15:00
```

In JSON output, a scan with a range adds three keys: `since` and `until`, each a time such as `"2026-01-12T03:15:00"` or `null` for an open end, and `events_in_range`. A scan of the whole log adds none of them.

### Failures before the range

A login inside the range is judged with the failed attempts from its address before the range as well, back to the last login from that address, as in a scan of the whole log. So an attack that starts in one run of the hourly cron job under [Usage](#usage) and logs in during the next is reported in full by the run whose range holds the login. A login before the range ends the run of failures before it and is left to the run whose range holds it, so runs whose ranges meet report each login once. The other rules judge only the events inside the range, and so does the rule for logins after failures from many addresses. A log file is read whole, so its failures count however long before the range they were, while `--journal` reads back only to the same time on the day before, see [Reading the systemd journal](#reading-the-systemd-journal).

Such a finding says how many of its failures came before the range. In the sample log, 198.51.100.23 guesses the password of `deploy` six times from 03:20:00 and logs in at 03:22:30, so a scan from 03:21 counts three of the guesses from before it:

```bash
authlog-watch samples/auth.log --year 2026 --since 2026-01-12T03:21 --min-severity critical
```

```
authlog-watch  scanned 66 lines, parsed 47 events, 15 since 2026-01-12T03:21:00

  CRITICAL  198.51.100.23   successful login as deploy after 6 failed attempts
            method=password  succeeded=2026-01-12T03:22:30  prior_failures=6  before_range=3

1 finding  (1 critical)
```

In JSON output, the evidence of such a finding adds `failures_before_range`, which appears only when some of the failures came before the range. The `first_seen` of a `success_after_failures` finding is the time of the first failure that counts towards it, here `"2026-01-12T03:20:00"`, so it can lie before the range, or the time of the login where no failure counts, as with `--success-after-failures 0`.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above `--min-severity` |
| `1` | At least one finding at or above `--min-severity` |
| `2` | Usage error, such as a `--window-seconds`, `--year` or `--distributed-threshold` out of range, a log that cannot be read (missing, a folder, no read permission), a journal that `journalctl` cannot read or does not find, a report that cannot be written, or an error the tool did not expect |

Exit code 1 for a real finding makes the tool usable directly from cron, a nonzero exit is what triggers cron's own mail-on-failure behaviour, and code 2 is kept distinct so a broken cron job (wrong path, no read permission, no access to the journal) does not get silently confused with an actual detection. An error the tool did not expect, which is a bug, writes its traceback and exits 2 as well, where Python would exit 1. When the reader of the report stops early, as `head` does, the rest of the report is dropped quietly, and the exit code still says what the scan found. When the report cannot be written for another reason, such as a full disk, the error says so, and a scan with findings still exits 1. A scan with `--journal` that reads the range but not the day before it still exits 1 for the findings it has, see [Reading the systemd journal](#reading-the-systemd-journal).

## Log formats supported

Only lines emitted by the OpenSSH server are read, everything else (`sudo`, `cron`, `systemd-logind`, and so on) is skipped. The server can log as `sshd` or as `sshd-session` and `sshd-auth`, the processes that OpenSSH 9.8 and 10.0 split it into. On OpenSSH 9.8 and later, authentication messages come from `sshd-session`.

Logins are recognised for every OpenSSH authentication method: password, public key, keyboard-interactive, host-based, GSSAPI, and `none`, which OpenSSH logs for an account with an empty password when `PermitEmptyPasswords` and `PasswordAuthentication` are both on. Keyboard-interactive is how a password typed into a PAM prompt is logged, as `keyboard-interactive/pam`. When a server allows it, the OpenSSH client uses it before plain password authentication. A `success_after_failures` or `success_after_distributed_failures` finding names the method exactly as it was logged.

Failed attempts are counted from `Failed password` and `Failed keyboard-interactive` lines, `Invalid user` lines, and connections closed by a user who was still authenticating. Each guess counts once, although sshd can log it on more than one of these lines. For an account that does not exist, `Invalid user` comes before the failed attempt, and a client that disconnects while still authenticating adds a closed connection line after its attempts. Lines that share the host, the process id, the source address and port, and the username, and lie at most ten minutes apart, come from one connection. sshd gives a connection two minutes to log in by default, so a longer gap means the process id was used again. Where a connection logged a failed attempt, its `Invalid user` and closed connection lines are not counted again. A connection that logged none, such as a try with a key at an account that does not exist, counts as one attempt. Failed public key lines are not counted, because a client offers its keys one at a time, and at `LogLevel VERBOSE` an ordinary login with several keys loaded logs a failure for each key that does not fit. A failed `none` attempt is not counted either. sshd logs it after trying an empty password for the `none` request that clients such as OpenSSH send before any other method, so it is not a guess.

On Ubuntu, rsyslog runs with `$RepeatedMsgReduction on`. A line that the same process logs again word for word, with no other line between, is then written once and followed by `message repeated N times: [ <message>]` for the copies. Several guesses in one connection often look like that, and such a line counts as N of its message. All N are dated at that line, which carries the time of the last copy, so they can look closer together than they were. A count above 9999, far more than one connection makes, leaves the line unparsed.

Source addresses can be IPv4 or IPv6. Each one is validated and reported in canonical form, so IPv6 addresses are compressed and lowercased and different spellings of the same address group as one source. An IPv4-mapped address such as `::ffff:203.0.113.5` is reported as `203.0.113.5`. A line whose address is not valid, whose port is above 65535 or whose process id has more than ten digits counts as unparsed.

A log is read as UTF-8, from a file or from stdin alike, whatever the locale. A byte that is not UTF-8 is replaced rather than stopping the scan, and Windows line endings and lone carriage returns end a line as a line feed does. The text report writes a character that the encoding of the locale has no byte for as an escape, such as `\u0448`.

Three kinds of line are recognised in the same file:

- Traditional syslog with no year, for example `Jan 12 03:14:02`. Each line takes the year that puts it closest to the line before, so a log moves into the next year where it crosses one, while days or weeks without an sshd line leave the year as it is. Only a jump of more than half a year between two lines reads as a new year. The first line takes the `--year` value. Without one, the syslog lines before any RFC 3339 line or journal entry take the latest years that date none of them more than two days after the current time, so a December log read in January stays in the December before.
- RFC 3339 as written by modern rsyslog and systemd, for example `2026-01-12T03:14:02.123456+00:00`.
- Journal entries as `journalctl -o json` writes them, one JSON object per line, see [Reading the systemd journal](#reading-the-systemd-journal).

## Reading the systemd journal

Many systems keep their logs only in the systemd journal and write no `/var/log/auth.log`. There, `--journal` reads the entries of the OpenSSH server from the system journal, and the cron job under [Usage](#usage) works with `--journal` added. It runs:

```bash
journalctl --system --output=json \
    --output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID,SYSLOG_PID,_UID,_HOSTNAME,_SOURCE_REALTIME_TIMESTAMP \
    --no-pager --identifier=sshd --identifier=sshd-session --identifier=sshd-auth
```

That needs `journalctl` from systemd 236 or later, and read access to the system journal, as root or as a member of the `systemd-journal` group. When journalctl cannot be run, cannot read the journal or fails in any other way, the scan exits with code 2 and journalctl's message, rather than reporting nothing suspicious. It also exits 2 when the system journal holds no entries at all, as where journald keeps no journal, since journalctl does not report that by itself. Warnings that journalctl writes while it succeeds, such as a journal file it had to skip, are passed on to standard error.

With `--since` or `--until`, journalctl reads only from ten minutes before the range to ten minutes after it, so a scan of the last hour does not read weeks of entries. The ten minutes let the lines of a connection be joined across the ends of the range. When a login falls inside a range with a `--since` time, journalctl is run a second time, from the same local time on the day before the range to ten minutes into it, for the failures that count towards the login, see [Failures before the range](#failures-before-the-range). Only the entries from the addresses that logged in are kept from it, and only until their failures are counted, so the second run takes the time to read a day of entries but little memory, even when an address that logged in failed all day. So the findings are the same as when the whole journal is read with the same range, unless the failures before a login began earlier than that day, or entries came more than ten minutes out of the order of their local times, as they do where the clock was set back and in the hour that repeats when the clocks go back. The counts of lines and events in the report cover the first run.

When the second run fails, journalctl's message is passed on, and a warning under the header of the report says that the failures before the range do not count:

```
warning: could not read the journal before the range, so failures before it do not count
```

The findings of the range are still reported, since the failures before it could only add to them, and the scan exits with code 1 when there are any. Without findings it exits with code 2, as it cannot tell that nothing is there, and the report ends its header with `no findings`. In JSON output, the key `failures_before_range_unread` is then added, set to `true`.

A journal saved with `journalctl -o json`, which writes one entry per line, can be scanned like a log file, from a path or from stdin, so the journal of another machine can be checked too:

```bash
journalctl -o json -t sshd -t sshd-session -t sshd-auth > sshd-journal.json
authlog-watch sshd-journal.json
```

journalctl colours even its JSON when the `SYSTEMD_COLORS` environment variable asks for it, so leave that unset when saving the journal. `--journal` turns it off for the journalctl it runs.

Entries are read the way journalctl shows them as lines of text. The program is `SYSLOG_IDENTIFIER`, or `_COMM` in an entry without one, the process id is `_PID`, or `SYSLOG_PID` in an entry without one, the host is `_HOSTNAME`, and the time is `_SOURCE_REALTIME_TIMESTAMP`, or `__REALTIME_TIMESTAMP` where that is missing. A journal time is a moment in UTC and is read in the local time of the machine running the scan, as journalctl shows it, so for journal entries `--since` and `--until` are in that machine's local time. An entry whose message journalctl could not write as plain text, such as one too large for its JSON output, counts as unparsed, and so does every line of `journalctl -o json-pretty`, which spreads an entry over many lines.

### Entries that other users wrote

Any local user can write an entry under the name of sshd, with `logger -t sshd` for example. journald records the user id of the process that sent each entry as `_UID`, from what the kernel tells it about the sender, and drops such a field when a program sends one itself. For output that journald reads from a stream, as for `systemd-cat`, `_UID` is the user of the process that opened the stream. The OpenSSH server logs as root, so an entry that reads as a failure or a login but was written by another user did not come from it, and is left out. A forged entry can then neither add failures and logins to the report nor end a run of failures with a login that never happened. A warning under the header says how many entries were left out, and how many of them each user id wrote:

```
authlog-watch  scanned 64 lines, parsed 19 events
warning: left out 15 sshd journal entries that uids 30036 (1) and 65534 (14) wrote instead of root, possibly forged
```

A report with such a warning and no findings ends its header with `no findings` instead of `nothing suspicious found`. In JSON output, `entries_untrusted` counts the entries left out, and `untrusted_writers` lists each user id with how many entries it wrote, such as `{"uid": 65534, "entries": 14}`, in ascending order of user id. Both keys appear only when an entry was left out. With `--since` or `--until`, only the entries inside the range count, so runs that each judge their own stretch of time report each of them once. Left out entries count as unparsed and leave the exit code as the findings make it, so the cron job under [Usage](#usage) mails a warning only along with a critical finding. To mail every warning as well, change the `if` line of that job to:

```bash
if [ $? -eq 1 ] || grep -q '^warning: ' /tmp/authlog-watch.out; then
```

To look at the entries, ask journalctl for those of one of the user ids, for example `journalctl _UID=65534 -t sshd -t sshd-session -t sshd-auth`.

The process of a session that has logged in writes as the user of the session, but what it logs, such as `Disconnected from user`, is no failure or login, so it is not counted. An sshd that a user starts for themselves runs as that user, so its entries are left out too. Entries that root writes are always read, since root can change the journal in any case. That includes root in a container that writes to the journal of the host without a user namespace of its own, as it is root on the host too. Entries saved without `_UID`, such as with `--output-fields` that leave it out, are read as before.

Where journald keeps the journal on disk, in `/var/log/journal`, it puts the entries of each regular user in a journal file of that user, while `--journal` reads the system journal, as `journalctl --system` does. What such a user writes under the name of sshd then cannot change the report, but is not counted in it either. Root sees those entries too with `journalctl -t sshd -t sshd-session -t sshd-auth`, without `--system`.

## Development

```bash
git clone https://github.com/can-yazicioglu/authlog-watch.git
cd authlog-watch
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pip install -e .
pytest
```

## Design notes

There are zero runtime dependencies, on purpose. This is a tool meant to be dropped onto a server that is already having a bad day, so it should not need a package install, a virtual environment, or network access to run, a copy of the standard library is enough. For the same reason the journal is read through `journalctl`, which every systemd machine has, rather than through a binding to systemd's library.

Detection is deliberately kept separate from parsing. The parser's only job is turning lines into `LogEvent`s and telling which lines of one connection repeat a guess, it knows nothing about thresholds or severities. Each detection rule is a plain function of a list of events and a config object, so a new rule can be added without touching the parser at all. A rule that also has a parameter named `earlier`, as the rule for logins after failures from one address has, is given what came before a `--since` time as well, for the failures before a login inside the range. From a log file that is every event before the range. With `--journal` it is only what that rule needs, one event for each address that logs in inside the range and failed since its last login before the range, which counts those failed attempts.

## Limitations

- Only OpenSSH is understood, other daemons are out of scope. Lines that PAM modules write, such as `pam_unix(sshd:auth): authentication failure`, are not read, and neither is the `error: PAM: Authentication failure` line that sshd writes for a failed keyboard-interactive password.
- At the default `LogLevel INFO`, OpenSSH logs a failed keyboard-interactive attempt for an existing account only from the fourth failure in the same connection, with the default `MaxAuthTries 6`. Earlier attempts leave only that `error: PAM` line and the PAM module lines, so the failure count for such an account can be lower than the number of guesses. A connection that logged none of its guesses counts as one attempt, and one that logged some counts only those. `LogLevel VERBOSE` logs every failed attempt.
- Lines are joined into connections by the process id that sshd logs with them. In a log that leaves the process id out, each line counts on its own, so the `Invalid user` and closed connection lines of a connection add to its guesses.
- Of the lines that stand for repeated messages, only the `message repeated N times` lines of rsyslog are read. Others, such as `last message repeated N times` from BSD syslogd, do not name the program they repeat, so the guesses they stand for are not counted.
- A login ends the run of failures that `success_after_failures` counts for its source address, whichever account logs in. Where several people share one address, such as behind NAT, a login by one of them between guesses restarts the count, so a later login by the attacker can go unreported.
- Apart from the rule for logins after failures from many addresses, each source IP is judged on its own. Failures from many addresses that do not lead to a password login are not reported, such as a spray of usernames that a botnet spreads over its addresses.
- With `AuthenticationMethods` asking for a key and then a password or a one-time code, OpenSSH logs the last step as the login, such as `Accepted keyboard-interactive/pam`, after a `Partial publickey` line that is not read. The rule for logins after failures from many addresses then judges it as a password login, although it needed the key as well.
- IPv6 sources are judged per address, not per /64 or other prefix, so an attacker who rotates through addresses in one network can stay below the per-IP thresholds.
- The tool has no state between runs, so scanning the same log twice reports the same findings twice, nothing is remembered. Runs that each judge their own stretch of time with `--since` and `--until` avoid that.
- Only the rule for logins after failures from one address looks before a `--since` and `--until` range, for the run of failures before a login inside it. The other rules count only the events inside the range, so a burst, a high volume of failures, a spray of usernames or failures on an account from many addresses that runs across the start of the range is judged in two parts, one in each run, and can stay below the threshold in both. A wider range sees the whole attack, at the cost of judging some events twice. `--journal` reads only a day before the range, so failures earlier than that do not count towards a login inside it. A log file is read whole, but the failures in a file that log rotation has moved away, such as `auth.log.1`, are not read.
- This is a detection aid, not an intrusion prevention system, it does not block, throttle, or otherwise act on anything it finds.
- Timestamps are compared as naive local times. RFC 3339 offsets are validated and then discarded, since detection only needs relative ordering within a single host's log. A log containing entries from multiple timezones would be ordered incorrectly. Journal entries carry a moment in UTC and are read in the local time of the machine running the scan.
- Lines of text, from a log file or from the text output of journalctl, count as the OpenSSH server's by the program name they carry, since they do not say which user wrote them. Any local user can log under that name, with `logger -t sshd` for example, so a forged line can add failures or logins to the report, or end a run of failures with a login that never happened. Journal entries that `--journal` reads, or that journalctl saved as JSON with `_UID`, are checked for the user that wrote them, see [Entries that other users wrote](#entries-that-other-users-wrote).

## Roadmap

- [x] Flag a password login after failures on its account from many source IPs
- [ ] Report failures from many source IPs that do not lead to a login, such as a spray of usernames spread over a botnet
- [ ] GeoIP enrichment for source addresses
- [x] `--since` and `--until` flags to limit the scan to a time range
- [x] Count the failures before a `--since` time towards a login inside the range
- [x] Read from the systemd journal directly, as an alternative to flat files
- [x] Leave out journal entries that a user other than root wrote under the name of sshd
- [ ] A state file so repeated runs only report new activity

## License

MIT, see [LICENSE](LICENSE).


## Author and current profile

[Can Yazıcıoğlu](https://canyazicioglu.com) · [Research](https://canyazicioglu.com/research.html) · [LinkedIn](https://www.linkedin.com/in/canyaziciogluln/) · [ORCID](https://orcid.org/0009-0002-5685-7479)

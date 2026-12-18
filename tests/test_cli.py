"""Tests for authlog_watch.cli."""

from __future__ import annotations

import errno
import io
import json
import os
import select
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Callable

import pytest

from authlog_watch.cli import main

ROOT = Path(__file__).parent.parent
SAMPLE_LOG = str(ROOT / "samples" / "auth.log")


def test_main_against_sample_exits_one(capsys: pytest.CaptureFixture[str]) -> None:
    """Scanning the bundled sample log finds brute force activity: exit 1."""
    exit_code = main([SAMPLE_LOG, "--no-color"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "CRITICAL" in captured.out


def test_main_json_output_contains_critical_finding(capsys: pytest.CaptureFixture[str]) -> None:
    """--json emits valid JSON with a critical finding for the sample log."""
    exit_code = main([SAMPLE_LOG, "--json"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    assert payload["events_parsed"] > 0
    severities = {finding["severity"] for finding in payload["findings"]}
    assert "Critical" in severities


def test_main_min_severity_critical_shows_only_critical(capsys: pytest.CaptureFixture[str]) -> None:
    """--min-severity critical drops every finding below CRITICAL."""
    exit_code = main([SAMPLE_LOG, "--json", "--min-severity", "critical"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    assert len(payload["findings"]) >= 1
    assert all(finding["severity"] == "Critical" for finding in payload["findings"])


def test_main_missing_file_exits_two(capsys: pytest.CaptureFixture[str]) -> None:
    """A nonexistent path exits 2 with a clear stderr message."""
    exit_code = main(["/nonexistent/path/auth.log"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "error" in captured.err.lower()


def test_legitimate_user_produces_no_finding(capsys: pytest.CaptureFixture[str]) -> None:
    """The legitimate user 192.168.1.30, who mistypes once then succeeds,
    must not appear in any finding.
    """
    exit_code = main([SAMPLE_LOG, "--json"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    for finding in payload["findings"]:
        assert finding["source_ip"] != "192.168.1.30"


def test_no_color_output_has_no_escape_codes(capsys: pytest.CaptureFixture[str]) -> None:
    """--no-color must never emit ANSI escape sequences."""
    main([SAMPLE_LOG, "--no-color"])
    captured = capsys.readouterr()
    assert "\033[" not in captured.out


def test_version_flag_exits_zero() -> None:
    """--version exits 0 via argparse's built-in version action."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    assert exc_info.value.code == 0


OPENSSH_SESSION_LOG = str(Path(__file__).parent / "data" / "openssh_session_auth.log")


def test_main_flags_ipv6_attacker_in_sshd_session_log(capsys: pytest.CaptureFixture[str]) -> None:
    """A current OpenSSH log, written by sshd-session with an IPv6 attacker,
    yields one critical finding for that address and none for the legitimate
    key login. The attacker guessed four passwords before logging in: the
    "Invalid user" line for admin and the failed password that follows it in
    the same connection are one guess.
    """
    exit_code = main([OPENSSH_SESSION_LOG, "--json", "--min-severity", "critical"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    assert payload["events_parsed"] == 8
    assert payload["lines_unparsed"] == 2
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "2001:db8:4::17"),
    ]
    assert payload["findings"][0]["evidence"]["prior_failures"] == 4
    # First seen at the failed password that counts the first guess, not at
    # the "Invalid user" line before it, which only repeats that guess.
    assert payload["findings"][0]["first_seen"] == "2026-03-02T21:41:11.104512"


# The README shows this exact report. Any change to it must be deliberate.
SAMPLE_TEXT_REPORT = (
    "authlog-watch  scanned 66 lines, parsed 47 events\n"
    "\n"
    "  CRITICAL  198.51.100.23   successful login as deploy after 6 failed attempts\n"
    "            method=password  succeeded=2026-01-12T03:22:30  prior_failures=6\n"
    "\n"
    "  HIGH      203.0.113.44    tried 14 distinct usernames\n"
    "            tried=admin, administrator, ftpuser, git, guest, jenkins, mysql, oracle, postgres, root, support, test, ubuntu, webmaster\n"
    "\n"
    "  MEDIUM    192.0.2.77      11 failed attempts as root\n"
    "            span=02:00:00\n"
    "\n"
    "  MEDIUM    203.0.113.44    25 failed attempts across 14 usernames\n"
    "            span=00:03:36\n"
    "\n"
    "  MEDIUM    203.0.113.44    7 failed attempts within a 60s window\n"
    "            peak=7 attempts in 60s (7.0/min)\n"
    "\n"
    "5 findings  (1 critical, 1 high, 3 medium)\n"
)


def test_sample_text_report_is_unchanged(capsys: pytest.CaptureFixture[str]) -> None:
    """The bundled sample's text report stays byte for byte as documented."""
    exit_code = main([SAMPLE_LOG, "--no-color", "--year", "2026"])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert captured.out == SAMPLE_TEXT_REPORT


KEYBOARD_INTERACTIVE_LOG = str(Path(__file__).parent / "data" / "openssh_keyboard_interactive_auth.log")


def test_main_flags_keyboard_interactive_login_after_guessing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """On a server that takes passwords through PAM, the login that follows
    a run of failed guesses is critical and names its method, while the key
    login and the user who mistyped once are not reported.
    """
    exit_code = main([KEYBOARD_INTERACTIVE_LOG, "--json", "--year", "2026"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    assert payload["events_parsed"] == 18
    assert payload["lines_unparsed"] == 57
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "203.0.113.100"),
        ("username_spray", "198.51.100.20"),
        ("burst", "198.51.100.20"),
        ("burst", "203.0.113.100"),
    ]
    assert payload["findings"][0]["evidence"] == {
        "account": "deploy",
        "prior_failures": 5,
        "succeeded_at": "2026-11-30T09:06:35",
        "method": "keyboard-interactive/pam",
    }
    # Each account the spray tried was one guess, although sshd logged an
    # "Invalid user" line and a failed attempt for the four that do not exist.
    assert payload["findings"][2]["evidence"]["peak_count"] == 5


PASSWORD_LOG = str(Path(__file__).parent / "data" / "openssh_password_auth.log")


def test_main_counts_each_guess_once_in_a_password_log(capsys: pytest.CaptureFixture[str]) -> None:
    """In a log from a real server, the lines sshd writes around a failed
    password do not add to the count. Two attackers made six guesses each,
    so they stay below the high volume threshold of ten, which they reached
    when every line counted, and the login after six guesses says six.
    """
    exit_code = main([PASSWORD_LOG, "--json", "--year", "2026"])
    captured = capsys.readouterr()
    assert exit_code == 1

    payload = json.loads(captured.out)
    assert payload["events_parsed"] == 29
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "203.0.113.50"),
        ("username_spray", "198.51.100.61"),
        ("burst", "198.51.100.61"),
        ("burst", "203.0.113.50"),
        ("burst", "203.0.113.75"),
    ]
    assert payload["findings"][0]["evidence"] == {
        "account": "deploy",
        "prior_failures": 6,
        "succeeded_at": "2026-12-05T09:03:20",
        "method": "password",
    }
    assert [finding["evidence"]["peak_count"] for finding in payload["findings"][2:]] == [6, 6, 6]


def test_a_range_starting_between_the_lines_of_a_guess_counts_it_once(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A guess is dated by its failed attempt. The closed connection line
    sshd logs a second later still repeats it when --since falls between
    the two. The guess made before the range then counts once towards the
    login inside it, as a failure before the range, and not at all in the
    burst that the range holds.
    """
    exit_code = main([PASSWORD_LOG, "--json", "--year", "2026", "--since", "2026-12-05T09:03:05"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["events_in_range"] == 28
    findings = {(finding["rule"], finding["source_ip"]): finding for finding in payload["findings"]}
    login = findings["success_after_failures", "203.0.113.50"]["evidence"]
    assert (login["prior_failures"], login["failures_before_range"]) == (6, 1)
    assert findings["burst", "203.0.113.50"]["evidence"]["peak_count"] == 5


def test_a_range_ending_between_the_lines_of_a_guess_leaves_it_out(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The "Invalid user" line of the first guess from 198.51.100.61 falls
    before --until and its failed attempt after it, so the guess belongs to
    the next range and the address has made none in this one.
    """
    exit_code = main([PASSWORD_LOG, "--json", "--year", "2026", "--until", "2026-12-05T09:03:21"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["events_in_range"] == 12
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "203.0.113.50"),
        ("burst", "203.0.113.50"),
    ]


REPEATED_LOG = str(Path(__file__).parent / "data" / "openssh_repeated_auth.log")


def test_main_counts_guesses_that_rsyslog_wrote_once(capsys: pytest.CaptureFixture[str]) -> None:
    """On Ubuntu, rsyslog writes guesses that one connection makes in a row
    once, then as "message repeated N times". The guesses of the password
    log, logged that way, give the same findings and counts.
    """
    exit_code = main([REPEATED_LOG, "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert payload["events_parsed"] == 24
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "203.0.113.50"),
        ("username_spray", "198.51.100.61"),
        ("burst", "198.51.100.61"),
        ("burst", "203.0.113.50"),
        ("burst", "203.0.113.75"),
    ]
    assert payload["findings"][0]["evidence"]["prior_failures"] == 6
    assert [finding["evidence"]["peak_count"] for finding in payload["findings"][2:]] == [6, 6, 6]


def test_text_report_names_keyboard_interactive_method(capsys: pytest.CaptureFixture[str]) -> None:
    """The text report shows the method exactly as OpenSSH logged it."""
    exit_code = main(
        [KEYBOARD_INTERACTIVE_LOG, "--no-color", "--year", "2026", "--min-severity", "critical"]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "  CRITICAL  203.0.113.100   successful login as deploy after 5 failed attempts\n" in captured.out
    assert "            method=keyboard-interactive/pam  succeeded=2026-11-30T09:06:35  prior_failures=5\n" in captured.out


# A real OpenSSH 9.6 server logged these lines through rsyslog, with the
# loopback addresses that the clients bound to replaced by documentation and
# private addresses, one of them IPv6, and the host named web01. Twelve addresses guess two passwords each for alwtest, among
# them a key login to alwtest from 192.168.1.30 and a guess at an account
# that does not exist. Then 203.0.113.40, which never failed, logs in by
# keyboard-interactive. Three more addresses guess once each, and
# 192.168.1.60 logs in by password.
DISTRIBUTED_LOG = str(Path(__file__).parent / "data" / "openssh_distributed_auth.log")

DISTRIBUTED_TEXT_REPORT = """\
authlog-watch  scanned 89 lines, parsed 47 events

  CRITICAL  203.0.113.40    successful login as alwtest after 24 failed attempts from 12 addresses
            method=keyboard-interactive/pam  succeeded=2026-12-18T17:50:11  failed_from=192.0.2.13, 192.0.2.160, 192.0.2.200, 198.51.100.12, 198.51.100.19, 198.51.100.150, 198.51.100.220, 203.0.113.9, 203.0.113.11, 203.0.113.140 (+2 more)

1 finding  (1 critical)
"""


def test_main_flags_a_login_after_failures_from_many_addresses(capsys: pytest.CaptureFixture[str]) -> None:
    """No address guessed often enough for the rules that judge each one
    alone, but the login after guesses from twelve of them is critical.
    The key login among the guesses does not end their run, the guess at
    another account does not count, and the login after three more
    addresses guessed is not reported.
    """
    exit_code = main([DISTRIBUTED_LOG, "--json", "--year", "2026"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert (payload["lines_read"], payload["events_parsed"]) == (89, 47)
    [finding] = payload["findings"]
    assert (finding["rule"], finding["severity"], finding["source_ip"]) == (
        "success_after_distributed_failures",
        "Critical",
        "203.0.113.40",
    )
    assert finding["evidence"] == {
        "account": "alwtest",
        "prior_failures": 24,
        "succeeded_at": "2026-12-18T17:50:11",
        "method": "keyboard-interactive/pam",
        "distinct_sources": 12,
        "sources_sample": [
            "192.0.2.13",
            "192.0.2.160",
            "192.0.2.200",
            "198.51.100.12",
            "198.51.100.19",
            "198.51.100.150",
            "198.51.100.220",
            "203.0.113.9",
            "203.0.113.11",
            "203.0.113.140",
        ],
    }
    assert (finding["first_seen"], finding["last_seen"]) == ("2026-12-18T17:48:51", "2026-12-18T17:50:11")


def test_distributed_text_report(capsys: pytest.CaptureFixture[str]) -> None:
    """The text report names the addresses that failed, ten of them, and
    how many more there were.
    """
    exit_code = main([DISTRIBUTED_LOG, "--no-color", "--year", "2026"])
    assert exit_code == 1
    assert capsys.readouterr().out == DISTRIBUTED_TEXT_REPORT


@pytest.mark.parametrize(
    ("sources", "logins"),
    [
        ("13", []),
        ("12", [("203.0.113.40", 12)]),
        ("3", [("192.168.1.60", 3), ("203.0.113.40", 12)]),
    ],
)
def test_distributed_threshold_sets_the_number_of_addresses(
    capsys: pytest.CaptureFixture[str], sources: str, logins: list[tuple[str, int]]
) -> None:
    """--distributed-threshold is the least number of addresses that must
    have failed on the account. The first login ends the run, so the
    second counts only the three addresses that guessed after it.
    """
    exit_code = main([DISTRIBUTED_LOG, "--json", "--year", "2026", "--distributed-threshold", sources])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == (1 if logins else 0)
    assert [
        (finding["source_ip"], finding["evidence"]["distinct_sources"]) for finding in payload["findings"]
    ] == logins
    if sources == "3":
        second = payload["findings"][0]
        assert second["summary"] == "successful login as alwtest after 3 failed attempts from 3 addresses"
        assert (second["first_seen"], second["last_seen"]) == ("2026-12-18T17:50:12", "2026-12-18T17:50:19")


@pytest.mark.parametrize("option", ["--su", "--succ", "--success", "--success-after", "--success-after-f"])
def test_abbreviations_of_success_after_failures_still_work(
    capsys: pytest.CaptureFixture[str], option: str
) -> None:
    """argparse reads an abbreviation that only one option starts with as
    that option, so a new option must not make an old abbreviation
    ambiguous. These all mean --success-after-failures, here 0, which
    flags each of the three logins, and --dist means
    --distributed-threshold.
    """
    exit_code = main([DISTRIBUTED_LOG, "--json", "--year", "2026", option, "0", "--dist", "13"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "192.168.1.30"),
        ("success_after_failures", "192.168.1.60"),
        ("success_after_failures", "203.0.113.40"),
    ]


def test_distributed_rule_counts_only_failures_inside_the_range(capsys: pytest.CaptureFixture[str]) -> None:
    """With --since, only the six addresses that guessed inside the range
    count towards the login.
    """
    since = ["--since", "2026-12-18T17:49:31"]
    exit_code = main([DISTRIBUTED_LOG, "--json", "--year", "2026", *since])
    assert exit_code == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []
    exit_code = main([DISTRIBUTED_LOG, "--json", "--year", "2026", *since, "--distributed-threshold", "6"])
    assert exit_code == 1
    [finding] = json.loads(capsys.readouterr().out)["findings"]
    assert finding["evidence"]["sources_sample"] == [
        "192.0.2.200",
        "198.51.100.19",
        "198.51.100.220",
        "203.0.113.9",
        "203.0.113.210",
        "2001:db8:5::17",
    ]
    assert finding["first_seen"] == "2026-12-18T17:49:34"


def _scan_json(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    exit_code = main([SAMPLE_LOG, "--json", "--year", "2026", *args])
    return exit_code, json.loads(capsys.readouterr().out)


def test_since_judges_only_events_from_that_time(capsys: pytest.CaptureFixture[str]) -> None:
    """--since leaves out the spray from before it and says how many events
    it judged, while events_parsed still counts the whole log.
    """
    exit_code, payload = _scan_json(capsys, "--since", "2026-01-12T03:15")
    assert exit_code == 1
    assert (payload["events_parsed"], payload["events_in_range"]) == (47, 20)
    assert (payload["since"], payload["until"]) == ("2026-01-12T03:15:00", None)
    assert [(finding["rule"], finding["source_ip"]) for finding in payload["findings"]] == [
        ("success_after_failures", "198.51.100.23"),
        ("high_volume", "192.0.2.77"),
    ]


def test_until_leaves_out_events_at_its_time(capsys: pytest.CaptureFixture[str]) -> None:
    """The login at 03:22:30 is not before --until 03:22:30, so no login
    after failures is reported.
    """
    exit_code, payload = _scan_json(capsys, "--until", "2026-01-12T03:22:30")
    assert exit_code == 1
    assert (payload["since"], payload["until"], payload["events_in_range"]) == (None, "2026-01-12T03:22:30", 35)
    assert "success_after_failures" not in {finding["rule"] for finding in payload["findings"]}


def test_failures_before_since_count_towards_a_login_inside_it(capsys: pytest.CaptureFixture[str]) -> None:
    """Three of the six failures before the login at 03:22:30 lie before
    --since 03:21. They count towards it all the same, the evidence says how
    many came before the range, and the finding is first seen at the first
    failure, as in a scan of the whole log.
    """
    _, whole = _scan_json(capsys, "--min-severity", "critical")
    exit_code, payload = _scan_json(capsys, "--since", "2026-01-12T03:21", "--min-severity", "critical")
    assert exit_code == 1
    [expected], [finding] = whole["findings"], payload["findings"]
    assert finding["evidence"] == {**expected["evidence"], "failures_before_range": 3}
    assert finding["evidence"]["prior_failures"] == 6
    assert (finding["first_seen"], finding["last_seen"]) == ("2026-01-12T03:20:00", "2026-01-12T03:22:30")
    assert (expected["first_seen"], expected["last_seen"]) == (finding["first_seen"], finding["last_seen"])
    # The same with an end to the range, as the hourly cron job gives one.
    exit_code, payload = _scan_json(
        capsys, "--since", "2026-01-12T03:21", "--until", "2026-01-12T04:00", "--min-severity", "critical"
    )
    assert (exit_code, payload["findings"]) == (1, [finding])


def test_text_report_says_how_many_failures_came_before_the_range(capsys: pytest.CaptureFixture[str]) -> None:
    """The text report adds the failures before the range to the login's
    evidence line, and only when there were some.
    """
    arguments = [SAMPLE_LOG, "--no-color", "--year", "2026", "--min-severity", "critical"]
    exit_code = main([*arguments, "--since", "2026-01-12T03:21"])
    assert exit_code == 1
    assert capsys.readouterr().out == (
        "authlog-watch  scanned 66 lines, parsed 47 events, 15 since 2026-01-12T03:21:00\n"
        "\n"
        "  CRITICAL  198.51.100.23   successful login as deploy after 6 failed attempts\n"
        "            method=password  succeeded=2026-01-12T03:22:30  prior_failures=6  before_range=3\n"
        "\n"
        "1 finding  (1 critical)\n"
    )
    assert main([*arguments, "--since", "2026-01-12T03:20"]) == 1
    assert "            method=password  succeeded=2026-01-12T03:22:30  prior_failures=6\n" in capsys.readouterr().out


def test_a_login_before_since_is_not_reported(capsys: pytest.CaptureFixture[str]) -> None:
    """The login at 03:22:30 lies before --since 03:22:31. Its failures are
    read, but the login belongs to the range before, so this range has no
    login to report.
    """
    exit_code, payload = _scan_json(capsys, "--since", "2026-01-12T03:22:31", "--min-severity", "critical")
    assert (exit_code, payload["findings"]) == (0, [])


@pytest.mark.parametrize(
    "split",
    ["2026-01-12T03:00", "2026-01-12T03:20", "2026-01-12T03:21:15", "2026-01-12T03:22:30", "2026-01-12T03:22:31"],
)
def test_ranges_that_meet_report_a_login_once(capsys: pytest.CaptureFixture[str], split: str) -> None:
    """However a log is split into two ranges that meet, as runs that each
    judge one hour split it, the login after failures is reported once, by
    the range that holds it, with the count of a scan of the whole log.
    """

    def logins(*args: str) -> list[dict]:
        _, payload = _scan_json(capsys, "--min-severity", "critical", *args)
        for finding in payload["findings"]:
            finding["evidence"].pop("failures_before_range", None)
        return payload["findings"]

    whole = logins()
    assert [
        (finding["source_ip"], finding["evidence"]["succeeded_at"], finding["evidence"]["prior_failures"])
        for finding in whole
    ] == [("198.51.100.23", "2026-01-12T03:22:30", 6)]
    assert logins("--until", split) + logins("--since", split) == whole


def test_json_keys_keep_their_order(capsys: pytest.CaptureFixture[str]) -> None:
    """A scan of the whole log has the same keys, in the same order, as
    before ranges existed, and a range adds its keys after them.
    """
    whole = ["findings", "events_parsed", "lines_read", "lines_unparsed", "max_severity"]
    _, payload = _scan_json(capsys)
    assert list(payload) == whole
    _, payload = _scan_json(capsys, "--until", "2026-01-12T04:00")
    assert list(payload) == [*whole, "since", "until", "events_in_range"]


def test_text_header_names_the_range(capsys: pytest.CaptureFixture[str]) -> None:
    """The text report says how many events the range held, and a quiet
    range exits 0.
    """
    exit_code = main([SAMPLE_LOG, "--no-color", "--year", "2026", "--since", "2026-01-12T05:00"])
    assert exit_code == 0
    assert capsys.readouterr().out == (
        "authlog-watch  scanned 66 lines, parsed 47 events, "
        "6 since 2026-01-12T05:00:00, nothing suspicious found\n"
    )


def test_spans_count_back_from_one_moment(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """--since 4h --until 3h is exactly an hour, counted from the same whole
    second, and that clock also gives the log its year.
    """
    monkeypatch.setattr("authlog_watch.cli._now", lambda: datetime(2031, 1, 12, 6, 30, 15, 987654))
    exit_code = main([SAMPLE_LOG, "--json", "--since", "4h", "--until", "3h"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 1
    assert (payload["since"], payload["until"]) == ("2031-01-12T02:30:15", "2031-01-12T03:30:15")
    assert payload["events_in_range"] == 36
    assert payload["findings"][0]["evidence"]["succeeded_at"] == "2031-01-12T03:22:30"


def test_equal_bounds_judge_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    """A range that starts where it ends is empty, not an error."""
    exit_code = main(
        [SAMPLE_LOG, "--no-color", "--year", "2026"]
        + ["--since", "2026-01-12T03:00", "--until", "2026-01-12 03:00:00"]
    )
    assert exit_code == 0
    assert capsys.readouterr().out == (
        "authlog-watch  scanned 66 lines, parsed 47 events, 0 since 2026-01-12T03:00:00 "
        "and before 2026-01-12T03:00:00, nothing suspicious found\n"
    )


def test_since_yesterday_on_a_december_log_read_in_january(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """On 3 January, yesterday is 2 January, and the December lines of the
    log are dated in the year before, so they stay out of the range.
    """
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 30 22:00:00 host sshd[1]: Failed password for root from 192.0.2.50 port 41000 ssh2\n"
        "Dec 31 23:58:00 host sshd[2]: Failed password for root from 192.0.2.50 port 41001 ssh2\n"
        "Jan  2 08:00:00 host sshd[3]: Failed password for root from 192.0.2.50 port 41002 ssh2\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("authlog_watch.cli._now", lambda: datetime(2027, 1, 3, 9, 0))
    exit_code = main([str(log), "--json", "--since", "yesterday"])
    payload = json.loads(capsys.readouterr().out)
    assert exit_code == 0
    assert payload["since"] == "2027-01-02T00:00:00"
    assert (payload["events_parsed"], payload["events_in_range"]) == (3, 1)


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--since", "soon"], "argument --since: 'soon' is not a date and time such as 2026-01-12T03:15"),
        (["--until", "2026-01-12T03:15Z"], "argument --until: '2026-01-12T03:15Z' has a UTC offset"),
        (["--since", "2026-02-30"], "argument --since: '2026-02-30' is not a real date and time"),
        (
            ["--since", "2026-01-12T04:00", "--until", "2026-01-12T03:00"],
            "--since 2026-01-12T04:00:00 is later than --until 2026-01-12T03:00:00",
        ),
    ],
)
def test_unreadable_range_is_a_usage_error(
    capsys: pytest.CaptureFixture[str], args: list[str], message: str
) -> None:
    """A range that cannot be read or ends before it starts exits 2 before
    the log is read.
    """
    with pytest.raises(SystemExit) as exc_info:
        main(["/nonexistent/path/auth.log", *args])
    assert exc_info.value.code == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["--window-seconds", "0"], "argument --window-seconds: must be from 1 to 86399999999999, not 0"),
        (["--window-seconds", "-60"], "argument --window-seconds: must be from 1 to 86399999999999, not -60"),
        (
            ["--window-seconds", "86400000000000"],
            "argument --window-seconds: must be from 1 to 86399999999999, not 86400000000000",
        ),
        (["--year", "0"], "argument --year: must be from 1 to 9999, not 0"),
        (["--year", "10000"], "argument --year: must be from 1 to 9999, not 10000"),
        (["--year", "2147483648"], "argument --year: must be from 1 to 9999, not 2147483648"),
        (["--window-seconds", "1m"], "argument --window-seconds: invalid int value: '1m'"),
        (["--distributed-threshold", "0"], "argument --distributed-threshold: must be at least 1, not 0"),
        (["--distributed-threshold", "-10"], "argument --distributed-threshold: must be at least 1, not -10"),
        (["--distributed-threshold", "ten"], "argument --distributed-threshold: invalid int value: 'ten'"),
    ],
)
def test_option_out_of_range_is_a_usage_error(
    capsys: pytest.CaptureFixture[str], args: list[str], message: str
) -> None:
    """A window, a year or a number of addresses out of range exits 2
    without a report. A window of no seconds failed on the first burst and
    a negative one on the first failure, one too long for Python failed at
    once, a year that no date has read no line and reported nothing found,
    or failed past the 32 bits of a C int, and fewer than one address
    would flag every password login.
    """
    with pytest.raises(SystemExit) as exc_info:
        main([SAMPLE_LOG, *args])
    assert exc_info.value.code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err


@pytest.mark.parametrize(
    "args",
    [
        ["--window-seconds", "1"],
        ["--year", "1"],
        ["--year", "9999"],
        ["--distributed-threshold", "1"],
        ["--distributed-threshold", "1000000000000"],
    ],
)
def test_option_at_the_end_of_its_range_scans(capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    """The ends of the range of a window, a year or a number of addresses
    give a scan.
    """
    exit_code = main([SAMPLE_LOG, "--json", *args])
    assert exit_code == 1
    assert json.loads(capsys.readouterr().out)["events_parsed"] == 47


@pytest.mark.parametrize(
    "args",
    [
        ["--volume-threshold", "0"],
        ["--window-threshold", "-1"],
        ["--spray-threshold", "0"],
        ["--success-after-failures", "-1"],
    ],
)
def test_thresholds_take_any_number_as_before(capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    """A threshold of 0 or less flags what a threshold of 1, or 0 for
    logins, would flag, so it still gives a scan.
    """
    exit_code = main([SAMPLE_LOG, "--json", *args])
    assert exit_code == 1
    assert json.loads(capsys.readouterr().out)["events_parsed"] == 47


def test_longest_window_finds_bursts(capsys: pytest.CaptureFixture[str]) -> None:
    """The longest window a timedelta holds judges each address as one
    burst.
    """
    exit_code, payload = _scan_json(capsys, "--window-seconds", "86399999999999")
    assert exit_code == 1
    bursts = [finding for finding in payload["findings"] if finding["rule"] == "burst"]
    assert [(burst["source_ip"], burst["evidence"]["peak_count"]) for burst in bursts] == [
        ("192.0.2.77", 11),
        ("198.51.100.23", 6),
        ("203.0.113.44", 25),
    ]
    assert {burst["evidence"]["window_seconds"] for burst in bursts} == {86399999999999}


posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX reports these errors differently")


def _child_environment(*, unbuffered: bool = False, **extra: str) -> dict[str, str]:
    """Return the environment for authlog-watch run as a child process,
    whose standard output Python buffers as it buffers a pipe, or writes
    at once with ``unbuffered``, as PYTHONUNBUFFERED asks, with ``extra``
    added.
    """
    environment = {name: value for name, value in os.environ.items() if name != "PYTHONUNBUFFERED"}
    if unbuffered:
        environment["PYTHONUNBUFFERED"] = "1"
    return {**environment, **extra}


@posix_only
def test_folder_given_as_the_log_is_an_error(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """A folder cannot be read as a log, which exits 2 rather than 1."""
    assert main([str(tmp_path)]) == 2
    assert capsys.readouterr().err == f"authlog-watch: error: {tmp_path} is a directory, not a log file\n"


@posix_only
def test_log_that_cannot_be_opened_is_an_error(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """Any other error opening or reading the log exits 2 and names it."""
    loop = tmp_path / "auth.log"
    loop.symlink_to(loop)
    assert main([str(loop)]) == 2
    assert capsys.readouterr().err == f"authlog-watch: error: cannot read {loop}: {os.strerror(errno.ELOOP)}\n"


def _closed_stream() -> io.TextIOWrapper:
    """Return a text stream that is closed."""
    stream = io.TextIOWrapper(io.BytesIO())
    stream.close()
    return stream


@pytest.mark.parametrize("stdin", [lambda: None, _closed_stream], ids=["none", "closed"])
def test_closed_stdin_is_an_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, stdin: Callable[[], object]
) -> None:
    """Python has no stdin when it starts with that closed, and a program
    that calls main can close it.
    """
    monkeypatch.setattr(sys, "stdin", stdin())
    assert main(["-"]) == 2
    assert capsys.readouterr().err == "authlog-watch: error: cannot read standard input: it is closed\n"


@posix_only
def test_closed_stdin_of_a_run_is_an_error() -> None:
    """The same for a shell that closes stdin."""
    result = subprocess.run(
        ["sh", "-c", 'exec "$0" -m authlog_watch - <&-', sys.executable],
        capture_output=True,
        cwd=ROOT,
        env=_child_environment(),
        timeout=120,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (
        2,
        b"",
        b"authlog-watch: error: cannot read standard input: it is closed\n",
    )


class _FailingInput(io.TextIOBase):
    """A standard input whose reads fail, as on a disk that does."""

    def readlines(self, hint: int = -1) -> list[str]:
        raise OSError(errno.EIO, os.strerror(errno.EIO))


def test_stdin_that_cannot_be_read_is_an_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """An error reading stdin exits 2 and names it."""
    monkeypatch.setattr(sys, "stdin", _FailingInput())
    assert main(["-"]) == 2
    assert capsys.readouterr().err == f"authlog-watch: error: cannot read standard input: {os.strerror(errno.EIO)}\n"


# The sample log with Windows line endings, and two more lines, one with a
# byte that is not UTF-8 and one with a username in UTF-8, which the
# username spray from 203.0.113.44 shows.
_CRLF_LOG = Path(SAMPLE_LOG).read_bytes().replace(b"\n", b"\r\n") + (
    b"Jan 12 03:30:00 web sshd[4000]: Invalid user \xff from 203.0.113.9 port 4000\r\n"
    b"Jan 12 03:30:01 web sshd[4001]: Invalid user m\xc3\xbcller from 203.0.113.44 port 4001\r\n"
)


def _report_of_crlf_log(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> str:
    """Return the JSON report of ``_CRLF_LOG`` read as a file."""
    log = tmp_path / "auth.log"
    log.write_bytes(_CRLF_LOG)
    assert main([str(log), "--json", "--year", "2026"]) == 1
    report = capsys.readouterr().out
    payload = json.loads(report)
    assert (payload["lines_read"], payload["events_parsed"]) == (68, 49)
    spray = [finding for finding in payload["findings"] if finding["rule"] == "username_spray"]
    assert "müller" in spray[0]["evidence"]["usernames_sample"]
    return report


@pytest.mark.parametrize("encoding", ["utf-8", "latin-1"])
def test_stdin_is_read_as_a_file_is(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path, encoding: str
) -> None:
    """A log on stdin gives the report it gives as a file, also with Windows
    line endings and bytes that are not ASCII, whatever the locale. Python
    reads stdin in the encoding of the locale, which stopped at a byte that
    is not UTF-8 where that is UTF-8, and on POSIX it ends lines only at a
    line feed, which matched 2 of the 47 events.
    """
    from_file = _report_of_crlf_log(capsys, tmp_path)
    # Read as Python's own stdin is on POSIX, in the encoding of a locale.
    stdin = io.TextIOWrapper(io.BytesIO(_CRLF_LOG), encoding=encoding, errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stdin", stdin)
    assert main(["-", "--json", "--year", "2026"]) == 1
    assert capsys.readouterr().out == from_file


def test_stdin_of_a_run_is_read_as_a_file_is(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """The same through the stdin Python sets up, here strict UTF-8, as in
    a UTF-8 locale.
    """
    from_file = _report_of_crlf_log(capsys, tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "authlog_watch", "-", "--json", "--year", "2026"],
        input=_CRLF_LOG,
        capture_output=True,
        cwd=ROOT,
        env=_child_environment(PYTHONIOENCODING="utf-8:strict"),
        timeout=120,
        check=False,
    )
    assert (result.returncode, result.stderr) == (1, b"")
    assert result.stdout.decode("utf-8").replace(os.linesep, "\n") == from_file


def test_stdin_that_a_caller_began_to_read_is_read_as_it_is(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A program that calls main after reading part of stdin itself gets
    the rest read as it is, as before, since how a stream is decoded can no
    longer change once it has been read from.
    """
    stdin = io.TextIOWrapper(
        io.BytesIO(b"first line\n" + Path(SAMPLE_LOG).read_bytes()), encoding="utf-8", newline="\n"
    )
    assert stdin.readline() == "first line\n"
    monkeypatch.setattr(sys, "stdin", stdin)
    assert main(["-", "--json", "--year", "2026"]) == 1
    assert json.loads(capsys.readouterr().out)["events_parsed"] == 47


def test_report_in_an_encoding_without_its_characters(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A username with a character that the encoding of the locale has no
    byte for, here Latin-1 and a Cyrillic letter and the character that
    stands in for a byte that is not UTF-8, is written as an escape. The
    report stopped with a traceback.
    """
    log = tmp_path / "auth.log"
    log.write_bytes(
        Path(SAMPLE_LOG).read_bytes()
        + b"Jan 12 03:30:01 web sshd[4001]: Invalid user \xd1\x88 from 203.0.113.44 port 4001\n"
        + b"Jan 12 03:30:02 web sshd[4002]: Invalid user \xff from 203.0.113.44 port 4002\n"
    )
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="latin-1", errors="strict"))
    assert main([str(log), "--no-color", "--year", "2026"]) == 1
    sys.stdout.flush()
    assert b"  HIGH      203.0.113.44    tried 16 distinct usernames\n" in raw.getvalue()
    assert b", webmaster, \\u0448, \\ufffd\n" in raw.getvalue()


@posix_only
@pytest.mark.parametrize("unbuffered", [False, True])
def test_reader_that_stops_early_gets_no_traceback(tmp_path: Path, unbuffered: bool) -> None:
    """head reads the first line of a long report and goes. The rest of the
    report is dropped with no traceback, and the exit code still says what
    the scan found.
    """
    lines = []
    for number in range(2000):
        address = f"198.51.{number // 250}.{number % 250 + 1}"
        for guess, user in enumerate(("admin", "guest", "oracle", "test", "ubuntu")):
            lines.append(
                f"Jan 12 03:{guess:02d}:00 web sshd[{number * 10 + guess}]: Failed password for "
                f"invalid user {user} from {address} port {40000 + guess} ssh2\n"
            )
    log = tmp_path / "auth.log"
    log.write_text("".join(lines), encoding="utf-8")
    with subprocess.Popen(
        [sys.executable, "-m", "authlog_watch", "--no-color", "--year", "2026", str(log)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
        env=_child_environment(unbuffered=unbuffered),
    ) as process:
        assert process.stdout is not None and process.stderr is not None
        try:
            # The first line waits for the scan, which takes well under a
            # second.
            assert select.select([process.stdout], [], [], 120)[0], "the report did not start"
            first = process.stdout.readline()
            process.stdout.close()
            assert process.wait(timeout=120) == 1
        finally:
            if process.poll() is None:
                process.kill()
        errors = process.stderr.read()
    assert first == b"authlog-watch  scanned 10,000 lines, parsed 10,000 events\n"
    assert errors == b""


@posix_only
@pytest.mark.parametrize("unbuffered", [False, True])
def test_reader_gone_before_a_short_report_gets_no_traceback(unbuffered: bool) -> None:
    """A report short enough for Python to hold until it exits is written
    out before then, so that a reader that has gone is noticed in time.
    Python would complain as it exits, and exit 120. Unbuffered, print
    itself fails.
    """
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        result = subprocess.run(
            [sys.executable, "-m", "authlog_watch", SAMPLE_LOG],
            stdout=write_end,
            stderr=subprocess.PIPE,
            cwd=ROOT,
            env=_child_environment(unbuffered=unbuffered),
            timeout=120,
            check=False,
        )
    finally:
        os.close(write_end)
    assert (result.returncode, result.stderr) == (1, b"")


needs_dev_full = pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full, which Linux has")


@needs_dev_full
@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize(("log", "code"), [(SAMPLE_LOG, 1), (os.devnull, 2)], ids=["findings", "none"])
def test_report_on_a_full_disk_is_an_error(unbuffered: bool, log: str, code: int) -> None:
    """A report that cannot be written, here to a full disk, says so in one
    line. A scan with findings still exits 1, and one without exits 2, as
    it could not say what it found. Python wrote a traceback, or
    complained as it exited, and exited 120.
    """
    with open("/dev/full", "wb") as full:
        result = subprocess.run(
            [sys.executable, "-m", "authlog_watch", log],
            stdout=full,
            stderr=subprocess.PIPE,
            cwd=ROOT,
            env=_child_environment(unbuffered=unbuffered),
            timeout=120,
            check=False,
        )
    message = f"authlog-watch: error: cannot write the report: {os.strerror(errno.ENOSPC)}\n"
    assert (result.returncode, result.stderr.decode()) == (code, message)


@needs_dev_full
@pytest.mark.parametrize("unbuffered", [False, True])
@pytest.mark.parametrize(("log", "code"), [(SAMPLE_LOG, 1), (os.devnull, 2)], ids=["findings", "none"])
def test_report_and_its_error_on_a_full_disk_keep_the_exit_code(unbuffered: bool, log: str, code: int) -> None:
    """Where stderr is on the full disk as well, nothing can be said, and
    the exit code still tells what the scan found, where Python would make
    it 120 as it exits.
    """
    with open("/dev/full", "wb") as full:
        result = subprocess.run(
            [sys.executable, "-m", "authlog_watch", log],
            stdout=full,
            stderr=full,
            cwd=ROOT,
            env=_child_environment(unbuffered=unbuffered),
            timeout=120,
            check=False,
        )
    assert result.returncode == code


class _FullDisk(io.TextIOBase):
    """A standard output that a program calling main can set, on a disk
    that is full.
    """

    def write(self, text: str) -> int:
        raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


def test_report_that_cannot_be_written_to_a_stream_is_an_error(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same for a stream without a file descriptor, which is left as
    it is.
    """
    monkeypatch.setattr(sys, "stdout", _FullDisk())
    assert main([SAMPLE_LOG]) == 1
    assert capsys.readouterr().err == f"authlog-watch: error: cannot write the report: {os.strerror(errno.ENOSPC)}\n"


@posix_only
def test_closed_stdout_of_a_run_still_gives_the_exit_code() -> None:
    """A shell that closes stdout gets the exit code of the scan, where
    Python stopped with a traceback.
    """
    result = subprocess.run(
        ["sh", "-c", 'exec "$0" -m authlog_watch "$1" >&-', sys.executable, SAMPLE_LOG],
        stderr=subprocess.PIPE,
        cwd=ROOT,
        env=_child_environment(),
        timeout=120,
        check=False,
    )
    assert (result.returncode, result.stderr) == (1, b"")


def test_closed_stdout_still_gives_the_exit_code(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python has no stdout when it starts with that closed. Nothing is
    printed, and the exit code still says what the scan found.
    """
    monkeypatch.setattr(sys, "stdout", None)
    assert main([SAMPLE_LOG]) == 1
    assert capsys.readouterr().err == ""


def test_unexpected_error_exits_two_with_its_traceback(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A bug that stops the scan exits 2, which Python would make 1, the
    code for findings, and its traceback is written for the bug report.
    """

    def broken(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError("a detector broke")

    monkeypatch.setattr("authlog_watch.cli.run_detectors", broken)
    assert main([SAMPLE_LOG]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Traceback (most recent call last):\n")
    assert captured.err.endswith(
        "RuntimeError: a detector broke\n"
        "authlog-watch: error: unexpected RuntimeError, the scan did not finish\n"
    )


class _BrokenOutput(io.TextIOBase):
    """A standard error whose writes fail."""

    def write(self, text: str) -> int:
        raise OSError(errno.EIO, os.strerror(errno.EIO))


@pytest.mark.parametrize("stderr", [lambda: None, _BrokenOutput], ids=["closed", "failing"])
def test_unexpected_error_exits_two_where_stderr_cannot_be_written(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, stderr: Callable[[], object]
) -> None:
    """The traceback is left out where stderr is closed or fails, and does
    not go to stdout, where print sends what has no stream.
    """

    def broken(*args: object, **kwargs: object) -> list[object]:
        raise RuntimeError("a detector broke")

    monkeypatch.setattr("authlog_watch.cli.run_detectors", broken)
    monkeypatch.setattr(sys, "stderr", stderr())
    assert main([SAMPLE_LOG]) == 2
    assert capsys.readouterr().out == ""


# A run of authlog-watch with a bug in the rules.
_BROKEN_RUN = """\
import sys
from authlog_watch import cli
def broken(*args, **kwargs):
    raise RuntimeError('a detector broke')
cli.run_detectors = broken
sys.exit(cli.main(sys.argv[1:]))
"""


@needs_dev_full
@pytest.mark.parametrize("unbuffered", [False, True])
def test_unexpected_error_with_stderr_on_a_full_disk_exits_two(unbuffered: bool) -> None:
    """A bug still exits 2 where its traceback cannot be written, rather
    than 120, as Python would make it as it exits.
    """
    with open("/dev/full", "wb") as full:
        result = subprocess.run(
            [sys.executable, "-c", _BROKEN_RUN, SAMPLE_LOG],
            stdout=subprocess.PIPE,
            stderr=full,
            cwd=ROOT,
            env=_child_environment(unbuffered=unbuffered),
            timeout=120,
            check=False,
        )
    assert (result.returncode, result.stdout) == (2, b"")


def test_interrupt_is_left_to_python(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ctrl-C still stops the scan as Python stops it."""

    def interrupted(*args: object, **kwargs: object) -> list[object]:
        raise KeyboardInterrupt

    monkeypatch.setattr("authlog_watch.cli.run_detectors", interrupted)
    with pytest.raises(KeyboardInterrupt):
        main([SAMPLE_LOG])

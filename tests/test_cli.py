"""Tests for authlog_watch.cli."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from authlog_watch.cli import main

SAMPLE_LOG = str(Path(__file__).parent.parent / "samples" / "auth.log")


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
    key login.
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
    assert payload["findings"][0]["evidence"]["prior_failures"] == 5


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


def test_text_report_names_keyboard_interactive_method(capsys: pytest.CaptureFixture[str]) -> None:
    """The text report shows the method exactly as OpenSSH logged it."""
    exit_code = main(
        [KEYBOARD_INTERACTIVE_LOG, "--no-color", "--year", "2026", "--min-severity", "critical"]
    )
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "  CRITICAL  203.0.113.100   successful login as deploy after 5 failed attempts\n" in captured.out
    assert "            method=keyboard-interactive/pam  succeeded=2026-11-30T09:06:35  prior_failures=5\n" in captured.out

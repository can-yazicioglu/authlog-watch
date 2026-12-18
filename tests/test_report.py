"""Tests for authlog_watch.report."""

from __future__ import annotations

import json
from datetime import datetime

from authlog_watch.models import Finding, ScanResult, Severity
from authlog_watch.report import render_json, render_text

_SEEN = datetime(2026, 1, 12, 3, 14, 2)


def _finding(source_ip: str, severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        rule="high_volume",
        severity=severity,
        source_ip=source_ip,
        summary="11 failed attempts as root",
        evidence={"span_seconds": 7200.0},
        first_seen=_SEEN,
        last_seen=_SEEN,
    )


def _finding_lines(result: ScanResult) -> list[str]:
    """Return the summary rows of a text report, without evidence details."""
    lines = render_text(result, use_color=False).splitlines()
    return [line for line in lines if line.startswith("  ") and not line.startswith(" " * 12)]


def test_ipv4_report_keeps_fixed_ip_column() -> None:
    """IPv4 findings keep the original 15 character address column."""
    result = ScanResult(findings=[_finding("192.0.2.77")], events_parsed=11, lines_read=11)
    assert _finding_lines(result) == [
        "  MEDIUM    192.0.2.77      11 failed attempts as root",
    ]


def test_ipv6_report_widens_ip_column_for_every_row() -> None:
    """A long IPv6 address widens the column so all summaries stay aligned."""
    long_ip = "2001:db8:1234:5678:9abc:def0:1234:5678"
    result = ScanResult(
        findings=[_finding(long_ip, Severity.HIGH), _finding("192.0.2.77")],
        events_parsed=22,
        lines_read=22,
    )
    lines = _finding_lines(result)
    assert lines == [
        f"  HIGH      {long_ip} 11 failed attempts as root",
        "  MEDIUM    192.0.2.77" + " " * (len(long_ip) - len("192.0.2.77")) + " 11 failed attempts as root",
    ]
    assert len({line.index("11 failed") for line in lines}) == 1


def _header(result: ScanResult) -> str:
    return render_text(result, use_color=False).splitlines()[0]


def test_header_names_each_bound_of_the_range() -> None:
    """The header says how many events a range held and which bounds it had."""
    since, until = datetime(2026, 1, 12, 3, 15), datetime(2026, 1, 12, 4, 0)
    whole = "authlog-watch  scanned 66 lines, parsed 47 events"
    cases = [
        ({}, whole),
        ({"since": since, "events_in_range": 20}, f"{whole}, 20 since 2026-01-12T03:15:00"),
        ({"until": until, "events_in_range": 1234}, f"{whole}, 1,234 before 2026-01-12T04:00:00"),
        (
            {"since": since, "until": until, "events_in_range": 9},
            f"{whole}, 9 since 2026-01-12T03:15:00 and before 2026-01-12T04:00:00",
        ),
        ({"since": since}, f"{whole}, since 2026-01-12T03:15:00"),
    ]
    for fields, header in cases:
        result = ScanResult(events_parsed=47, lines_read=66, **fields)
        result.findings = [_finding("192.0.2.77")]
        assert _header(result) == header
        result.findings = []
        assert _header(result) == f"{header}, nothing suspicious found"


def test_one_line_event_or_finding_is_singular() -> None:
    """A count of one takes the singular, any other count the plural."""
    result = ScanResult(findings=[_finding("192.0.2.77")], events_parsed=1, lines_read=1)
    one = render_text(result, use_color=False)
    assert one.splitlines()[0] == "authlog-watch  scanned 1 line, parsed 1 event"
    assert one.splitlines()[-1] == "1 finding  (1 medium)"
    none = render_text(ScanResult(), use_color=False)
    assert none == "authlog-watch  scanned 0 lines, parsed 0 events, nothing suspicious found"


def test_entries_other_users_wrote_get_a_warning_under_the_header() -> None:
    """A warning under the header counts the journal entries left out and
    names the user ids that wrote them, up to five, with how many each
    wrote. A report with such a warning and no findings does not say that
    nothing suspicious was found.
    """
    cases = [
        ({1000: 1}, "1 sshd journal entry that uid 1000"),
        ({1000: 3}, "3 sshd journal entries that uid 1000"),
        ({65534: 14, 33: 1}, "15 sshd journal entries that uids 33 (1) and 65534 (14)"),
        ({33: 1200, 65534: 3}, "1,203 sshd journal entries that uids 33 (1,200) and 65534 (3)"),
        ({uid: 1 for uid in (5, 4, 3, 2, 1)}, "5 sshd journal entries that uids 1 (1), 2 (1), 3 (1), 4 (1) and 5 (1)"),
        (
            {uid: 2 for uid in range(1000, 1006)},
            "12 sshd journal entries that uids 1000 (2), 1001 (2), 1002 (2), 1003 (2), 1004 (2) and 1 more",
        ),
        (
            {uid: 500 for uid in range(1000, 1007)},
            "3,500 sshd journal entries that uids 1000 (500), 1001 (500), 1002 (500), 1003 (500), 1004 (500)"
            " and 2 more",
        ),
    ]
    for untrusted, what in cases:
        line = f"warning: left out {what} wrote instead of root, possibly forged"
        result = ScanResult(events_parsed=2, lines_read=3, untrusted=untrusted)
        assert render_text(result, use_color=False).splitlines() == [
            "authlog-watch  scanned 3 lines, parsed 2 events, no findings",
            line,
        ]
        result.findings = [_finding("192.0.2.77")]
        assert render_text(result, use_color=False).splitlines()[:4] == [
            "authlog-watch  scanned 3 lines, parsed 2 events",
            line,
            "",
            "  MEDIUM    192.0.2.77      11 failed attempts as root",
        ]


def test_warning_is_yellow_in_colour() -> None:
    """In colour, the word warning is yellow and the rest of its line is
    plain, with findings or without.
    """
    line = "\033[33mwarning:\033[0m left out 1 sshd journal entry that uid 1000 wrote instead of root, possibly forged"
    result = ScanResult(events_parsed=2, lines_read=3, untrusted={1000: 1})
    assert render_text(result, use_color=True).splitlines() == [
        "authlog-watch  scanned 3 lines, parsed 2 events, no findings",
        line,
    ]
    result.findings = [_finding("192.0.2.77")]
    assert render_text(result, use_color=True).splitlines()[:4] == [
        "authlog-watch  scanned 3 lines, parsed 2 events",
        line,
        "",
        "  \033[33mMEDIUM  \033[0m  192.0.2.77      11 failed attempts as root",
    ]


def test_failures_before_the_range_that_could_not_be_read_get_a_warning() -> None:
    """When the failures before the range could not be read, a warning under
    the header says that they do not count, after the warning of entries
    left out, and a report without findings does not say that nothing
    suspicious was found.
    """
    line = "warning: could not read the journal before the range, so failures before it do not count"
    result = ScanResult(events_parsed=2, lines_read=3, before_range_unread=True)
    assert render_text(result, use_color=False).splitlines() == [
        "authlog-watch  scanned 3 lines, parsed 2 events, no findings",
        line,
    ]
    result.untrusted = {1000: 1}
    result.findings = [_finding("192.0.2.77")]
    assert render_text(result, use_color=True).splitlines()[:5] == [
        "authlog-watch  scanned 3 lines, parsed 2 events",
        "\033[33mwarning:\033[0m left out 1 sshd journal entry that uid 1000 wrote instead of root, possibly forged",
        line.replace("warning:", "\033[33mwarning:\033[0m"),
        "",
        "  \033[33mMEDIUM  \033[0m  192.0.2.77      11 failed attempts as root",
    ]


def test_json_says_when_failures_before_the_range_could_not_be_read() -> None:
    """JSON output adds failures_before_range_unread, last, only when the
    failures before the range could not be read.
    """
    whole = ["findings", "events_parsed", "lines_read", "lines_unparsed", "max_severity"]
    payload = json.loads(render_json(ScanResult(before_range_unread=True, untrusted={33: 1})))
    assert list(payload) == [*whole, "entries_untrusted", "untrusted_writers", "failures_before_range_unread"]
    assert payload["failures_before_range_unread"] is True
    assert "failures_before_range_unread" not in json.loads(render_json(ScanResult(untrusted={33: 1})))


def test_json_counts_entries_other_users_wrote_only_when_there_are_any() -> None:
    """JSON output adds how many entries were left out and how many each
    user id wrote, in ascending order of user id, and keeps its keys when
    none were left out.
    """
    whole = ["findings", "events_parsed", "lines_read", "lines_unparsed", "max_severity"]
    assert list(json.loads(render_json(ScanResult()))) == whole
    payload = json.loads(render_json(ScanResult(untrusted={65534: 14, 33: 1})))
    assert list(payload) == [*whole, "entries_untrusted", "untrusted_writers"]
    assert payload["entries_untrusted"] == 15
    assert payload["untrusted_writers"] == [{"uid": 33, "entries": 1}, {"uid": 65534, "entries": 14}]


def _distributed_finding(sources: list[str], distinct: int) -> Finding:
    return Finding(
        rule="success_after_distributed_failures",
        severity=Severity.CRITICAL,
        source_ip="203.0.113.40",
        summary=f"successful login as deploy after {distinct * 2} failed attempts from {distinct} addresses",
        evidence={
            "account": "deploy",
            "prior_failures": distinct * 2,
            "succeeded_at": "2026-01-12T03:20:00",
            "method": "keyboard-interactive/pam",
            "distinct_sources": distinct,
            "sources_sample": sources,
        },
        first_seen=_SEEN,
        last_seen=datetime(2026, 1, 12, 3, 20),
    )


def test_distributed_login_names_the_addresses_that_failed() -> None:
    """A login after failures from many addresses shows its method and time
    and the addresses that failed on the account, with how many more there
    were than the evidence names.
    """
    sample = [f"192.0.2.{host}" for host in range(1, 11)]
    result = ScanResult(findings=[_distributed_finding(sample, 12)], events_parsed=40, lines_read=90)
    assert render_text(result, use_color=False).splitlines()[2:5] == [
        "  CRITICAL  203.0.113.40    successful login as deploy after 24 failed attempts from 12 addresses",
        "            method=keyboard-interactive/pam  succeeded=2026-01-12T03:20:00  failed_from="
        + ", ".join(sample)
        + " (+2 more)",
        "",
    ]
    result.findings = [_distributed_finding(sample[:3], 3)]
    assert render_text(result, use_color=False).splitlines()[3] == (
        "            method=keyboard-interactive/pam  succeeded=2026-01-12T03:20:00  "
        "failed_from=192.0.2.1, 192.0.2.2, 192.0.2.3"
    )
    # A threshold of 0, which only the Python API takes, flags a login that
    # no address failed before.
    result.findings = [_distributed_finding([], 0)]
    assert render_text(result, use_color=False).splitlines()[3] == (
        "            method=keyboard-interactive/pam  succeeded=2026-01-12T03:20:00"
    )


def test_json_keeps_the_evidence_of_a_distributed_login() -> None:
    """JSON output gives the evidence of the rule as it is, with the
    addresses as a list.
    """
    finding = _distributed_finding(["192.0.2.1", "192.0.2.2"], 2)
    [payload] = json.loads(render_json(ScanResult(findings=[finding])))["findings"]
    assert payload["rule"] == "success_after_distributed_failures"
    assert payload["severity"] == "Critical"
    assert payload["evidence"] == finding.evidence

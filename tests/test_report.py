"""Tests for authlog_watch.report."""

from __future__ import annotations

from datetime import datetime

from authlog_watch.models import Finding, ScanResult, Severity
from authlog_watch.report import render_text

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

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

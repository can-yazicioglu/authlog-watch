"""Render a :class:`~authlog_watch.models.ScanResult` as text or JSON."""

from __future__ import annotations

import json

from authlog_watch.models import Finding, ScanResult, Severity

_RESET = "\033[0m"
_COLOR_BY_SEVERITY = {
    Severity.CRITICAL: "\033[31m",  # red
    Severity.HIGH: "\033[31m",  # red
    Severity.MEDIUM: "\033[33m",  # yellow
    Severity.LOW: "\033[34m",  # blue
}
_WARNING_COLOR = "\033[33m"  # yellow

_SEVERITY_LABEL_WIDTH = 8
_IP_COLUMN_WIDTH = 15
_DETAIL_INDENT = " " * 12

# How many of the user ids that wrote journal entries under the name of sshd
# the text report names before it only counts the rest.
_UID_SAMPLE_SIZE = 5


def _format_span(seconds: float) -> str:
    """Format a duration in seconds as ``HH:MM:SS``."""
    total = int(seconds)
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"

def _evidence_line(finding: Finding) -> str | None:
    """Build the one-line evidence detail shown under a finding's summary.

    Formatting is chosen per rule so the most relevant fields for that rule
    read naturally; unrecognised rules fall back to a plain key=value dump.
    """
    evidence = finding.evidence
    if finding.rule == "success_after_failures":
        line = (
            f"method={evidence['method']}  "
            f"succeeded={evidence['succeeded_at']}  "
            f"prior_failures={evidence['prior_failures']}"
        )
        # How many of the failures came before a --since time.
        if "failures_before_range" in evidence:
            line += f"  before_range={evidence['failures_before_range']}"
        return line
    if finding.rule == "success_after_distributed_failures":
        line = f"method={evidence['method']}  succeeded={evidence['succeeded_at']}"
        # A threshold of 0 through the Python API flags a login that no
        # address failed before.
        sample = evidence["sources_sample"]
        if sample:
            line += f"  failed_from={', '.join(sample)}"
            extra = evidence["distinct_sources"] - len(sample)
            if extra > 0:
                line += f" (+{extra} more)"
        return line
    if finding.rule == "username_spray":
        sample = evidence["usernames_sample"]
        extra = evidence["distinct_usernames"] - len(sample)
        tried = ", ".join(sample)
        if extra > 0:
            tried += f" (+{extra} more)"
        return f"tried={tried}"
    if finding.rule == "high_volume":
        return f"span={_format_span(evidence['span_seconds'])}"
    if finding.rule == "burst":
        return (
            f"peak={evidence['peak_count']} attempts in {evidence['window_seconds']}s "
            f"({evidence['attempts_per_minute']}/min)"
        )
    return "  ".join(f"{key}={value}" for key, value in evidence.items())


def _count(number: int, noun: str) -> str:
    """Return a number with its noun, such as "1 event" or "1,234 events"."""
    return f"{number:,} {noun}" if number == 1 else f"{number:,} {noun}s"


def _range_clause(result: ScanResult) -> str:
    """Describe the time range a scan was limited to, for the report header.

    For example ", 20 since 2026-01-12T03:15:00 and before
    2026-01-12T04:00:00". Empty for a scan of the whole log.
    """
    if not result.has_range:
        return ""
    bounds = []
    if result.since is not None:
        bounds.append(f"since {result.since.isoformat()}")
    if result.until is not None:
        bounds.append(f"before {result.until.isoformat()}")
    count = "" if result.events_in_range is None else f"{result.events_in_range:,} "
    return f", {count}{' and '.join(bounds)}"


def _untrusted_warning(result: ScanResult, use_color: bool) -> str | None:
    """Warn of the journal entries that were left out because users other
    than root wrote them under the name of sshd, and say which user ids
    wrote how many.

    For example "warning: left out 3 sshd journal entries that uid 1000
    wrote instead of root, possibly forged", with "warning:" in yellow when
    ``use_color`` is set. ``None`` when no entry was left out.
    """
    if not result.untrusted:
        return None
    total = sum(result.untrusted.values())
    entries = "1 sshd journal entry" if total == 1 else f"{total:,} sshd journal entries"
    if len(result.untrusted) == 1:
        writers = f"uid {next(iter(result.untrusted))}"
    else:
        counted = [f"{uid} ({count:,})" for uid, count in sorted(result.untrusted.items())]
        if len(counted) > _UID_SAMPLE_SIZE:
            counted[_UID_SAMPLE_SIZE:] = [f"{len(counted) - _UID_SAMPLE_SIZE} more"]
        writers = f"uids {', '.join(counted[:-1])} and {counted[-1]}"
    label = f"{_WARNING_COLOR}warning:{_RESET}" if use_color else "warning:"
    return f"{label} left out {entries} that {writers} wrote instead of root, possibly forged"


def _unread_warning(result: ScanResult, use_color: bool) -> str | None:
    """Warn that the failures before a ``--since`` time could not be read,
    so that they did not count towards the logins inside the range.

    ``None`` when they were read, or were not needed.
    """
    if not result.before_range_unread:
        return None
    label = f"{_WARNING_COLOR}warning:{_RESET}" if use_color else "warning:"
    return f"{label} could not read the journal before the range, so failures before it do not count"


def render_text(result: ScanResult, use_color: bool) -> str:
    """Render a scan result as aligned, human-readable terminal output.

    Warnings under the header say how many journal entries were left out
    because users other than root wrote them under the name of sshd, and
    whether the failures before the range could not be read. A scan with
    such a warning and no findings does not say that nothing suspicious was
    found.
    """
    header = (
        f"authlog-watch  scanned {_count(result.lines_read, 'line')}, "
        f"parsed {_count(result.events_parsed, 'event')}{_range_clause(result)}"
    )
    warnings = [
        warning
        for warning in (_untrusted_warning(result, use_color), _unread_warning(result, use_color))
        if warning is not None
    ]
    if not result.findings:
        if not warnings:
            return f"{header}, nothing suspicious found"
        return "\n".join([f"{header}, no findings", *warnings])

    lines: list[str] = [header, *warnings]
    lines.append("")

    # IPv4 addresses fit the fixed column. A longer IPv6 address widens it for
    # every row, so the summaries stay aligned.
    ip_width = max([_IP_COLUMN_WIDTH, *(len(finding.source_ip) for finding in result.findings)])

    for finding in result.findings:
        label = finding.severity.name
        padded_label = label.ljust(_SEVERITY_LABEL_WIDTH)
        if use_color:
            color = _COLOR_BY_SEVERITY.get(finding.severity, "")
            padded_label = f"{color}{padded_label}{_RESET}" if color else padded_label
        ip_column = finding.source_ip.ljust(ip_width)
        lines.append(f"  {padded_label}  {ip_column} {finding.summary}")
        detail = _evidence_line(finding)
        if detail:
            lines.append(f"{_DETAIL_INDENT}{detail}")
        lines.append("")

    counts: dict[Severity, int] = {}
    for finding in result.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: -int(item[0]))
    counts_text = ", ".join(f"{count} {severity.name.lower()}" for severity, count in ordered)
    lines.append(f"{_count(len(result.findings), 'finding')}  ({counts_text})")

    return "\n".join(lines)


def render_json(result: ScanResult) -> str:
    """Render a scan result as indented JSON. Never contains ANSI codes."""
    return json.dumps(result.to_dict(), indent=2)

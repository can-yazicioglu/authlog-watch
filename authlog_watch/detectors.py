"""Brute force detection rules that turn parsed events into findings.

Each detector is a pure function of ``(events, config)``, and one that also
takes an ``earlier`` parameter, as the login rule does, is given the events
before the range too. None of them touch the network or mutate shared
state, so they can be run in any order and tested in isolation from the
parser.
"""

from __future__ import annotations

import inspect
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Iterable

from authlog_watch.models import EventType, Finding, LogEvent, Severity


@dataclass(frozen=True)
class DetectorConfig:
    """Tunable thresholds shared by all detectors."""

    volume_threshold: int = 10
    window_seconds: int = 60
    window_threshold: int = 5
    spray_threshold: int = 5
    success_after_failures: int = 3


def _failures_by_ip(events: list[LogEvent]) -> dict[str, list[LogEvent]]:
    """Group failed-authentication events by source IP, each list time-sorted.

    A line that repeats an attempt another line counts is left out, so each
    failed attempt counts once. The rules count :attr:`LogEvent.failed_attempts`
    of each event, which is more than one for a line rsyslog wrote in place
    of several.
    """
    grouped: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.failed_attempts:
            grouped[event.source_ip].append(event)
    for failures in grouped.values():
        failures.sort(key=lambda event: event.timestamp)
    return grouped


def detect_high_volume(events: list[LogEvent], config: DetectorConfig) -> list[Finding]:
    """Flag an IP with at least ``volume_threshold`` total failed attempts.

    Severity is HIGH when the failure count exceeds three times the
    threshold, MEDIUM otherwise.
    """
    findings: list[Finding] = []
    for ip, failures in _failures_by_ip(events).items():
        count = sum(event.failed_attempts for event in failures)
        if count < config.volume_threshold:
            continue

        usernames = sorted({event.username for event in failures})
        first_seen = failures[0].timestamp
        last_seen = failures[-1].timestamp
        span_seconds = (last_seen - first_seen).total_seconds()

        severity = Severity.HIGH if count > config.volume_threshold * 3 else Severity.MEDIUM
        if len(usernames) == 1:
            summary = f"{count} failed attempts as {usernames[0]}"
        else:
            summary = f"{count} failed attempts across {len(usernames)} usernames"

        findings.append(
            Finding(
                rule="high_volume",
                severity=severity,
                source_ip=ip,
                summary=summary,
                evidence={
                    "failure_count": count,
                    "distinct_usernames": len(usernames),
                    "usernames_sample": usernames[:10],
                    "span_seconds": span_seconds,
                },
                first_seen=first_seen,
                last_seen=last_seen,
            )
        )
    return findings


def detect_burst(events: list[LogEvent], config: DetectorConfig) -> list[Finding]:
    """Flag an IP with ``window_threshold`` failures inside any sliding window.

    Uses a real sliding window over the sorted failure timestamps rather
    than fixed-size buckets, so a burst that straddles a bucket boundary is
    still caught.
    """
    findings: list[Finding] = []
    window = timedelta(seconds=config.window_seconds)

    for ip, failures in _failures_by_ip(events).items():
        timestamps = [event.timestamp for event in failures]
        attempts = [event.failed_attempts for event in failures]
        peak_count = 0
        peak_start: datetime | None = None
        peak_end: datetime | None = None

        left = 0
        count = 0
        for right, right_ts in enumerate(timestamps):
            count += attempts[right]
            while right_ts - timestamps[left] > window:
                count -= attempts[left]
                left += 1
            if count > peak_count:
                peak_count = count
                peak_start = timestamps[left]
                peak_end = right_ts

        if peak_count < config.window_threshold or peak_start is None or peak_end is None:
            continue

        attempts_per_minute = round(peak_count / (config.window_seconds / 60), 1)
        findings.append(
            Finding(
                rule="burst",
                severity=Severity.MEDIUM,
                source_ip=ip,
                summary=(
                    f"{peak_count} failed attempts within a {config.window_seconds}s window"
                ),
                evidence={
                    "peak_count": peak_count,
                    "window_start": peak_start.isoformat(),
                    "window_end": peak_end.isoformat(),
                    "window_seconds": config.window_seconds,
                    "attempts_per_minute": attempts_per_minute,
                },
                first_seen=timestamps[0],
                last_seen=timestamps[-1],
            )
        )
    return findings


def detect_username_spray(events: list[LogEvent], config: DetectorConfig) -> list[Finding]:
    """Flag an IP that tried at least ``spray_threshold`` distinct usernames.

    This is the strongest signal in the tool: a legitimate user mistyping a
    password only ever tries one account, so username spread all but rules
    out an innocent explanation.
    """
    findings: list[Finding] = []
    for ip, failures in _failures_by_ip(events).items():
        usernames = sorted({event.username for event in failures})
        if len(usernames) < config.spray_threshold:
            continue

        first_seen = failures[0].timestamp
        last_seen = failures[-1].timestamp
        findings.append(
            Finding(
                rule="username_spray",
                severity=Severity.HIGH,
                source_ip=ip,
                summary=f"tried {len(usernames)} distinct usernames",
                evidence={
                    "distinct_usernames": len(usernames),
                    "usernames_sample": usernames[:20],
                },
                first_seen=first_seen,
                last_seen=last_seen,
            )
        )
    return findings


# The method to report for a success that does not name its own, such as an
# event built by hand rather than parsed from a log line.
_METHOD_BY_EVENT_TYPE = {
    EventType.ACCEPTED_PASSWORD: "password",
    EventType.ACCEPTED_PUBLICKEY: "publickey",
    EventType.ACCEPTED_KEYBOARD_INTERACTIVE: "keyboard-interactive",
}


def detect_success_after_failures(
    events: list[LogEvent],
    config: DetectorConfig,
    earlier: Iterable[LogEvent] | None = None,
) -> list[Finding]:
    """Flag a successful login preceded by a run of failures from the same IP.

    This is the highest-value finding the tool produces: it means the brute
    force may have worked. Only failures strictly before the success, in
    time order, count towards the threshold, each failed attempt once. A
    success ends the run of failures before it, whether it is flagged or
    not. The finding is first seen at the first failed attempt of the run.

    ``earlier`` holds events from before ``events``, such as those before a
    ``--since`` time. Their failures count towards a success in ``events``
    and their successes end a run, just as in a scan of both lists, but a
    success among them is not flagged. An attack that started before the
    events judged is then reported in full, by the scan that holds its
    login. When some of the failures came from ``earlier``, the evidence
    says how many as ``failures_before_range``. ``None`` stands for no
    earlier events.
    """
    findings: list[Finding] = []
    # Each event with whether it is judged, that is, whether its success is
    # reported.
    by_ip: dict[str, list[tuple[LogEvent, bool]]] = defaultdict(list)
    logins: set[str] = set()
    for event in events:
        by_ip[event.source_ip].append((event, True))
        if event.is_success:
            logins.add(event.source_ip)
    # Only an address that logs in among the events judged can be reported,
    # so the earlier events of the others are not collected. A scan of the
    # last hour of a long log then sorts little more than that hour.
    for event in () if earlier is None else earlier:
        if event.source_ip in logins:
            by_ip[event.source_ip].append((event, False))

    for ip, ip_events in by_ip.items():
        if ip not in logins:
            continue
        # Earlier events go first where timestamps are equal, and events
        # from the same list keep their order.
        ip_events.sort(key=lambda item: (item[0].timestamp, item[1]))
        failures_so_far = 0
        failures_before = 0
        run_start: datetime | None = None
        for event, judged in ip_events:
            if event.is_failure:
                # A line that repeats an attempt counted on another line,
                # with no attempt of its own, does not start the run.
                if run_start is None and event.failed_attempts:
                    run_start = event.timestamp
                failures_so_far += event.failed_attempts
                if not judged:
                    failures_before += event.failed_attempts
                continue
            if (
                judged
                and event.is_success
                and failures_so_far >= config.success_after_failures
            ):
                evidence = {
                    "account": event.username,
                    "prior_failures": failures_so_far,
                    "succeeded_at": event.timestamp.isoformat(),
                    "method": event.method
                    or _METHOD_BY_EVENT_TYPE.get(event.event_type, "unknown"),
                }
                if failures_before:
                    evidence["failures_before_range"] = failures_before
                findings.append(
                    Finding(
                        rule="success_after_failures",
                        severity=Severity.CRITICAL,
                        source_ip=ip,
                        summary=(
                            f"successful login as {event.username} after "
                            f"{failures_so_far} failed attempts"
                        ),
                        evidence=evidence,
                        first_seen=event.timestamp if run_start is None else run_start,
                        last_seen=event.timestamp,
                    )
                )
            # A success (of any prior-failure count) resets the run, matching
            # how a fresh attempt sequence starts after any login outcome.
            failures_so_far = 0
            failures_before = 0
            run_start = None
    return findings


ALL_DETECTORS: list[Callable[[list[LogEvent], DetectorConfig], list[Finding]]] = [
    detect_high_volume,
    detect_burst,
    detect_username_spray,
    detect_success_after_failures,
]


def _takes_earlier(detector: Callable[..., list[Finding]]) -> bool:
    """Return whether a detector has a parameter named ``earlier`` that can
    be passed by name.

    A wrapper made with :func:`functools.wraps` is judged by its own
    parameters, not by those of the function it wraps, which it may not
    pass on.
    """
    try:
        parameter = inspect.signature(detector, follow_wrapped=False).parameters.get("earlier")
    except (TypeError, ValueError):
        return False
    return parameter is not None and parameter.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def run_detectors(
    events: list[LogEvent],
    config: DetectorConfig,
    earlier: Iterable[LogEvent] | None = None,
) -> list[Finding]:
    """Run every detector and return findings sorted by severity, then IP.

    ``earlier`` holds events from before ``events``, such as those before a
    ``--since`` time. It is passed as ``earlier`` to each detector in
    :data:`ALL_DETECTORS` that has a parameter of that name, which can be
    passed by name. Of the rules here only
    :func:`detect_success_after_failures` has one, for the failures before
    a login. The others judge ``events`` alone.
    """
    # A list, so that it can be read by more than one detector.
    earlier_events = [] if earlier is None else list(earlier)
    findings: list[Finding] = []
    for detector in ALL_DETECTORS:
        if _takes_earlier(detector):
            reader: Callable[..., list[Finding]] = detector
            findings.extend(reader(events, config, earlier=earlier_events))
        else:
            findings.extend(detector(events, config))
    findings.sort(key=lambda finding: (-int(finding.severity), finding.source_ip))
    return findings

"""Tests for authlog_watch.detectors.

Event lists are built directly here rather than parsed from text, so these
tests exercise detector logic independently of the parser.
"""

from __future__ import annotations

import dataclasses
import functools
from datetime import datetime, timedelta
from typing import Any, Iterable

import pytest

from authlog_watch import detectors
from authlog_watch.detectors import (
    DetectorConfig,
    detect_burst,
    detect_high_volume,
    detect_success_after_failures,
    detect_username_spray,
    run_detectors,
)
from authlog_watch.models import EventType, LogEvent, Severity

BASE_TIME = datetime(2026, 1, 12, 3, 0, 0)


def make_event(
    offset_seconds: float,
    event_type: EventType,
    username: str = "root",
    source_ip: str = "203.0.113.44",
    port: int = 51234,
    method: str | None = None,
) -> LogEvent:
    """Build a LogEvent offset by some number of seconds from BASE_TIME."""
    return LogEvent(
        timestamp=BASE_TIME + timedelta(seconds=offset_seconds),
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        port=port,
        raw_line="<test>",
        method=method,
    )


def failure(offset_seconds: float, username: str = "root", source_ip: str = "203.0.113.44") -> LogEvent:
    """Shorthand for a FAILED_PASSWORD event."""
    return make_event(offset_seconds, EventType.FAILED_PASSWORD, username=username, source_ip=source_ip)


def success(
    offset_seconds: float,
    username: str = "root",
    source_ip: str = "203.0.113.44",
    event_type: EventType = EventType.ACCEPTED_PASSWORD,
) -> LogEvent:
    """Shorthand for a successful authentication event."""
    return make_event(offset_seconds, event_type, username=username, source_ip=source_ip)


# --- detect_high_volume -----------------------------------------------------


def test_high_volume_fires_at_threshold() -> None:
    """An IP with exactly volume_threshold failures fires (MEDIUM)."""
    config = DetectorConfig(volume_threshold=10)
    events = [failure(i * 10, username="root") for i in range(10)]
    findings = detect_high_volume(events, config)
    assert len(findings) == 1
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].source_ip == "203.0.113.44"
    assert findings[0].evidence["failure_count"] == 10


def test_high_volume_does_not_fire_one_below_threshold() -> None:
    """An IP with volume_threshold - 1 failures must not fire."""
    config = DetectorConfig(volume_threshold=10)
    events = [failure(i * 10, username="root") for i in range(9)]
    findings = detect_high_volume(events, config)
    assert findings == []


def test_high_volume_escalates_to_high_over_three_times_threshold() -> None:
    """More than 3x the threshold escalates severity to HIGH."""
    config = DetectorConfig(volume_threshold=10)
    events = [failure(i * 5, username=f"user{i}") for i in range(31)]
    findings = detect_high_volume(events, config)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH


def test_high_volume_empty_events() -> None:
    """An empty event list produces no findings."""
    assert detect_high_volume([], DetectorConfig()) == []


# --- detect_burst ------------------------------------------------------------


def test_burst_fires_within_sliding_window() -> None:
    """window_threshold failures inside window_seconds fires, even when the
    burst straddles what would be a fixed-bucket boundary.
    """
    config = DetectorConfig(window_seconds=60, window_threshold=5)
    # Five failures within a 50-second span, starting mid-way through a
    # hypothetical fixed 60s bucket, so only a true sliding window catches it.
    events = [failure(45 + i * 10) for i in range(5)]
    findings = detect_burst(events, config)
    assert len(findings) == 1
    assert findings[0].evidence["peak_count"] == 5


def test_burst_does_not_fire_one_below_threshold() -> None:
    """window_threshold - 1 failures inside the window must not fire."""
    config = DetectorConfig(window_seconds=60, window_threshold=5)
    events = [failure(i * 10) for i in range(4)]
    findings = detect_burst(events, config)
    assert findings == []


def test_burst_does_not_fire_when_spread_out() -> None:
    """Failures spread far beyond the window never accumulate a peak."""
    config = DetectorConfig(window_seconds=60, window_threshold=5)
    events = [failure(i * 3600) for i in range(11)]  # one per hour
    findings = detect_burst(events, config)
    assert findings == []


def test_burst_empty_events() -> None:
    """An empty event list produces no findings."""
    assert detect_burst([], DetectorConfig()) == []


# --- detect_username_spray ---------------------------------------------------


def test_username_spray_fires_at_threshold() -> None:
    """An IP trying exactly spray_threshold distinct usernames fires."""
    config = DetectorConfig(spray_threshold=5)
    events = [failure(i * 5, username=f"user{i}") for i in range(5)]
    findings = detect_username_spray(events, config)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].evidence["distinct_usernames"] == 5


def test_username_spray_does_not_fire_one_below_threshold() -> None:
    """spray_threshold - 1 distinct usernames must not fire."""
    config = DetectorConfig(spray_threshold=5)
    events = [failure(i * 5, username=f"user{i}") for i in range(4)]
    findings = detect_username_spray(events, config)
    assert findings == []


def test_username_spray_ignores_repeated_single_username() -> None:
    """Many failures against a single account is not a spray."""
    config = DetectorConfig(spray_threshold=5)
    events = [failure(i * 5, username="root") for i in range(20)]
    findings = detect_username_spray(events, config)
    assert findings == []


def test_username_spray_empty_events() -> None:
    """An empty event list produces no findings."""
    assert detect_username_spray([], DetectorConfig()) == []


# --- detect_success_after_failures -------------------------------------------


def test_success_after_failures_fires() -> None:
    """A success preceded by at least success_after_failures failures fires
    CRITICAL.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [failure(i * 10, username="deploy") for i in range(4)]
    events.append(success(50, username="deploy"))
    findings = detect_success_after_failures(events, config)
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].evidence["account"] == "deploy"
    assert findings[0].evidence["prior_failures"] == 4
    assert findings[0].evidence["method"] == "password"


def test_success_after_failures_does_not_fire_below_threshold() -> None:
    """A success preceded by success_after_failures - 1 failures must not fire."""
    config = DetectorConfig(success_after_failures=3)
    events = [failure(i * 10, username="deploy") for i in range(2)]
    events.append(success(50, username="deploy"))
    findings = detect_success_after_failures(events, config)
    assert findings == []


def test_success_with_zero_preceding_failures_does_not_fire() -> None:
    """A clean success with no prior failures must not fire."""
    config = DetectorConfig(success_after_failures=3)
    events = [success(0, username="can", source_ip="192.168.1.30")]
    findings = detect_success_after_failures(events, config)
    assert findings == []


def test_legitimate_mistype_then_success_does_not_fire() -> None:
    """One mistyped password followed by success is normal user behaviour,
    not a brute force finding.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [
        failure(0, username="can", source_ip="192.168.1.30"),
        success(5, username="can", source_ip="192.168.1.30"),
    ]
    findings = detect_success_after_failures(events, config)
    assert findings == []


def test_success_after_failures_publickey_method() -> None:
    """The evidence records publickey as the method when that's how the
    success happened.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [failure(i * 10, username="root") for i in range(5)]
    events.append(success(60, username="root", event_type=EventType.ACCEPTED_PUBLICKEY))
    findings = detect_success_after_failures(events, config)
    assert len(findings) == 1
    assert findings[0].evidence["method"] == "publickey"


def test_keyboard_interactive_brute_force_login_fires() -> None:
    """Failed keyboard-interactive attempts count as failures, and a
    keyboard-interactive login after them fires with the method as logged.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [
        make_event(
            i * 10,
            EventType.FAILED_KEYBOARD_INTERACTIVE,
            username="deploy",
            method="keyboard-interactive/pam",
        )
        for i in range(3)
    ]
    events.append(
        make_event(
            40,
            EventType.ACCEPTED_KEYBOARD_INTERACTIVE,
            username="deploy",
            method="keyboard-interactive/pam",
        )
    )
    findings = detect_success_after_failures(events, config)
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].evidence["prior_failures"] == 3
    assert findings[0].evidence["method"] == "keyboard-interactive/pam"


def test_keyboard_interactive_failures_feed_the_volume_rules() -> None:
    """Failed keyboard-interactive attempts count towards high volume, burst
    and username spray just like failed passwords.
    """
    config = DetectorConfig(volume_threshold=10, window_threshold=5, spray_threshold=5)
    events = [
        make_event(i * 5, EventType.FAILED_KEYBOARD_INTERACTIVE, username=f"user{i}")
        for i in range(10)
    ]
    assert len(detect_high_volume(events, config)) == 1
    assert len(detect_burst(events, config)) == 1
    assert len(detect_username_spray(events, config)) == 1


def test_login_through_another_method_fires_and_names_it() -> None:
    """A login through any method counts as a success. The evidence names
    the method the event carries, or the method its type implies.
    """
    config = DetectorConfig(success_after_failures=3)
    cases = [
        (EventType.ACCEPTED_OTHER, "none", "none"),
        (EventType.ACCEPTED_OTHER, None, "unknown"),
        (EventType.ACCEPTED_KEYBOARD_INTERACTIVE, None, "keyboard-interactive"),
    ]
    for event_type, method, reported in cases:
        events = [failure(i * 10, username="kiosk") for i in range(3)]
        events.append(make_event(40, event_type, username="kiosk", method=method))
        findings = detect_success_after_failures(events, config)
        assert len(findings) == 1, event_type
        assert findings[0].evidence["method"] == reported


def test_keyboard_interactive_login_resets_the_failure_run() -> None:
    """A keyboard-interactive login ends a run of failures, so two short
    runs on either side of it do not add up to a finding.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [
        failure(0, username="can", source_ip="192.168.1.30"),
        failure(10, username="can", source_ip="192.168.1.30"),
        make_event(20, EventType.ACCEPTED_KEYBOARD_INTERACTIVE, username="can", source_ip="192.168.1.30"),
        failure(30, username="can", source_ip="192.168.1.30"),
        failure(40, username="can", source_ip="192.168.1.30"),
        success(50, username="can", source_ip="192.168.1.30"),
    ]
    assert detect_success_after_failures(events, config) == []


def test_failures_among_earlier_events_count_towards_a_login() -> None:
    """Failures among the earlier events, such as those before a --since
    time, count towards a login among the judged events, and the evidence
    says how many came from there. The finding is first seen at the first
    of them.
    """
    config = DetectorConfig(success_after_failures=3)
    earlier = [failure(0, username="deploy"), failure(10, username="deploy")]
    events = [failure(20, username="deploy"), success(30, username="deploy")]
    [finding] = detect_success_after_failures(events, config, earlier)
    assert finding.evidence["prior_failures"] == 3
    assert finding.evidence["failures_before_range"] == 2
    assert (finding.first_seen, finding.last_seen) == (BASE_TIME, BASE_TIME + timedelta(seconds=30))
    # The judged events alone hold too few failures.
    assert detect_success_after_failures(events, config) == []


def test_a_login_among_earlier_events_ends_the_run_but_is_not_reported() -> None:
    """A login among the earlier events belongs to another range, so it is
    not reported, but it ends the run of failures before it all the same.
    """
    config = DetectorConfig(success_after_failures=3)
    earlier = [failure(i) for i in range(4)] + [success(10), failure(20)]
    events = [failure(30), success(40)]
    assert detect_success_after_failures(events, config, earlier) == []
    # Without that login, every earlier failure counts.
    [finding] = detect_success_after_failures(events, config, earlier[:4] + earlier[5:])
    assert finding.evidence["prior_failures"] == 6
    assert finding.evidence["failures_before_range"] == 5
    assert finding.first_seen == BASE_TIME
    # With one more failure after it, the run after that login is long
    # enough, and only its failures count, from its first one.
    [finding] = detect_success_after_failures(events, config, [*earlier, failure(25)])
    assert finding.evidence["prior_failures"] == 3
    assert finding.evidence["failures_before_range"] == 2
    assert finding.first_seen == BASE_TIME + timedelta(seconds=20)


def test_failures_before_the_range_are_named_only_when_there_are_some() -> None:
    """A run of failures that lies wholly among the judged events keeps the
    evidence keys it always had, whatever the earlier events hold.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [failure(i * 10) for i in range(3)] + [success(40)]
    earlier_lists: list[list[LogEvent]] = [[], [success(-10)], [failure(-20, source_ip="192.0.2.1")]]
    for earlier in earlier_lists:
        [finding] = detect_success_after_failures(events, config, earlier)
        assert list(finding.evidence) == ["account", "prior_failures", "succeeded_at", "method"]
        assert finding.first_seen == BASE_TIME


def test_a_login_is_first_seen_at_the_first_failure_of_its_run() -> None:
    """An earlier login from the same address, and what came before it, do
    not move the finding back. It starts at the failure that began the run.
    """
    config = DetectorConfig(success_after_failures=3)
    events = [failure(0), success(5)] + [failure(10 + i) for i in range(3)] + [success(20)]
    [finding] = detect_success_after_failures(events, config)
    assert (finding.first_seen, finding.last_seen) == (
        BASE_TIME + timedelta(seconds=10),
        BASE_TIME + timedelta(seconds=20),
    )
    # With no failure at all to start a run, it is first seen at the login.
    [finding] = detect_success_after_failures([success(5)], DetectorConfig(success_after_failures=0))
    assert finding.first_seen == finding.last_seen == BASE_TIME + timedelta(seconds=5)
    # A closed connection line that repeats a guess made before the earlier
    # login has no attempt of its own, so it does not start the run either.
    late_close = repeat(7, EventType.CONNECTION_CLOSED_PREAUTH)
    [finding] = detect_success_after_failures([*events[:2], late_close, *events[2:]], config)
    assert finding.evidence["prior_failures"] == 3
    assert finding.first_seen == BASE_TIME + timedelta(seconds=10)


def test_earlier_events_go_first_where_timestamps_are_equal() -> None:
    """Earlier events come from before the events judged, so where the two
    share a timestamp, the earlier event is taken first. Here an earlier
    login at the time of the first judged failure ends the run before that
    failure, not after it.
    """
    config = DetectorConfig(success_after_failures=3)
    earlier = [failure(0), failure(1), success(5)]
    events = [failure(5), failure(6), failure(7), success(8)]
    [finding] = detect_success_after_failures(events, config, earlier)
    assert finding.evidence["prior_failures"] == 3
    assert "failures_before_range" not in finding.evidence
    assert finding.first_seen == BASE_TIME + timedelta(seconds=5)


def test_success_after_failures_empty_events() -> None:
    """An empty event list produces no findings."""
    assert detect_success_after_failures([], DetectorConfig()) == []


# --- lines that repeat an attempt ---------------------------------------------


def repeat(
    offset_seconds: float,
    event_type: EventType,
    username: str = "root",
    source_ip: str = "203.0.113.44",
) -> LogEvent:
    """Shorthand for a line that repeats an attempt another line counts, as
    parse_lines marks an "Invalid user" or closed connection line.
    """
    return dataclasses.replace(
        make_event(offset_seconds, event_type, username=username, source_ip=source_ip),
        repeats_attempt=True,
    )


def test_lines_that_repeat_an_attempt_do_not_add_to_the_count() -> None:
    """Five guesses at accounts that do not exist, each logged on an "Invalid
    user" line and a failed password, are five failures for the volume and
    burst rules and five usernames for the spray rule. Built without the
    mark, as before it existed, the same events still count every line.
    """
    events: list[LogEvent] = []
    for i in range(5):
        events.append(repeat(i * 5, EventType.INVALID_USER, username=f"user{i}"))
        events.append(failure(i * 5 + 1, username=f"user{i}"))

    config = DetectorConfig(volume_threshold=6, window_threshold=6, spray_threshold=5)
    assert detect_high_volume(events, config) == []
    assert detect_burst(events, config) == []
    spray = detect_username_spray(events, config)
    assert len(spray) == 1
    assert spray[0].evidence["distinct_usernames"] == 5

    burst = detect_burst(events, DetectorConfig(window_threshold=5))
    assert len(burst) == 1
    assert burst[0].evidence["peak_count"] == 5
    assert burst[0].first_seen == BASE_TIME + timedelta(seconds=1)

    unmarked = [dataclasses.replace(event, repeats_attempt=False) for event in events]
    volume = detect_high_volume(unmarked, DetectorConfig(volume_threshold=10))
    assert len(volume) == 1
    assert volume[0].evidence["failure_count"] == 10


def test_a_repeated_line_between_failures_does_not_end_the_run() -> None:
    """A closed connection line after each guess repeats that guess. It
    neither adds to the run of failures before a login nor ends it.
    """
    config = DetectorConfig(success_after_failures=3)
    events: list[LogEvent] = []
    for i in range(3):
        events.append(failure(i * 10, username="deploy"))
        events.append(repeat(i * 10 + 1, EventType.CONNECTION_CLOSED_PREAUTH, username="deploy"))
    events.append(success(40, username="deploy"))

    findings = detect_success_after_failures(events, config)
    assert len(findings) == 1
    assert findings[0].evidence["prior_failures"] == 3
    assert findings[0].first_seen == BASE_TIME


def test_a_line_that_stands_for_several_attempts_counts_each() -> None:
    """A "message repeated N times" line counts as N failed attempts in every
    rule that counts attempts, so one guess followed by a line for five more
    is six.
    """
    events = [
        failure(0, username="deploy"),
        dataclasses.replace(failure(12, username="deploy"), times=5),
        success(20, username="deploy"),
    ]
    config = DetectorConfig(volume_threshold=6, window_threshold=6, success_after_failures=6)

    volume = detect_high_volume(events, config)
    assert [finding.evidence["failure_count"] for finding in volume] == [6]
    burst = detect_burst(events, config)
    assert [finding.evidence["peak_count"] for finding in burst] == [6]
    login = detect_success_after_failures(events, config)
    assert [finding.evidence["prior_failures"] for finding in login] == [6]

    assert detect_high_volume(events, DetectorConfig(volume_threshold=7)) == []
    assert detect_burst(events, DetectorConfig(window_seconds=10, window_threshold=6)) == []


def test_burst_drops_a_line_for_several_attempts_as_a_whole() -> None:
    """When the window moves past a line that stands for several attempts,
    all of them leave it.
    """
    events = [
        dataclasses.replace(failure(0), times=4),
        failure(30),
        failure(70),
        failure(80),
    ]
    findings = detect_burst(events, DetectorConfig(window_seconds=60, window_threshold=3))
    assert len(findings) == 1
    assert findings[0].evidence["peak_count"] == 5
    assert findings[0].evidence["window_start"] == BASE_TIME.isoformat()


# --- run_detectors ------------------------------------------------------------


def test_run_detectors_sorts_by_severity_then_ip() -> None:
    """Findings come back sorted by severity descending, then by IP."""
    config = DetectorConfig(
        volume_threshold=10, spray_threshold=5, success_after_failures=3
    )
    events = []
    # High volume + spray on .44 (MEDIUM + HIGH)
    events += [failure(i * 5, username=f"user{i}", source_ip="203.0.113.44") for i in range(12)]
    # Critical success-after-failures on .23
    events += [failure(i * 10, username="deploy", source_ip="198.51.100.23") for i in range(4)]
    events.append(success(50, username="deploy", source_ip="198.51.100.23"))

    findings = run_detectors(events, config)
    assert [f.severity for f in findings] == sorted(
        (f.severity for f in findings), reverse=True
    )
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].source_ip == "198.51.100.23"


def test_only_the_login_rule_reads_earlier_events() -> None:
    """run_detectors gives the earlier events to the login rule alone. The
    rules that count failures judge only the events given to them.
    """
    config = DetectorConfig(
        volume_threshold=4, window_threshold=4, spray_threshold=3, success_after_failures=3
    )
    earlier = [failure(i, username=f"user{i}") for i in range(4)]
    events = [success(10, username="user0")]
    findings = run_detectors(events, config, earlier)
    assert [(finding.rule, finding.evidence["failures_before_range"]) for finding in findings] == [
        ("success_after_failures", 4)
    ]
    assert {finding.rule for finding in run_detectors(earlier + events, config)} == {
        "high_volume",
        "burst",
        "username_spray",
        "success_after_failures",
    }


def test_earlier_events_can_be_an_iterator_or_none() -> None:
    """The earlier events are read once, so an iterator does as well as a
    list, and None stands for none.
    """
    config = DetectorConfig(success_after_failures=3)
    earlier = [failure(0), failure(10)]
    events = [failure(20), success(30)]
    [finding] = detect_success_after_failures(events, config, earlier)
    assert detect_success_after_failures(events, config, iter(earlier)) == [finding]
    assert detect_success_after_failures(events, config, None) == []
    assert run_detectors(events, config, iter(earlier)) == [finding]
    assert run_detectors(events, config, None) == []


def test_earlier_lines_for_several_attempts_count_each() -> None:
    """A "message repeated N times" line before the range counts as N of the
    failures before it.
    """
    config = DetectorConfig(success_after_failures=6)
    earlier = [failure(0), dataclasses.replace(failure(12), times=4)]
    [finding] = detect_success_after_failures([failure(20), success(30)], config, earlier)
    assert (finding.evidence["prior_failures"], finding.evidence["failures_before_range"]) == (6, 5)


def test_with_no_threshold_only_the_logins_judged_are_reported() -> None:
    """With a threshold of 0 every login is critical, but a login among the
    earlier events is still left to the range that holds it.
    """
    config = DetectorConfig(success_after_failures=0)
    findings = detect_success_after_failures([success(10)], config, [failure(0), success(5)])
    assert [(f.last_seen, f.first_seen, f.evidence["prior_failures"]) for f in findings] == [
        (BASE_TIME + timedelta(seconds=10), BASE_TIME + timedelta(seconds=10), 0)
    ]


def test_run_detectors_gives_earlier_events_to_each_rule_that_takes_them(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rule in ALL_DETECTORS is given the earlier events when it has a
    parameter named earlier that can be passed by name. Any other rule gets
    the judged events alone, as before there were earlier events: a rule
    with no such parameter, one that takes it only by position, and a
    wrapper of the login rule made with functools.wraps that takes only the
    events and the config, though the rule it wraps takes earlier events.
    The earlier events reach every rule that takes them, even when they come
    as an iterator, which only the first rule could read.
    """
    seen: dict[str, list[LogEvent]] = {}

    def custom(events: list[LogEvent], config: DetectorConfig, earlier: Iterable[LogEvent]) -> list[Any]:
        seen["custom"] = list(earlier)
        return []

    def by_name(events: list[LogEvent], config: DetectorConfig, *, earlier: Iterable[LogEvent]) -> list[Any]:
        seen["by_name"] = list(earlier)
        return []

    def plain(events: list[LogEvent], config: DetectorConfig) -> list[Any]:
        seen["plain"] = list(events)
        return []

    def by_position(
        events: list[LogEvent], config: DetectorConfig, earlier: Iterable[LogEvent] = (), /
    ) -> list[Any]:
        seen["by_position"] = list(earlier)
        return []

    @functools.wraps(detect_success_after_failures)
    def wrapped(events: list[LogEvent], config: DetectorConfig) -> list[Any]:
        seen["wrapped"] = list(events)
        return detect_success_after_failures(events, config)

    rules = [detect_success_after_failures, custom, by_name, plain, by_position, wrapped]
    monkeypatch.setattr(detectors, "ALL_DETECTORS", rules)
    config = DetectorConfig(success_after_failures=3)
    earlier = [failure(0), failure(10)]
    events = [failure(20), success(30)]
    [finding] = run_detectors(events, config, iter(earlier))
    assert finding.evidence["failures_before_range"] == 2
    assert seen == {"custom": earlier, "by_name": earlier, "plain": events, "by_position": [], "wrapped": events}


def test_run_detectors_empty_events() -> None:
    """No events means no findings, from any detector."""
    assert run_detectors([], DetectorConfig()) == []
